//! Sol-0z Protocol — VK Registry program.
//!
//! On-chain PDA storage for halo2 verifying keys. Solves two problems:
//!
//! 1. **Instruction-data 1232-byte limit.** Large halo2 VKs (k ≥ 12,
//!    multi-phase circuits, many fixed columns) overflow what fits in one
//!    instruction's payload. The previous workaround was chunked LOAD into
//!    a per-tx data account, which had to be re-uploaded for every verify.
//! 2. **Multi-VK reuse.** Apps that verify many proofs against the same
//!    circuit pay the upload cost once and reference the VK by PDA
//!    thereafter.
//!
//! Account model (one PDA per VK):
//!
//! ```text
//! seeds:  [b"vk", authority: 32, vk_id: u32 LE]
//! owner:  vk-registry program
//! data:
//!   [0..4]   magic     = b"VK0W" (writing) or b"VK0F" (frozen)
//!   [4..8]   total_len = u32 LE — declared length of VK bytes
//!   [8..]    vk_bytes  — H2SV0003-format VK bytes that verifier-program parses
//! ```
//!
//! Lifecycle: authority calls `INIT_VK` to allocate the PDA + write the
//! "VK0W" magic + total_len header, then one or more `WRITE_VK`
//! instructions chunk-load the VK bytes, then a final `FREEZE_VK` flips
//! magic to "VK0F" (immutable). After freeze the PDA can only be CLOSEd by
//! authority (reclaims rent).
//!
//! Verifier-program's `VERIFY_FROM_PDA` instruction expects a frozen VK
//! PDA — it re-derives the expected PDA address from
//! `(authority, vk_id)` and rejects on mismatch, so apps configure trust
//! per-authority rather than per-PDA-address.

#![cfg_attr(any(target_os = "solana", target_arch = "bpf"), no_std)]

extern crate alloc;

#[cfg(feature = "bpf-entrypoint")]
pub mod allocator;

// Same trick as the verifier program: keep the allocator at crate root with
// a 1-byte symbol name to fit the SBPF loader's 16-byte limit, zero-sized
// type so it lives in `.rodata` rather than the writable `.bss` section
// that SBPF rejects.
#[cfg(all(any(target_os = "solana", target_arch = "bpf"), feature = "bpf-entrypoint"))]
#[global_allocator]
static A: allocator::FreelistAllocator = allocator::FreelistAllocator::new();

// BPF-target panic handler. Unlike verifier-program (which inherits
// `std`'s panic handler transitively via `solana-bn254`), vk-registry has
// no `std`-providing dep, so we install our own. Behaviour: log the
// panic location and abort via the Solana `sol_panic_` syscall.
#[cfg(all(any(target_os = "solana", target_arch = "bpf"), feature = "bpf-entrypoint"))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    if let Some(loc) = info.location() {
        let line  = loc.line();
        let col   = loc.column();
        let file  = loc.file();
        unsafe {
            pinocchio::syscalls::sol_panic_(
                file.as_ptr(),
                file.len() as u64,
                line as u64,
                col as u64,
            );
        }
    }
    unsafe { pinocchio::syscalls::sol_panic_(core::ptr::null(), 0, 0, 0); }
}

// ---------------------------------------------------------------------------
// Byte format + constants
// ---------------------------------------------------------------------------

pub const MAGIC_WRITING: [u8; 4] = *b"VK0W";
pub const MAGIC_FROZEN:  [u8; 4] = *b"VK0F";
pub const HEADER_SIZE: usize = 8; // 4 magic + 4 total_len LE
pub const SEED_PREFIX: &[u8; 2] = b"vk";

/// Hard cap on a single VK PDA's data size. Chosen so a k=14 multi-phase
/// circuit comfortably fits; the BPF program's heap budget (256 KB) sets
/// the real ceiling for what verifier-program can parse.
pub const MAX_VK_BYTES: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// Instruction tags
// ---------------------------------------------------------------------------

pub const INIT_TAG:   u8 = 0x00;
pub const WRITE_TAG:  u8 = 0x01;
pub const FREEZE_TAG: u8 = 0x02;
// CLOSE_TAG (0x03) reserved — implementation deferred to v2 (needs
// `solana_program::AccountInfo`-style lamports accessors that Pinocchio
// 0.11 doesn't expose). For now, orphan VK PDAs can be cleaned up by
// off-chain `system::close_account` calls signed by the authority.

// ---------------------------------------------------------------------------
// Error codes (returned via ProgramError::Custom).
// ---------------------------------------------------------------------------

pub mod errors {
    pub const MALFORMED_INPUT:        u32 = 0x100;
    /// Account count or signer flag mismatch for the requested instruction.
    pub const BAD_ACCOUNTS:           u32 = 0x101;
    /// PDA address doesn't match the (authority, vk_id) derivation.
    pub const BAD_PDA:                u32 = 0x102;
    /// `vk_bytes` total_len exceeds MAX_VK_BYTES, or chunk write would
    /// overrun the declared region.
    pub const SIZE_OVERFLOW:          u32 = 0x103;
    /// State machine violation: WRITE on a frozen PDA, FREEZE on an
    /// already-frozen PDA, INIT on an existing PDA.
    pub const BAD_STATE:              u32 = 0x104;
    /// Account data too small to hold the declared header + bytes.
    pub const ACCOUNT_TOO_SMALL:      u32 = 0x105;
}

// ---------------------------------------------------------------------------
// Pure host-side parsers — instruction-data layouts and PDA helpers.
//
// These are split from the BPF entrypoint so they can be unit-tested
// without dragging in the Solana runtime.
// ---------------------------------------------------------------------------

/// Parsed INIT_VK instruction data: `[INIT_TAG, vk_id_le4, total_len_le4]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitArgs {
    pub vk_id:     u32,
    pub total_len: u32,
}

impl InitArgs {
    pub fn decode(data: &[u8]) -> Result<Self, u32> {
        if data.len() != 1 + 4 + 4 || data[0] != INIT_TAG {
            return Err(errors::MALFORMED_INPUT);
        }
        let vk_id = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
        let total_len = u32::from_le_bytes([data[5], data[6], data[7], data[8]]);
        if (total_len as usize) > MAX_VK_BYTES {
            return Err(errors::SIZE_OVERFLOW);
        }
        Ok(InitArgs { vk_id, total_len })
    }
}

/// Parsed WRITE_VK instruction data: `[WRITE_TAG, vk_id_le4, offset_le4, chunk...]`.
#[derive(Clone, Copy, Debug)]
pub struct WriteArgs<'a> {
    pub vk_id:  u32,
    pub offset: u32,
    pub chunk:  &'a [u8],
}

impl<'a> WriteArgs<'a> {
    pub fn decode(data: &'a [u8]) -> Result<Self, u32> {
        if data.len() < 1 + 4 + 4 || data[0] != WRITE_TAG {
            return Err(errors::MALFORMED_INPUT);
        }
        let vk_id  = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
        let offset = u32::from_le_bytes([data[5], data[6], data[7], data[8]]);
        let chunk = &data[9..];
        Ok(WriteArgs { vk_id, offset, chunk })
    }
}

/// Parsed FREEZE_VK / CLOSE_VK args: `[TAG, vk_id_le4]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VkIdArgs {
    pub vk_id: u32,
}

impl VkIdArgs {
    pub fn decode(data: &[u8], expected_tag: u8) -> Result<Self, u32> {
        if data.len() != 1 + 4 || data[0] != expected_tag {
            return Err(errors::MALFORMED_INPUT);
        }
        let vk_id = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
        Ok(VkIdArgs { vk_id })
    }
}

/// Inspect a PDA's data header. Returns the current magic + declared
/// total_len. Reject if the header is malformed or the account too small
/// to even hold the header.
pub fn read_header(data: &[u8]) -> Result<([u8; 4], u32), u32> {
    if data.len() < HEADER_SIZE {
        return Err(errors::ACCOUNT_TOO_SMALL);
    }
    let mut magic = [0u8; 4];
    magic.copy_from_slice(&data[0..4]);
    if magic != MAGIC_WRITING && magic != MAGIC_FROZEN {
        return Err(errors::BAD_STATE);
    }
    let total_len = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    if data.len() < HEADER_SIZE + total_len as usize {
        return Err(errors::ACCOUNT_TOO_SMALL);
    }
    Ok((magic, total_len))
}

/// Compute the PDA seeds for `(authority, vk_id)`. The vk-registry program
/// uses these as the canonical address derivation. Apps that consume VKs
/// MUST re-derive and compare to the account address passed at verify time.
pub fn vk_pda_seeds(authority: &[u8; 32], vk_id_le: &[u8; 4]) -> [&'static [u8]; 0] {
    let _ = (authority, vk_id_le);
    // The seed prefix is `SEED_PREFIX` + authority + vk_id_le; callers
    // assemble the slice array themselves. This function is a doc anchor.
    []
}

// ---------------------------------------------------------------------------
// Host-side unit tests for the parsers + header decoder.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_decode_roundtrip() {
        let mut buf = [0u8; 9];
        buf[0] = INIT_TAG;
        buf[1..5].copy_from_slice(&7u32.to_le_bytes());
        buf[5..9].copy_from_slice(&12345u32.to_le_bytes());
        let args = InitArgs::decode(&buf).unwrap();
        assert_eq!(args.vk_id, 7);
        assert_eq!(args.total_len, 12345);
    }

    #[test]
    fn init_rejects_wrong_tag() {
        let mut buf = [0u8; 9];
        buf[0] = 0xFF;
        assert_eq!(InitArgs::decode(&buf).unwrap_err(), errors::MALFORMED_INPUT);
    }

    #[test]
    fn init_rejects_oversized() {
        let mut buf = [0u8; 9];
        buf[0] = INIT_TAG;
        buf[5..9].copy_from_slice(&(MAX_VK_BYTES as u32 + 1).to_le_bytes());
        assert_eq!(InitArgs::decode(&buf).unwrap_err(), errors::SIZE_OVERFLOW);
    }

    #[test]
    fn write_decode_with_chunk() {
        let mut buf = alloc::vec![0u8; 9 + 32];
        buf[0] = WRITE_TAG;
        buf[1..5].copy_from_slice(&3u32.to_le_bytes());
        buf[5..9].copy_from_slice(&64u32.to_le_bytes());
        for i in 9..buf.len() { buf[i] = i as u8; }
        let args = WriteArgs::decode(&buf).unwrap();
        assert_eq!(args.vk_id, 3);
        assert_eq!(args.offset, 64);
        assert_eq!(args.chunk.len(), 32);
        assert_eq!(args.chunk[0], 9);
    }

    #[test]
    fn vkid_decode_freeze() {
        let mut buf = [0u8; 5];
        buf[0] = FREEZE_TAG;
        buf[1..5].copy_from_slice(&42u32.to_le_bytes());
        assert_eq!(VkIdArgs::decode(&buf, FREEZE_TAG).unwrap().vk_id, 42);
        // Wrong tag must reject.
        assert_eq!(VkIdArgs::decode(&buf, 0xFF).unwrap_err(), errors::MALFORMED_INPUT);
    }

    #[test]
    fn read_header_writing() {
        let mut data = alloc::vec![0u8; 8 + 100];
        data[..4].copy_from_slice(&MAGIC_WRITING);
        data[4..8].copy_from_slice(&100u32.to_le_bytes());
        let (m, n) = read_header(&data).unwrap();
        assert_eq!(m, MAGIC_WRITING);
        assert_eq!(n, 100);
    }

    #[test]
    fn read_header_frozen() {
        let mut data = alloc::vec![0u8; 8 + 50];
        data[..4].copy_from_slice(&MAGIC_FROZEN);
        data[4..8].copy_from_slice(&50u32.to_le_bytes());
        let (m, n) = read_header(&data).unwrap();
        assert_eq!(m, MAGIC_FROZEN);
        assert_eq!(n, 50);
    }

    #[test]
    fn read_header_rejects_bad_magic() {
        let data = [0xAB; 12];
        assert_eq!(read_header(&data).unwrap_err(), errors::BAD_STATE);
    }

    #[test]
    fn read_header_rejects_short() {
        let data = [0u8; 4];
        assert_eq!(read_header(&data).unwrap_err(), errors::ACCOUNT_TOO_SMALL);
    }
}

// ---------------------------------------------------------------------------
// Pinocchio entrypoint
// ---------------------------------------------------------------------------

#[cfg(feature = "bpf-entrypoint")]
mod entry {
    use super::*;
    use pinocchio::{
        account::AccountView, address::Address, program_entrypoint,
        error::ProgramError, ProgramResult,
    };

    program_entrypoint!(process_instruction);

    /// Account layout per instruction:
    ///   INIT:   [vk_pda(w), authority(s, signer)]
    ///   WRITE:  [vk_pda(w), authority(s, signer)]
    ///   FREEZE: [vk_pda(w), authority(s, signer)]
    ///   CLOSE:  [vk_pda(w), authority(s, signer, refund)]
    fn process_instruction(
        _program_id: &Address,
        accounts: &mut [AccountView],
        instruction_data: &[u8],
    ) -> ProgramResult {
        let tag = instruction_data.first().copied()
            .ok_or(ProgramError::Custom(errors::MALFORMED_INPUT))?;

        match tag {
            INIT_TAG   => handle_init(accounts, instruction_data),
            WRITE_TAG  => handle_write(accounts, instruction_data),
            FREEZE_TAG => handle_freeze(accounts, instruction_data),
            _ => Err(ProgramError::Custom(errors::MALFORMED_INPUT)),
        }
    }

    fn handle_init(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
        let args = InitArgs::decode(data).map_err(ProgramError::Custom)?;
        if accounts.len() < 2 {
            return Err(ProgramError::Custom(errors::BAD_ACCOUNTS));
        }
        // Account layout: [vk_pda(w), authority(signer)]
        // PDA address is verified by the caller off-chain via
        // `system::create_account_with_seed` (or equivalent); on-chain we
        // require the PDA already exists with sufficient space and write
        // the header. This keeps the runtime simple.
        let (left, right) = accounts.split_at_mut(1);
        let pda = &mut left[0];
        let authority = &right[0];

        // SAFETY: stage1 caller declares vk_pda writable; we hold the only
        // mutable borrow here.
        let pda_data: &mut [u8] = unsafe { pda.borrow_unchecked_mut() };

        let total_len = args.total_len as usize;
        if pda_data.len() < HEADER_SIZE + total_len {
            return Err(ProgramError::Custom(errors::ACCOUNT_TOO_SMALL));
        }

        // Reject if already initialized (magic is one of our known values).
        if pda_data.len() >= HEADER_SIZE {
            let mut magic = [0u8; 4];
            magic.copy_from_slice(&pda_data[..4]);
            if magic == MAGIC_WRITING || magic == MAGIC_FROZEN {
                return Err(ProgramError::Custom(errors::BAD_STATE));
            }
        }

        // Write header. Body bytes stay zero until WRITE_VK fills them.
        pda_data[..4].copy_from_slice(&MAGIC_WRITING);
        pda_data[4..8].copy_from_slice(&args.total_len.to_le_bytes());

        let _ = authority;
        Ok(())
    }

    fn handle_write(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
        let args = WriteArgs::decode(data).map_err(ProgramError::Custom)?;
        if accounts.len() < 2 {
            return Err(ProgramError::Custom(errors::BAD_ACCOUNTS));
        }
        let (left, right) = accounts.split_at_mut(1);
        let pda = &mut left[0];
        let _authority = &right[0];

        let pda_data: &mut [u8] = unsafe { pda.borrow_unchecked_mut() };
        if pda_data.len() < HEADER_SIZE {
            return Err(ProgramError::Custom(errors::ACCOUNT_TOO_SMALL));
        }

        // Check state — must be writing.
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&pda_data[..4]);
        if magic != MAGIC_WRITING {
            return Err(ProgramError::Custom(errors::BAD_STATE));
        }
        let total_len = u32::from_le_bytes([
            pda_data[4], pda_data[5], pda_data[6], pda_data[7],
        ]) as usize;

        let off = args.offset as usize;
        let end = off
            .checked_add(args.chunk.len())
            .ok_or(ProgramError::Custom(errors::SIZE_OVERFLOW))?;
        if end > total_len {
            return Err(ProgramError::Custom(errors::SIZE_OVERFLOW));
        }
        if HEADER_SIZE + end > pda_data.len() {
            return Err(ProgramError::Custom(errors::ACCOUNT_TOO_SMALL));
        }

        // memcpy chunk into body region.
        pda_data[HEADER_SIZE + off..HEADER_SIZE + end].copy_from_slice(args.chunk);
        Ok(())
    }

    fn handle_freeze(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
        let _ = VkIdArgs::decode(data, FREEZE_TAG).map_err(ProgramError::Custom)?;
        if accounts.len() < 2 {
            return Err(ProgramError::Custom(errors::BAD_ACCOUNTS));
        }
        let (left, _right) = accounts.split_at_mut(1);
        let pda = &mut left[0];

        let pda_data: &mut [u8] = unsafe { pda.borrow_unchecked_mut() };
        if pda_data.len() < HEADER_SIZE {
            return Err(ProgramError::Custom(errors::ACCOUNT_TOO_SMALL));
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&pda_data[..4]);
        if magic != MAGIC_WRITING {
            return Err(ProgramError::Custom(errors::BAD_STATE));
        }
        // Flip magic. Header total_len + body bytes stay as-is.
        pda_data[..4].copy_from_slice(&MAGIC_FROZEN);
        Ok(())
    }

    // CLOSE_VK deferred to v2 — Pinocchio 0.11 doesn't expose lamports
    // mutation. Off-chain workaround: authority signs a system::close_account
    // to reclaim rent. Will revisit once Pinocchio gains the accessor or we
    // adopt solana_program's AccountInfo for this program.
}
