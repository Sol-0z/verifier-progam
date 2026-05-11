//! Mollusk integration test for `VERIFY_FROM_PDA` on the shuffle circuit.
//!
//! End-to-end story:
//!  1. Take the shuffle golden vector (GLDN0002 format → repackaged).
//!  2. Extract the VK bytes and stage them into a pre-built "frozen vk-registry
//!     PDA" account (we skip the INIT/WRITE/FREEZE flow here — that's
//!     covered by vk-registry's own unit tests; this test focuses on the
//!     verifier-program reading the PDA).
//!  3. Build a GLDP0001 data account carrying just `proof + kzg + pi`
//!     (no inline VK).
//!  4. Call verifier-program with `VERIFY_FROM_PDA_TAG` + 2 accounts.
//!  5. Assert `Success` + read CU.

use mollusk_svm::{Mollusk, result::ProgramResult};
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;
use std::path::PathBuf;

const PROGRAM_NAME:        &str = "halo2_solana_verifier_program";
const VERIFY_FROM_PDA_TAG: u8   = 0x06;
const GLDP_MAGIC:          &[u8; 8] = b"GLDP0001";
const VK_PDA_MAGIC_FROZEN: &[u8; 4] = b"VK0F";

/// Parse the shuffle golden's GLDN0002 layout and split out `(vk, proof,
/// kzg_vk_bytes, pis)` so we can route VK into a PDA and proof/kzg/pi into
/// a GLDP0001 data account.
fn load_shuffle_golden() -> (Vec<u8>, Vec<u8>, [u8; 64], [u8; 128], [u8; 128], Vec<[u8; 32]>) {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("../../../halo2-solana-verifier/circuits/shuffle-check/tests/golden_v2_sh.bin");
    let buf = std::fs::read(&path).unwrap_or_else(|_| panic!(
        "missing {path:?} — generate via `cargo run -p shuffle-check-circuit \
         --bin gen-sh-proof -- --write-golden` in halo2-solana-verifier repo first"
    ));

    let mut cur = 0;
    assert_eq!(&buf[cur..cur + 8], b"GLDN0002");
    cur += 8;
    let vk_len = u32::from_le_bytes(buf[cur..cur + 4].try_into().unwrap()) as usize;
    cur += 4;
    let vk = buf[cur..cur + vk_len].to_vec();
    cur += vk_len;
    let proof_len = u32::from_le_bytes(buf[cur..cur + 4].try_into().unwrap()) as usize;
    cur += 4;
    let proof = buf[cur..cur + proof_len].to_vec();
    cur += proof_len;
    let mut g1_one = [0u8; 64];   g1_one.copy_from_slice(&buf[cur..cur + 64]);   cur += 64;
    let mut g2_one = [0u8; 128];  g2_one.copy_from_slice(&buf[cur..cur + 128]);  cur += 128;
    let mut g2_tau = [0u8; 128];  g2_tau.copy_from_slice(&buf[cur..cur + 128]);  cur += 128;
    let n_pi = u32::from_le_bytes(buf[cur..cur + 4].try_into().unwrap()) as usize;
    cur += 4;
    let mut pis = Vec::with_capacity(n_pi);
    for _ in 0..n_pi {
        let mut pi = [0u8; 32];
        pi.copy_from_slice(&buf[cur..cur + 32]);
        pis.push(pi);
        cur += 32;
    }
    assert_eq!(cur, buf.len());
    (vk, proof, g1_one, g2_one, g2_tau, pis)
}

/// Build a frozen-state vk-registry PDA payload: `[VK0F][len LE][vk_bytes]`.
fn build_vk_pda_bytes(vk_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + vk_bytes.len());
    out.extend_from_slice(VK_PDA_MAGIC_FROZEN);
    out.extend_from_slice(&(vk_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(vk_bytes);
    out
}

/// Build the GLDP0001 data-account payload (no inline VK).
fn build_gldp_payload(
    proof: &[u8],
    g1_one: &[u8; 64],
    g2_one: &[u8; 128],
    g2_tau: &[u8; 128],
    pis: &[[u8; 32]],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(GLDP_MAGIC);
    out.extend_from_slice(&(proof.len() as u32).to_le_bytes());
    out.extend_from_slice(proof);
    out.extend_from_slice(g1_one);
    out.extend_from_slice(g2_one);
    out.extend_from_slice(g2_tau);
    out.extend_from_slice(&(pis.len() as u32).to_le_bytes());
    for p in pis { out.extend_from_slice(p); }
    out
}

#[test]
fn shuffle_verify_from_pda_inside_bpf_vm() {
    let (vk_bytes, proof, g1_one, g2_one, g2_tau, pis) = load_shuffle_golden();

    let vk_pda_data = build_vk_pda_bytes(&vk_bytes);
    let data_payload = build_gldp_payload(&proof, &g1_one, &g2_one, &g2_tau, &pis);

    let program_id = Pubkey::new_unique();
    let vk_pda_pk  = Pubkey::new_unique();
    let data_pk    = Pubkey::new_unique();
    let lamports: u64 = 100_000_000;

    let mut vk_pda_acc = Account::new(lamports, vk_pda_data.len(), &program_id);
    vk_pda_acc.data = vk_pda_data;
    let mut data_acc = Account::new(lamports, data_payload.len(), &program_id);
    data_acc.data = data_payload;

    let mut mollusk = Mollusk::new(&program_id, PROGRAM_NAME);
    mollusk.compute_budget.compute_unit_limit = 1_400_000;
    mollusk.compute_budget.heap_size = 256 * 1024;

    let ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(vk_pda_pk, false),
            AccountMeta::new_readonly(data_pk,   false),
        ],
        data: vec![VERIFY_FROM_PDA_TAG],
    };
    let accs = vec![
        (vk_pda_pk, vk_pda_acc),
        (data_pk,   data_acc),
    ];

    let r = mollusk.process_instruction(&ix, &accs);
    eprintln!("[sh VERIFY_FROM_PDA] CU = {} | {:?}", r.compute_units_consumed, r.program_result);

    match r.program_result {
        ProgramResult::Success => {
            eprintln!("[sh VERIFY_FROM_PDA] ✓ proof verified against PDA-supplied VK");
        }
        other => panic!("VERIFY_FROM_PDA failed: {other:?}"),
    }

    // Per-tx CU should be similar to the 1-tx VERIFY path (shuffle was 1,131k
    // post-allocator). Tolerate ~+20k extra for the PDA-magic check + parse.
    assert!(r.compute_units_consumed < 1_200_000,
        "VERIFY_FROM_PDA CU too high: {}", r.compute_units_consumed);
}

/// Negative: an UN-frozen (`VK0W`) PDA must reject.
#[test]
fn shuffle_verify_from_pda_rejects_writing_state() {
    let (vk_bytes, proof, g1_one, g2_one, g2_tau, pis) = load_shuffle_golden();

    // Flip the magic to writing — should fail VK_PDA_INVALID (0x400).
    let mut vk_pda_data = build_vk_pda_bytes(&vk_bytes);
    vk_pda_data[..4].copy_from_slice(b"VK0W");
    let data_payload = build_gldp_payload(&proof, &g1_one, &g2_one, &g2_tau, &pis);

    let program_id = Pubkey::new_unique();
    let vk_pda_pk  = Pubkey::new_unique();
    let data_pk    = Pubkey::new_unique();

    let mut vk_pda_acc = Account::new(100_000_000, vk_pda_data.len(), &program_id);
    vk_pda_acc.data = vk_pda_data;
    let mut data_acc = Account::new(100_000_000, data_payload.len(), &program_id);
    data_acc.data = data_payload;

    let mut mollusk = Mollusk::new(&program_id, PROGRAM_NAME);
    mollusk.compute_budget.compute_unit_limit = 1_400_000;
    mollusk.compute_budget.heap_size = 256 * 1024;

    let ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(vk_pda_pk, false),
            AccountMeta::new_readonly(data_pk,   false),
        ],
        data: vec![VERIFY_FROM_PDA_TAG],
    };
    let accs = vec![
        (vk_pda_pk, vk_pda_acc),
        (data_pk,   data_acc),
    ];

    let r = mollusk.process_instruction(&ix, &accs);
    match r.program_result {
        ProgramResult::Failure(_) | ProgramResult::UnknownError(_) => {
            eprintln!("[sh VERIFY_FROM_PDA] ✓ unfrozen PDA rejected: {:?}",
                r.program_result);
        }
        ProgramResult::Success => {
            panic!("SOUNDNESS BUG: unfrozen VK PDA was accepted");
        }
    }
}
