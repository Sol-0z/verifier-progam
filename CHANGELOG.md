# Changelog

All notable changes to `halo2-solana-verifier-program` (BPF on-chain
program + vk-registry + devnet client) will be documented here.

## [0.1.0] — 2026-05-11

Initial public release. Pinocchio-based BPF program wrapping
`halo2-solana-verifier` with chunked LOAD, 1/2/3-tx verify splits,
PDA-backed VK registry, and stage-account rent reclaim. Status: alpha,
devnet-live, not externally audited.

### Program: verifier-program

Eight instruction tags exposed on the entrypoint:

| Tag    | Name              | Purpose |
|--------|-------------------|---------|
| `0x00` | `VERIFY`          | One-shot verify (small circuits, payload fits one tx) |
| `0x01` | `LOAD`            | Chunked-write into a payer-owned data account |
| `0x02` | `STAGE1`          | Stage 1 of 2-tx or 3-tx flow (transcript + permutation) |
| `0x03` | `STAGE2`          | Stage 2 of 2-tx flow (SHPLONK + pairing) |
| `0x04` | `STAGE2A`         | Stage 2a of 3-tx flow (SHPLONK first half) |
| `0x05` | `STAGE3`          | Stage 3 of 3-tx flow (pairing finalization) |
| `0x06` | `VERIFY_FROM_PDA` | One-tx verify with VK read from frozen vk-registry PDA |
| `0x07` | `CLOSE_STAGE`     | Drain stage1_state / stage2_state back to original payer |

### Program: vk-registry

Separate BPF program for on-chain VK storage. Instruction tags:

- `INIT` — allocate VK PDA, write GLDP0001 header.
- `WRITE` — chunked-write VK bytes into the PDA.
- `FREEZE` — flip header to immutable; required before
  `VERIFY_FROM_PDA` consumes the PDA.

### Soundness

- `Stage2Output.instance_hash = keccak(public_inputs)` — dApps consuming
  the verifier via CPI bind their context by re-computing this hash and
  comparing to the stage output.
- `CLOSE_STAGE` checks signer matches the original payer (read from
  trailing 32 bytes of `Stage1Output` / `Stage2Output`) — non-payers
  cannot reclaim someone else's rent.

### Allocator

Custom freelist allocator (Tier B1 rebuild) replacing Pinocchio bump
allocator. ~1% CU overhead in exchange for free-list reuse on
multi-allocation paths. Three BPF landmines navigated: duplicate
`panic_impl`, 16-byte section name limit, writable `.bss` prohibition.

### Devnet deployment

- `verifier-program` deployed at
  `7aZ2ssMeKM3Cj5mZbekmKoRbVgC7t937z9ESCk9byFmU`.
- See `docs-site/index.html` and `EVIDENCE.md` for live transaction
  hashes (1-tx verify, 2-tx split, 3-tx split, VERIFY_FROM_PDA,
  CLOSE_STAGE).

### Client: devnet-send

CLI driver (`clients/devnet-send/src/main.rs`) demonstrating all eight
instruction tags against devnet. `run_three_tx_flow` is the canonical
sequence for medium-to-large circuits.

### Known gaps

- No transaction-level batching of multiple proofs.
- VK registry has no CLOSE instruction yet (rent permanently locked
  once `FREEZE` runs).

[0.1.0]: https://github.com/nzengi/halo2-solana-verifier-program/releases/tag/v0.1.0
