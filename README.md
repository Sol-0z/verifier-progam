# halo2-solana-verifier-program

The on-chain Solana BPF program that wraps
[`halo2-solana-verifier`](../halo2-solana-verifier/) via a Pinocchio
entrypoint. Part of the [Sol-0z Protocol](../) workspace.

Program ID (devnet):
[`KvBa8qgb…SK8N`](https://explorer.solana.com/address/KvBa8qgb8VDwnM7UT7vr4uhJyLbTsCmuQsRSoSVSK8N?cluster=devnet).

## Instruction tags

| Tag | Name | Account layout |
|---|---|---|
| `0x00` | `VERIFY` | `[data]` — 1-tx verify, full payload in `data.data` |
| `0x01` | `LOAD`   | `[data]` — write a chunk into the data account |
| `0x02` | `STAGE1` | `[data, stage1_state, signer]` — 2-tx/3-tx stage 1 |
| `0x03` | `STAGE2` | `[data, stage1_state, signer]` — 2-tx stage 2 (combined `build_queries + shplonk + pairing`) |
| `0x04` | `STAGE2A` | `[data, stage1_state, stage2_state, signer]` — 3-tx stage 2a (`build_shplonk_msm_terms`) |
| `0x05` | `STAGE3`  | `[stage2_state, signer]` — 3-tx stage 3 (pairing only, no data account) |

## On-chain evidence

The Fibonacci 3-tx flow is live on devnet, every stage well under the
1.4 M cap:

| Tx | Stage | Status | CU |
|---|---|---|---:|
| [`jSVJLXky…AmyJ`](https://explorer.solana.com/tx/jSVJLXkyoN8nFZxgLb1qjXfh7W29chDHmekckd6ywqh4zCmMRS9hFw6k9cBws7PfHcd8mRLnPqkAhLPZj2SAmyJ?cluster=devnet) | STAGE1 | Ok | 1,045,362 |
| [`3EpnmTga…dBCF`](https://explorer.solana.com/tx/3EpnmTgaereVeFqKgfZppDMJYxv5w5mPFuFWzEWtvDwTSifjoysf5R5v6JCpEKkGztQYdjVWpGjfbXZTUmFtdBCF?cluster=devnet) | STAGE2A | Ok | 792,606 |
| [`43kmVsZU…2z3i`](https://explorer.solana.com/tx/43kmVsZUePXKrPWCg2iSP7eDszgU2bTAjjVCjL5ecMCBkq7fvb4Tt4GUeJrYx3tmJNknmiUE6NLMhupc8geF2z3i?cluster=devnet) | STAGE3 | Ok | 227,160 |

On-chain CU matches Mollusk to within 56 CU per stage. Full Mollusk
per-circuit table + design notes are in
[`docs/2_tx_split.md`](docs/2_tx_split.md) and the library repo's
[`docs/cu_profile.md`](../halo2-solana-verifier/docs/cu_profile.md).

## Quick start

This repo path-depends on `../halo2-solana-verifier/crates/verifier`.
Clone both repos side-by-side under the same parent directory.

```bash
# Build the BPF .so.
cargo build-sbf --manifest-path programs/verifier-program/Cargo.toml --features bpf-entrypoint

# Run Mollusk benches — every reference circuit through the same .so.
cargo test --workspace -- --nocapture

# 3-tx Mollusk bench grid — every circuit's STAGE1/STAGE2A/STAGE3 CU.
cargo test -p halo2-solana-verifier-program --test cu_bench_3tx_all -- --nocapture
```

### Devnet roundtrip

Needs ~3 SOL devnet on the default keypair.

```bash
cargo run -p devnet-send -- --sh                    # valid shuffle, 1-tx
cargo run -p devnet-send -- --sh --mutate-byte 480  # tampered Fr eval, expect Custom 0x200
cargo run -p devnet-send -- --rc                    # range-check 1-tx (fits after Path B)
cargo run -p devnet-send -- --rc --two-tx           # range-check 2-tx (historical)
cargo run -p devnet-send -- --fib --three-tx        # Fibonacci 3-tx — three SUCCESS txs
```

Tests: 26 / 26.

## License

MIT OR Apache-2.0. See `LICENSE-MIT` and `LICENSE-APACHE`.
