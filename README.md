# Nimbus Chain

[![CI](https://github.com/braylo777/nimbus-chain/actions/workflows/ci.yml/badge.svg)](https://github.com/braylo777/nimbus-chain/actions/workflows/ci.yml)
[![fuzz](https://github.com/braylo777/nimbus-chain/actions/workflows/fuzz.yml/badge.svg)](https://github.com/braylo777/nimbus-chain/actions/workflows/fuzz.yml)
![version](https://img.shields.io/badge/version-v0.18-4338ca)
![crates](https://img.shields.io/badge/crates-12-334155)

**A reference engine and light client for certified operations tapes. The dual-path BFT consensus is specified, not implemented. There is no testnet.**
*The intelligent ledger.*

**Paper:** [nimbus.braylo.si](https://nimbus.braylo.si) — finality proofs from a replayed tape (order → match → receipt → checkpoint → proof), verified by the light client in WebAssembly in your browser. The demo tape is signed with deterministic demo keys; no live validators run.

<!-- metrics:begin -->
| Metric | Value |
|---|---|
| Throughput (end to end, 4 threads, pipelined, one fsync per slot) | 249,238 signed entries/s |
| Same, with 2 journal replicas required | 214,147 entries/s |
| Entries per slot | 100: 23,558 entries/s, 4.245 ms per slot · 1,000: 98,515 entries/s, 10.151 ms per slot · 20,000: 249,238 entries/s, 80.248 ms per slot |
| Order matching | 103.5 ns/op single market · 26.5 M ops/s across 16 markets |
| Light-client proof (21 validators) | 1.92 KB, verified in 0.45 ms (native, one core) |
| Agent receipt check | 62.9 µs |
| Tests | 311 Rust tests across 12 crates + 4 fuzz targets |

*Measured 2026-12-26 on Apple M2 Pro (12 cores, Darwin 25.6.0, rustc 1.100.0 (0ef1bc386 2026-11-09)), commit `f141d21`, real hardware (not simulated), median of 10 runs (min and max in the JSON). Source: [`results/metrics.json`](results/metrics.json) ← `make metrics`. Cloud-VM run: `results/bench-*-gha-ubuntu.json`.*
<!-- metrics:end -->

## What is here
- [`nimbus-core/`](nimbus-core): v0.18 reference engine, 12 Rust crates (matching, journal, quorum replication, bridge certifier, light client, Ed25519 batch verification, feed quorum, agent SDK, key-isolating signer). See its [README](nimbus-core/README.md) and [AUDIT](nimbus-core/AUDIT.md).
- [`nimbus-core/fuzz/`](nimbus-core/fuzz): 4 cargo-fuzz targets — order decode, match engine, journal replay, light-client verify — run 30 min each nightly.
- [`docs/dissertation/`](docs/dissertation): the dissertation ([Markdown](docs/dissertation/nimbus-dissertation.md) · [PDF](docs/dissertation/nimbus-dissertation.pdf)), 13 chapters, with 6 figures in [`docs/img/`](docs/img).
- [`demo/`](demo): the WASM light-client verifier (plain C ABI, no npm) and the tape generator.
- [`analysis/`](analysis): the Monte Carlo scripts, their inputs and their saved output for the numbers the whitepaper cites. See its [README](analysis/README.md).
- [`results/`](results): benchmark JSON per machine (laptop + cloud VM); the numbers above are generated from it.
- [`nimbus-local-chain/`](nimbus-local-chain): `NimbusToken` Solidity contract on a local Hardhat chain (chainId 31337).
- [`whitepaper/`](whitepaper): NIMBUS whitepaper, Working Draft V3 ([PDF](whitepaper/nimbus-whitepaper-v3.pdf) · [Markdown](whitepaper/nimbus-whitepaper-v3.md)).

## Evidence, labelled
| Kind | What | Where |
|---|---|---|
| Proved (for the specified protocol, on paper) | root binding at f < 1/3; light-client soundness for 1 operation, if the reader already has the right validator set. No code checks a change of that set | whitepaper §4.1, Theorems A, A\*, B; Prop. V |
| Tested | a proof signed for a bound set is refused for another chain, epoch, validator set or batch size (4 of 4). Legacy proofs, such as the demo tape and the escrow receipts, do not sign these values | `nimbus-core/crates/nimbus-lightclient/tests/context.rs` |
| Simulated | checkpoint co-signing by certifiers (not the consensus protocol), f = 1 of 4, lossy/reordering network: safety + liveness proptests | `nimbus-core/crates/nimbus-bridge/tests/bft_sim.rs` |
| Simulated | deterministic replay: same input ⇒ same journal + checkpoints in both batching modes | `nimbus-core/crates/nimbus-bridge/tests/replay.rs` |
| Measured | throughput, matching, proof size and verify time (table above) | `results/*.json` ← `make metrics` |
| Fuzzed | 4 targets, 0 crashes required | `.github/workflows/fuzz.yml` |

## Example: signed receipts for a vehicle escrow (2026-12-26)
- **Result:** 3 of 3 made-up sales and 10 of 10 events verify offline. For each sale, 20 of 20 edits to event fields are refused. A sale with 1 event missing or shown 2 times is refused (10 of 10 and 10 of 10). 4 of 4 demo keys must sign; 2 or 3 are refused.
- **Size:** a proof is 602 or 650 bytes and takes about 0.14 ms to check.
- **Limit:** the receipt shows that the 4 demo keys signed the events. It does not prove that Solana ran them. 1 receipt shows 1 event. The completeness check covers 1 signed batch: it shows that no event of that batch is missing. It cannot show a later batch for the same sale. The keys and sales are made up.
- **Next target:** receipts from a public Solana test network. 329 tests pass at `71067f3`. Results: [results/escrow_receipt.json](results/escrow_receipt.json).

## Build and test
```bash
cd nimbus-core && ./build_and_test.sh          # build, tests, benchmarks, fmt, clippy
python3 scripts/count_tests.py --min 300       # test count, from the test runner
make metrics                                   # benchmarks → results/*.json → README numbers
cd nimbus-core/fuzz && cargo +nightly fuzz run match_engine
./demo/build.sh && node demo/check.mjs         # WASM verifier + replayed tape
docker build -t nimbus-chain . && docker run --rm nimbus-chain
```
Requires Rust 1.88+. Local development only; not audited for production. Not investment advice.

## License
MIT. © 2026 Brandon "Braylo" Lopez · NimBros PBC.
