# Analysis scripts for the whitepaper

These are the models and checks behind the simulated numbers in [`../whitepaper/`](../whitepaper).
They are simulations and finite checks. They are not proofs, and they do not time a running network.

## Run a script

Each script takes a folder as its only argument. It reads its inputs from that folder and writes its JSON there.
Use a copy, or the script replaces the saved JSON:

```bash
cp -R analysis /tmp/nimbus-analysis
PYTHONHASHSEED=0 python3 /tmp/nimbus-analysis/fee_mc.py /tmp/nimbus-analysis
cmp /tmp/nimbus-analysis/fee_mc.json analysis/fee_mc.json
```

Python 3.10 or later. `retention_mc.py`, `snapshot_mc.py` and `snapshot_stall_mc.py` also need `numpy`.
The random scripts set a fixed seed. `journal_extractor.py` makes 200 runs at each k and extracts a collision in each one.
`mc_single_slot.py` and `mc_pipeline.py` are exhaustive and use no random numbers. Add `--check` to compare with the
saved JSON and write nothing. `mc_pipeline.py` needs about 2.2 GB of memory. They check small cases only. They are not proofs.
`certify_mc.py` can differ from the saved JSON in the last digit of one value (floating-point rounding).
`engine_mc.py`, `engine_dispatch_mc.py` and `replication_mc.py` are slow.

## The 15 scripts that the whitepaper cites

| Script | Backs | Inputs it reads | Writes |
|---|---|---|---|
| `engine_mc.py` | §6.6, acknowledgement latency (Prop. Z′) | `engine_sig_sweep_1t.json`, `engine_fsync_us.json` | `engine_mc.json` |
| `engine_dispatch_mc.py` | §6.6, capacity with the measured dispatch cost | `engine_mc.py`, `engine_sig_latency.json`, `engine_sig_sweep_1t.json`, `engine_fsync_us.json` | `engine_dispatch_mc.json` |
| `replication_mc.py` | §6.6, acknowledgement latency with journal replicas (Prop. Z⁗) | `engine_sig_sweep_1t.json` | `replication_mc.json` |
| `replication_hop_mc.py` | §6.6, replica distance with a cost per hop | `replication_mc.py`, `tcp_bench.json`, `tcp_polled_bench.json`, `engine_sig_sweep_1t.json` | `replication_hop_mc.json` |
| `fee_mc.py` | §6.6, fee rounding, splitting and lock coverage (Prop. Z5) | none | `fee_mc.json` |
| `rebate_mc.py` | §6.6, maker rebate | none | `rebate_mc.json` |
| `certify_mc.py` | §6.6, certificate availability for n, q and u | none | `certify_mc.json` |
| `retention_mc.py` | §6.6, certifier retention window | `engine_fsync_us.json`, `certify_bench.json` | `retention_mc.json` |
| `snapshot_mc.py` | §6.6, certifier catch-up after a restart (Prop. Z8) | `certify_bench.json` | `snapshot_mc.json` |
| `snapshot_stall_mc.py` | §6.6, engine snapshot stall and the 1 ms budget (Prop. Z9) | `recovery_bench.json` | `snapshot_stall_mc.json` |
| `registry18.py` | Appendix B, engine and light-client hash-input layouts (Lemma 9″) | `registry_vectors.json` | `registry18.json` |
| `journal_extractor.py` | Appendix B, journal-chain extractor on truncated SHA-384 (Lemma 9‴) | none | `journal_extractor.json` |
| `mc_single_slot.py` | §4.1, every vote pattern in one slot for n = 3–8 (Theorem B) | none | `mc_single_slot.json` |
| `mc_pipeline.py` | §4.5, every reachable state for n = 6, f = 1, 3 slots (Theorem A′; Theorem A″, with and without conditions (i) and (ii) of Rule V+) | none | `mc_pipeline.json` |
| `fast_bound.py` | O23 and Prop. U, fault bound of a two-delay fast path (arXiv:2102.12825); `--check` tests it | none | nothing |

## Other files

- `*_bench.json`, `engine_*.json`, `ed25519_*.json`, `hiccups.json`: benchmark records that the models or the paper use as input.
- `registry_vectors.json`: hash inputs written by the `registry_vectors` test in `nimbus-core`.
- `*.txt`, `*.log`: saved output of earlier runs.
- `nimbus_p0_prototype.c`, `nimbus_p0u_skip_prototype.c`, `nimbus_p0tc_fallback_prototype.c`: the §6.5 prototypes. They ran on one host with an emulated network.
- The other `.py` files are earlier models, checks and chart scripts. The whitepaper does not cite them by name.
