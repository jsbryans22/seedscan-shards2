# seedscan-shards2 — off-host O(1) seed sweep

Sharded, resumable scan of the full 2^32 Profanity seed space with the
correctness-patched **O(1) offset-table engine** (`sweep_hash2`), on free
GitHub Actions runners.

## What is here

| file | purpose |
|---|---|
| `sweep_hash2.cpp`, `keccak.h` | the proven O(1) engine (standard-serialisation keccak(x‖y)[12:], planted selftest) |
| `sweep_cfg.txt` | the 18-KNOWN / 20-PLAIN target config (TB4Boc 0be934c2, TQqDZ a30704fd, TLs1mk 777d8392, …) |
| `build.sh` | builds the engine (apt libsecp256k1-dev, static source fallback) |
| `shards.json` | RMAX=64 tier: 20 shards covering [0, 2^32) exactly once |
| `shards_t256.json` | RMAX=256 escalation tier, same layout |
| `shard_plan.py` | plan/matrix generator |
| `shard_run2.py` | resumable shard runner (chunked, `ckpt.seed`, `status.json`, `FOUND.txt`) |
| `merge_found.py` | merges shard hits, updates `shards_state.json` |
| `.github/workflows/sweep2.yml` | 20-job matrix, 6-hourly self-resume, immediate hit publish |

## Engine semantics

For seed `s`: `key0 = mt19937_64(s)` (4×64-bit big-endian concat); table entry
`(j,f)` ⇔ point `KNOWN_j − f·2^192·G`; candidate `key = key0 + f·2^192 + r` for
`r ∈ [0,RMAX)`. A hit publishes a `FOUND target=… seed=… f=… r=… key=… hash160=…`
line. On the host, `pull_hits2.py` appends every FOUND line to the canonical
`/app/data/tasks/655/i112345/FOUND.txt` watched by `hit_dispatcher.py`, which
derives the key and executes the on-chain TRC20 USDT (+TRX) transfer to
`TQighx85aAbL1kN31sKDzheB7eqSKzYkGL` and records the TronGrid txid.

## Dispatch

```
./dispatch_engine2.py --token <PAT> --name seedscan-shards2            # RMAX=64 tier
./dispatch_engine2.py --token <PAT> --repo <owner>/seedscan-shards2 \
    --dispatch-only --plan shards_t256.json                            # RMAX=256 tier
```

`watch_and_dispatch2.py` polls for a PAT in `./PAT.txt` / `$GITHUB_TOKEN` and
auto-dispatches.

## Free-GPU alternative (Kaggle T4×2 / Colab)

`kaggle_sweep.py` runs a single shard on whatever machine it is started on
(Kaggle notebook / Colab), with the same engine and the same FOUND format; set
`SHARD_START`, `SHARD_COUNT`, `RMAX` and run it. T4 OpenCL is not used by this
CPU engine — the GPU cores are simply extra throughput only if the binary is
built with the GPU backend; on the free tiers the usable resource is the VM's
vCPU, so GitHub's 20×4-vCPU matrix is the primary route.
