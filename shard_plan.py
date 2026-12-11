#!/usr/bin/env python3
"""Plan sharded seed ranges for sweep_fast_dr.

Coverage is laid out from the TOP of the 2^32 space downwards, because the local
32/40-thread fleet sweeps UPWARDS from its checkpoint. The two meet in the middle,
so no shard boundary can be double-assigned by construction.

  --gen     write shards.json (static plan, descending shards of --shard-size)
  --matrix  print a GitHub Actions matrix JSON of shards not yet finished
"""
import argparse
import json
import os
import sys

END = 1 << 32
LIVE_CKPT = "/app/data/tasks/655/i116428/fleet/ckpt.seed"


def load_state(p):
    try:
        return json.load(open(p))
    except (OSError, ValueError):
        return {}


def gen(args):
    floor = args.floor
    if floor is None:
        try:
            floor = int(open(LIVE_CKPT).read().strip())
        except (OSError, ValueError):
            floor = 0
    shards = []
    sid = 0
    top = END
    while top > max(floor, 0):
        start = max(floor, top - args.shard_size)
        shards.append({"id": sid, "start": start, "count": top - start,
                       "rmax": args.rmax, "fmax": args.fmax})
        sid += 1
        top = start
        if start <= floor:
            break
    plan = {"end": END, "floor": floor, "shard_size": args.shard_size,
            "rmax": args.rmax, "fmax": args.fmax, "shards": shards}
    with open(args.out, "w") as f:
        json.dump(plan, f, indent=1)
    total = sum(s["count"] for s in shards)
    print("wrote %s: %d shard(s), %d seeds, floor=%d (top-down)" % (args.out, len(shards), total, floor))


def matrix(args):
    plan = json.load(open(args.shards))
    shards = plan["shards"] if isinstance(plan, dict) else plan
    state = load_state(args.state)
    todo = [s for s in shards if not state.get(str(s["id"]), {}).get("done")]
    todo = todo[: args.max]
    print(json.dumps({"include": [{"id": str(s["id"]), "start": s["start"],
                                   "count": s["count"], "rmax": s["rmax"],
                                   "fmax": s["fmax"]} for s in todo]}))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gen", action="store_true")
    ap.add_argument("--matrix", action="store_true")
    ap.add_argument("--floor", type=int, default=None,
                    help="lowest seed the off-host shards may cover (local fleet owns below)")
    ap.add_argument("--shard-size", type=int, default=1 << 27)
    ap.add_argument("--rmax", type=int, default=256)
    ap.add_argument("--fmax", type=int, default=4177920)
    ap.add_argument("--out", default="shards.json")
    ap.add_argument("--shards", default="shards.json")
    ap.add_argument("--state", default="shards_state.json")
    ap.add_argument("--max", type=int, default=20)
    a = ap.parse_args()
    if a.gen:
        return gen(a)
    if a.matrix:
        return matrix(a)
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
