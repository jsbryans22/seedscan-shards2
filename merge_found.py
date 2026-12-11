#!/usr/bin/env python3
"""Merge every shard's FOUND.txt into one deduplicated hit file.

Used by the CI merge job, and locally to fold off-host shards back into the
canonical file that the live hit_dispatcher watches.

Modes:
  merge:  collect FOUND lines under --dir (recursive), dedupe, optionally append
          to an existing --out file, write the result.
  state:  also update shards_state.json (marks shards done when their status.json
          says done_pos >= start+count or state == HIT) so the plan job stops
          scheduling finished shards.
"""
import argparse
import json
import os
import sys


def collect(root):
    hits = []
    for dirpath, _dirnames, filenames in os.walk(root):
        for fn in filenames:
            if fn == "FOUND.txt":
                p = os.path.join(dirpath, fn)
                try:
                    with open(p) as f:
                        for line in f:
                            line = line.strip()
                            if line.startswith("FOUND") and line not in hits:
                                hits.append(line)
                except OSError:
                    pass
    return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True, help="root containing shard dirs / artifacts")
    ap.add_argument("--out", default="merged_hits.txt")
    ap.add_argument("--append-existing", action="store_true")
    ap.add_argument("--shards", help="shards.json (plan) for state accounting")
    ap.add_argument("--state-out", default="shards_state.json")
    a = ap.parse_args()

    existing = []
    if a.append_existing and os.path.exists(a.out):
        with open(a.out) as f:
            existing = [l.strip() for l in f if l.strip().startswith("FOUND")]
    new = collect(a.dir)
    merged = []
    for line in existing + new:
        if line not in merged:
            merged.append(line)
    with open(a.out, "w") as f:
        for line in merged:
            f.write(line + "\n")
    print("merged %d line(s): %d existing + %d shard lines -> %d unique"
          % (len(merged), len(existing), len(new), len(merged)))

    if a.shards:
        st = {}
        try:
            st = json.load(open(a.state_out))
        except (OSError, ValueError):
            st = {}
        plan = json.load(open(a.shards))
        by_id = {str(s["id"]): s for s in plan.get("shards", plan if isinstance(plan, list) else [])}
        for dirpath, _d, files in os.walk(a.dir):
            if "status.json" not in files:
                continue
            try:
                js = json.load(open(os.path.join(dirpath, "status.json")))
            except (OSError, ValueError):
                continue
            sid = str(js.get("shard", ""))
            spec = by_id.get(sid)
            if not spec:
                continue
            done = int(js.get("done_pos", 0)) >= int(spec["start"]) + int(spec["count"])
            if js.get("state") == "HIT" or done:
                st[sid] = {"done": True, "state": js.get("state", "done"), "ts": js.get("ts", "")}
        with open(a.state_out, "w") as f:
            json.dump(st, f, indent=1, sort_keys=True)
        print("state: %d shard(s) marked finished" % sum(1 for v in st.values() if v.get("done")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
