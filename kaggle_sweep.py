#!/usr/bin/env python3
"""Run ONE shard of the O(1) sweep on a free-tier VM (Kaggle / Colab).

Build first:  chmod +x build.sh && ./build.sh
Then:         SHARD_START=0 SHARD_COUNT=214748365 RMAX=64 python3 kaggle_sweep.py
FOUND lines land in ./shards/<id>/FOUND.txt (copy them into the repo hits dir or
post them back). Chunks + ckpt.seed make the run restartable.
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
start = int(os.environ.get("SHARD_START", "0"))
count = int(os.environ.get("SHARD_COUNT", str(1 << 28)))
rmax = int(os.environ.get("RMAX", "64"))
fmax = int(os.environ.get("FMAX", "4177920"))
sid = os.environ.get("SHARD_ID", "kaggle-%d" % start)
d = os.path.join(HERE, "shards", sid)
os.makedirs(d, exist_ok=True)
ck = os.path.join(d, "ckpt.seed")
pos = start
if os.path.exists(ck):
    try:
        pos = max(start, min(start + count, int(open(ck).read().strip())))
    except ValueError:
        pos = start
print("shard %s: %d..%d rmax=%d resume=%d" % (sid, start, start + count, rmax, pos))
rc = subprocess.call([sys.executable, os.path.join(HERE, "shard_run2.py"),
                      "--bin", os.path.join(HERE, "sweep_hash2"),
                      "--cfg", os.path.join(HERE, "sweep_cfg.txt"),
                      "--dir", d, "--shard-id", sid,
                      "--start", str(start), "--count", str(count),
                      "--rmax", str(rmax), "--fmax", str(fmax),
                      "--threads", str(os.cpu_count() or 1),
                      "--chunk", "67108864", "--deadline-sec", "32400"], cwd=HERE)
print("rc=%d dir=%s" % (rc, d))
sys.exit(rc)
