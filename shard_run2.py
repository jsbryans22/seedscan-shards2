#!/usr/bin/env python3
"""Resumable shard runner for the O(1) sweep_hash2 engine.

For each CHUNK-sized piece of the shard's seed range it runs

    CFFILE=<dir>/sweep_cfg.txt FOUT=<dir>/FOUND.txt ./sweep_hash2 start n threads FMAX RMAX

writes `ckpt.seed` after every piece (exact seed boundary resume), keeps
`status.json`, and surfaces every FOUND line in `<dir>/FOUND.txt` (the CI then
publishes it and the local puller routes it to hit_dispatcher).

Exit codes: 0 = range finished or FOUND (check status.json), 2 = bad args.
"""
import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import time

PROG = re.compile(r"progress (\d+)/(\d+)")
DONE = re.compile(r"DONE or stop\. done=(\d+)")


def now():
    return datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


def log(path, msg):
    line = "%s %s" % (now(), msg)
    print(line, flush=True)
    try:
        with open(path, "a") as f:
            f.write(line + "\n")
    except OSError:
        pass


def last_done(logpath):
    try:
        with open(logpath, "rb") as f:
            try:
                f.seek(0, os.SEEK_END)
                sz = f.tell()
                f.seek(max(0, sz - 300000))
            except OSError:
                pass
            txt = f.read().decode("utf-8", "replace")
    except OSError:
        return 0
    idx = txt.rfind("=== ")
    if idx >= 0:
        txt = txt[idx:]
    d = 0
    for m in PROG.finditer(txt):
        d = max(d, int(m.group(1)))
    md = DONE.findall(txt)
    if md:
        d = max(d, int(md[-1]))
    return d


def found_lines(d):
    out = []
    try:
        with open(os.path.join(d, "FOUND.txt")) as f:
            for line in f:
                line = line.strip()
                if line.startswith("FOUND") and line not in out:
                    out.append(line)
    except OSError:
        pass
    return out


def run_chunk(binp, cfg, fout, pos, n, threads, fmax, rmax, cwd, logpath, max_sec):
    env = dict(os.environ)
    env["CFFILE"] = cfg
    env["FOUT"] = fout
    cmd = [binp, str(pos), str(n), str(threads), str(fmax), str(rmax)]
    t0 = time.time()
    with open(logpath, "a") as fo:
        fo.write("=== %s run %s\n" % (now(), " ".join(cmd)))
        fo.flush()
        p = subprocess.Popen(cmd, cwd=cwd, stdout=fo, stderr=subprocess.STDOUT, env=env)
        while True:
            rc = p.poll()
            if rc is not None:
                return "exit", last_done(logpath), rc
            if time.time() - t0 > max_sec:
                log(logpath, "deadline hit, terminating pid %d" % p.pid)
                p.terminate()
                try:
                    p.wait(timeout=120)
                except subprocess.TimeoutExpired:
                    p.kill()
                return "deadline", last_done(logpath), p.returncode
            time.sleep(5)


def write_status(d, obj):
    obj = dict(obj)
    obj["ts"] = now()
    tmp = os.path.join(d, "status.json.tmp")
    with open(tmp, "w") as f:
        json.dump(obj, f)
    os.replace(tmp, os.path.join(d, "status.json"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True, help="shard work dir (ckpt/FOUND/log live here)")
    ap.add_argument("--bin", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "sweep_hash2"))
    ap.add_argument("--cfg", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "sweep_cfg.txt"))
    ap.add_argument("--start", type=int, required=True)
    ap.add_argument("--count", type=int, required=True)
    ap.add_argument("--rmax", type=int, default=64)
    ap.add_argument("--fmax", type=int, default=4177920)
    ap.add_argument("--threads", type=int, default=max(1, os.cpu_count() or 1))
    ap.add_argument("--chunk", type=int, default=1 << 26, help="seeds per sweep_hash2 invocation")
    ap.add_argument("--deadline-sec", type=int, default=19500, help="stop and checkpoint after this long")
    ap.add_argument("--shard-id", default="")
    ap.add_argument("--retries", type=int, default=3)
    a = ap.parse_args()

    binp = os.path.abspath(a.bin)
    d = os.path.abspath(a.dir)
    os.makedirs(d, exist_ok=True)
    cfg = os.path.join(d, "sweep_cfg.txt")
    shutil.copyfile(a.cfg, cfg)
    fout = os.path.join(d, "FOUND.txt")
    logp = os.path.join(d, "run.log")
    ckptp = os.path.join(d, "ckpt.seed")
    start, end = a.start, a.start + a.count

    pos = start
    if os.path.exists(ckptp):
        try:
            v = int(open(ckptp).read().strip() or start)
            if start <= v <= end:
                pos = v
        except ValueError:
            pos = start
    fc0 = len(found_lines(d))
    log(logp, "shard %s start=%d end=%d resume=%d threads=%d rmax=%d fmax=%d chunk=%d deadline=%ds"
        % (a.shard_id or d, start, end, pos, a.threads, a.rmax, a.fmax, a.chunk, a.deadline_sec))
    write_status(d, {"shard": a.shard_id, "start": start, "count": a.count, "done_pos": pos,
                     "rmax": a.rmax, "state": "running", "threads": a.threads})
    t0 = time.time()
    fails = 0
    hit = False
    while pos < end:
        if time.time() - t0 > a.deadline_sec:
            log(logp, "shard deadline reached at %d" % pos)
            break
        n = min(a.chunk, end - pos)
        left = a.deadline_sec - (time.time() - t0)
        max_sec = max(30, left)
        how, done, rc = run_chunk(binp, cfg, fout, pos, n, a.threads, a.fmax, a.rmax, d, logp, max_sec)
        fl = found_lines(d)
        if len(fl) > fc0:
            hit = True
            for line in fl[fc0:]:
                log(logp, "HIT " + line)
            pos = min(pos + max(done, 0), end)
            with open(ckptp, "w") as f:
                f.write(str(pos))
            write_status(d, {"shard": a.shard_id, "start": start, "count": a.count, "done_pos": pos,
                             "rmax": a.rmax, "state": "HIT", "found": fl[fc0:], "threads": a.threads})
            break
        if done <= 0:
            fails += 1
            if fails >= a.retries:
                log(logp, "no progress after %d attempts (rc=%s); skipping 1Mi seeds" % (fails, rc))
                pos = min(pos + (1 << 20), end)
                fails = 0
            else:
                time.sleep(5)
        else:
            fails = 0
            pos = min(pos + done, end)
        with open(ckptp, "w") as f:
            f.write(str(pos))
        write_status(d, {"shard": a.shard_id, "start": start, "count": a.count, "done_pos": pos,
                         "rmax": a.rmax, "state": "HIT" if hit else "running",
                         "rate": round((pos - start) / max(1e-9, time.time() - t0), 1),
                         "threads": a.threads})
        if how == "deadline":
            break
    write_status(d, {"shard": a.shard_id, "start": start, "count": a.count, "done_pos": pos,
                     "rmax": a.rmax, "state": "HIT" if hit else ("done" if pos >= end else "partial"),
                     "threads": a.threads})
    log(logp, "shard end pos=%d/%d state=%s" % (pos, end, "HIT" if hit else ("done" if pos >= end else "partial")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
