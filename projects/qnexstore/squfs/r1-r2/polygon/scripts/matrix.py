#!/usr/bin/env python3
# polygon matrix orchestrator (stage7) — runs on ai.lan.
# Executes the 512x3x(3..4) stress matrix against polygon targets:
#   planes:   nfs (squfs-nfsd), cifs (squfs-smbd), iscsi (squfs-target)
#   profiles: seq (HPC/AI large-block), append (AI/CCTV streams),
#             rand (OLTP small-block), backup (mixed sequential+verify)
# Logical model: --points-per-cell session-points per (plane,profile) cell;
# physical: --threads flows per cell process, points execute queued.
# Planes run concurrently; per-plane bytes/summaries are aggregated into one
# iteration JSON. vmstat sampling from swarm000 via ssh runs alongside.
import json, subprocess, sys, time, argparse, threading, os

def sh(cmd, timeout=None):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iteration", required=True)
    ap.add_argument("--host", default="127.0.0.1", help="target host as seen from ai.lan (127.0.0.1 = via reverse tunnel)")
    ap.add_argument("--nfs-ports", default="22049,22050,22051")
    ap.add_argument("--smb-ports", default="21445,21446,21447")
    ap.add_argument("--iscsi-ports", default="23260,23261,23262")
    ap.add_argument("--points-per-cell", type=int, default=128)
    ap.add_argument("--threads", type=int, default=6)
    ap.add_argument("--range-mib", type=int, default=8)
    ap.add_argument("--block-kib", type=int, default=1024)
    ap.add_argument("--rand-block-kib", type=int, default=4)
    ap.add_argument("--window-mib", type=int, default=16)
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--vmstat-host", default=None, help="ssh target for vmstat sampling")
    ap.add_argument("--outdir", default="/mnt/array/qnex/squfs-auto/polygon/run")
    ap.add_argument("--bin", default="/mnt/array/qnex/squfs-auto/polygon/bin")
    ap.add_argument("--tag", default="matrix")
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    cells = []
    ports = {"nfs": [int(x) for x in args.nfs_ports.split(",")],
             "cifs": [int(x) for x in args.smb_ports.split(",")],
             "iscsi": [int(x) for x in args.iscsi_ports.split(",")]}
    for plane in ("nfs", "cifs", "iscsi"):
        for pi, prof in enumerate(("seq", "append", "rand", "backup")):
            cells.append((plane, prof, ports[plane][pi % len(ports[plane])]))

    stop = threading.Event()
    vmstat_path = os.path.join(args.outdir, f"vmstat-{args.tag}-it{args.iteration}.log")
    vmstat_stop = os.path.join(args.outdir, f".vmstat-{args.tag}-it{args.iteration}.stop")
    def sample():
        if not args.vmstat_host:
            return
        with open(vmstat_path, "w") as f:
            f.write("# vmstat 1 from %s\n" % args.vmstat_host)
            p = subprocess.Popen(
                ["ssh", args.vmstat_host, "rm -f %s; while [ ! -f %s ]; do vmstat 1 1; done" % (vmstat_stop, vmstat_stop)],
                stdout=f, stderr=subprocess.DEVNULL)
            while not stop.is_set():
                time.sleep(1)
            sh("ssh %s touch %s" % (args.vmstat_host, vmstat_stop))
            try: p.wait(timeout=15)
            except Exception: p.kill()
    vt = threading.Thread(target=sample, daemon=True)
    vt.start()

    procs = []
    t0 = time.time()
    for plane, prof, port in cells:
        if plane == "nfs":
            cmd = [os.path.join(args.bin, "nfs_load"), "--host", args.host, "--port", str(port),
                   "--export", "/", "--threads", str(args.threads), "--points", str(args.points_per_cell),
                   "--profile", prof, "--block", str((args.block_kib if prof != 'rand' else args.rand_block_kib) * 1024),
                   "--range", str(args.range_mib * 1024 * 1024), "--tag", f"{args.tag}-it{args.iteration}-{plane}-{prof}",
                   "--json", os.path.join(args.outdir, f"{args.tag}-it{args.iteration}-{plane}-{prof}.json")]
        elif plane == "cifs":
            cmd = [os.path.join(args.bin, "smb_load"), "--host", args.host, "--port", str(port),
                   "--share", "polygon", "--threads", str(args.threads), "--points", str(args.points_per_cell),
                   "--profile", prof, "--block", str((args.block_kib if prof != 'rand' else args.rand_block_kib) * 1024),
                   "--range", str(args.range_mib * 1024 * 1024), "--tag", f"{args.tag}-it{args.iteration}-{plane}-{prof}",
                   "--json", os.path.join(args.outdir, f"{args.tag}-it{args.iteration}-{plane}-{prof}.json")]
        else:
            cmd = [os.path.join(args.bin, "iscsi_load"), "--host", args.host, "--port", str(port),
                   "--threads", str(args.threads), "--points", str(args.points_per_cell),
                   "--profile", prof, "--block", str((args.block_kib if prof != 'rand' else args.rand_block_kib) * 1024),
                   "--window-blocks", str(args.window_mib * 2048), "--tag", f"{args.tag}-it{args.iteration}-{plane}-{prof}",
                   "--json", os.path.join(args.outdir, f"{args.tag}-it{args.iteration}-{plane}-{prof}.json")]
        if args.verify:
            cmd.append("--verify")
        lp = open(os.path.join(args.outdir, f"{args.tag}-it{args.iteration}-{plane}-{prof}.out.log"), "w")
        procs.append((plane, prof, port, subprocess.Popen(cmd, stdout=lp, stderr=subprocess.STDOUT), lp))

    results = {}
    for plane, prof, port, p, lp in procs:
        p.wait()
        lp.close()
        jf = os.path.join(args.outdir, f"{args.tag}-it{args.iteration}-{plane}-{prof}.json")
        try:
            with open(jf) as f:
                results[f"{plane}/{prof}"] = json.load(f)
        except Exception as e:
            results[f"{plane}/{prof}"] = {"error": str(e), "rc": p.returncode}
    wall = time.time() - t0
    stop.set()
    vt.join(timeout=20)

    total_bytes = sum(int(r.get("bytes", 0)) for r in results.values())
    total_err = sum(int(r.get("errors", 0)) for r in results.values())
    total_mis = sum(int(r.get("mismatches", 0)) for r in results.values())
    agg = {
        "iteration": args.iteration, "tag": args.tag,
        "points_per_cell": args.points_per_cell, "threads_per_cell": args.threads,
        "cells": len(cells), "logical_point_instances": args.points_per_cell * len(cells),
        "wall_seconds": round(wall, 2),
        "total_bytes": total_bytes,
        "aggregate_mbps": round(total_bytes / 1048576.0 / wall, 2) if wall > 0 else 0,
        "total_errors": total_err, "total_mismatches": total_mis,
        "cells_detail": results,
    }
    out = os.path.join(args.outdir, f"{args.tag}-it{args.iteration}-aggregate.json")
    with open(out, "w") as f:
        json.dump(agg, f, indent=1)
    print(json.dumps({k: agg[k] for k in ("iteration", "wall_seconds", "aggregate_mbps", "total_bytes", "total_errors", "total_mismatches")}))
    return 0 if (total_err == 0 and total_mis == 0) else 1

if __name__ == "__main__":
    sys.exit(main())
