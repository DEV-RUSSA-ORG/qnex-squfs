#!/bin/bash
# polygon phase4 (stage7) — classic-OS comparison contour on ai.lan (docker).
# kernel NFS (Astra-equivalent Debian nfsd) on tmpfs export vs squfs-nfsd on a
# same-sized tmpfs export; identical client tool (nfs_load), same profiles.
# Runs INSIDE the squfs-phase4 container (privileged, host net, /poly mounted).
# Usage: docker exec squfs-phase4 bash /poly/scripts/phase4-compare.sh
set -u
OUT=/poly/phase4
mkdir -p "$OUT"
BIN=/poly/bin

echo "[phase4] preparing exports (tmpfs 4G each)..."
mkdir -p /exp-kernel /exp-squfs
mountpoint -q /exp-kernel || mount -t tmpfs -o size=4g tmpfs /exp-kernel
mountpoint -q /exp-squfs || mount -t tmpfs -o size=4g tmpfs /exp-squfs

echo "[phase4] starting kernel nfsd (ports 2049/111/20058)..."
echo '/exp-kernel 127.0.0.1(rw,insecure,no_root_squash,sync,no_subtree_check)' > /etc/exports
rpcbind -w 2>/dev/null || rpcbind 2>/dev/null
/usr/sbin/rpc.mountd -p 20058 2>/dev/null &
sleep 1
/usr/sbin/rpc.nfsd -V 3 8 2>/dev/null &
sleep 2
exportfs -ra 2>/dev/null
ss -lnt 2>/dev/null | grep -E ':2049|:20058' && echo "[phase4] kernel nfsd up"

echo "[phase4] starting squfs-nfsd on 127.0.0.2:22049 ..."
"$BIN/squfs-nfsd" --export /exp-squfs --port 22049 --bind 127.0.0.2 > "$OUT/squfs-nfsd.log" 2>&1 &
SQPID=$!
sleep 2
kill -0 $SQPID && echo "[phase4] squfs-nfsd up pid=$SQPID"

cpu_wrap() { # $1=outfile $2=server-pid; samples /proc deltas for the duration of the run in bg
  {
    echo "# cpu sample: pid=$2 total=/proc/stat"
    awk '/^cpu /{print "T0",$2+$3+$4+$5+$6+$7+$8+$9}' /proc/stat
    [ -n "$2" ] && awk '{print "P0",$14+$15}' /proc/$2/stat
  } > "$1.head"
}

cpu_finish() { # $1=outfile $2=server-pid
  {
    awk '/^cpu /{print "T1",$2+$3+$4+$5+$6+$7+$8+$9}' /proc/stat
    [ -n "$2" ] && awk '{print "P1",$14+$15}' /proc/$2/stat 2>/dev/null
  } >> "$1.head"
  python3 - "$1.head" <<'EOF'
import sys
d={}
for line in open(sys.argv[1]):
    parts=line.split()
    if len(parts)!=2: continue
    k,v=parts
    d[k]=int(v)
dt=d.get("T1",0)-d.get("T0",0)
dp=d.get("P1",0)-d.get("P0",0)
ncpu=open('/proc/cpuinfo').read().count('processor')
print("# total_cpu_delta=%d server_cpu_ticks=%d est_cpus_busy=%.2f server_cpu_pct_of_1cpu=%.1f%% ncpu=%d"%(dt,dp,(dt/100.0/ncpu) if False else 0, dp/100.0*100/ (dt/100.0) if dt else 0, ncpu))
EOF
}

run_case() { # $1=name $2=host $3=port $4=mount_port $5=profile $6=block $7=range $8=threads $9=points
  local name=$1 host=$2 port=$3 mport=$4 prof=$5 blk=$6 rng=$7 thr=$8 pts=$9
  local exp=/; [ "$name" = kernel ] && exp=/exp-kernel   # kernel nfsd exports the tmpfs path; squfs-nfsd serves its root
  echo "[phase4] case $name profile=$prof host=$host:$port mport=$mport"
  cpu_wrap "$OUT/$name-$prof.cpu" ""
  "$BIN/nfs_load" --host "$host" --port "$port" --mount-port "$mport" --export "$exp" \
    --threads "$thr" --points "$pts" --profile "$prof" --block "$blk" --range "$rng" \
    --verify --tag "p4-$name" --json "$OUT/$name-$prof.json" > "$OUT/$name-$prof.out" 2>&1
  cpu_finish "$OUT/$name-$prof.cpu" ""
  cat "$OUT/$name-$prof.json" 2>/dev/null || tail -2 "$OUT/$name-$prof.out"
}

# seq large-block (HPC/AI-like), same client load both sides
run_case kernel 127.0.0.1 2049 20058 seq 1048576 67108864 8 16
run_case squfs   127.0.0.2 22049 22049 seq 1048576 67108864 8 16
# small-block random (OLTP-like)
run_case kernel 127.0.0.1 2049 20058 rand 4096 67108864 8 16
run_case squfs   127.0.0.2 22049 22049 rand 4096 67108864 8 16

echo "[phase4] done. artifacts in $OUT"
