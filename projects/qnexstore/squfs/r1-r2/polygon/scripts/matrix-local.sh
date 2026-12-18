#!/bin/bash
# polygon matrix runner (stage7) — all planes concurrent (12 cells: 3 planes x 4
# profiles x 128 points x 6 threads). Planes are independent (separate target
# processes and storage): nfs -> export-A/nfs, cifs -> export-A/cifs, iscsi ->
# volumes/iscsi.squfs. Same 512x3x4 totals per iteration (1536 point instances =
# 512 logical sessions per plane); canon aggregate = sum(bytes)/wall (ADR-123 §2.2).
# Usage: matrix-local.sh --iteration N --tag SL --host H --bin DIR --outdir DIR
#        --nfs-ports L --smb-ports L --iscsi-ports L --points-per-cell P
#        --threads T --range-mib M --window-mib W [--verify] [--only nfs|cifs|iscsi]
set -u
ITER=1; TAG=SL; HOST=<swarm000-lan-ip>; BIN=$HOME/squfs-stage7/bin; OUT=$HOME/squfs-stage7/run
NFS_PORTS=22049; SMB_PORTS=21445; ISCSI_PORTS=23260; PPC=128; THREADS=6; RMIB=2; WMIB=8; VERIFY=; ONLY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --iteration) ITER=$2; shift 2;; --tag) TAG=$2; shift 2;; --host) HOST=$2; shift 2;;
    --bin) BIN=$2; shift 2;; --outdir) OUT=$2; shift 2;;
    --nfs-ports) NFS_PORTS=$2; shift 2;; --smb-ports) SMB_PORTS=$2; shift 2;; --iscsi-ports) ISCSI_PORTS=$2; shift 2;;
    --points-per-cell) PPC=$2; shift 2;; --threads) THREADS=$2; shift 2;;
    --range-mib) RMIB=$2; shift 2;; --window-mib) WMIB=$2; shift 2;;
    --verify) VERIFY=--verify; shift;; --only) ONLY=$2; shift 2;;
    *) echo "unknown arg $1"; exit 2;;
  esac
done
mkdir -p "$OUT"
PROFS="seq append rand backup"
pick() { # $1=comma list $2=idx0 -> element idx mod len
  local IFS=,; local arr=($1); local n=${#arr[@]}
  echo "${arr[$(( $2 % n ))]}"
}
run_plane() {
  local plane=$1 ports=$2; shift 2
  echo "== plane $plane ports=$ports iter=$ITER"
  local pids=() i=0 prof port seqmode=""
  [ "$plane" = "iscsi" ] && seqmode="${ISCSI_SEQ:-}"    # parallel by default: squfs-target per-connection PDU ceiling fixed (32 MiB, ЭТАП 7); ISCSI_SEQ=1 forces sequential diagnostics
  for prof in $PROFS; do
    port=$(pick "$ports" $i)
    local json="$OUT/$TAG-it$ITER-$plane-$prof.json"
    local out="$OUT/$TAG-it$ITER-$plane-$prof.out.log"
    case $plane in
      nfs) "$BIN/nfs_load" --host "$HOST" --port "$port" --export / --threads "$THREADS" --points "$PPC" \
             --profile "$prof" --block $(if [ "$prof" = rand ]; then echo 16384; else echo 1048576; fi) \
             --range $(if [ "$prof" = rand ]; then echo $((RMIB*256*1024)); else echo $((RMIB*1024*1024)); fi) \
             --tag "$TAG-it$ITER-$plane-$prof" --json "$json" $VERIFY >"$out" 2>&1 & ;;
      cifs) "$BIN/smb_load" --host "$HOST" --port "$port" --share polygon --threads "$THREADS" --points "$PPC" \
             --profile "$prof" --block $(if [ "$prof" = rand ]; then echo 16384; else echo 1048576; fi) \
             --range $(if [ "$prof" = rand ]; then echo $((RMIB*256*1024)); else echo $((RMIB*1024*1024)); fi) \
             --tag "$TAG-it$ITER-$plane-$prof" --json "$json" $VERIFY >"$out" 2>&1 & ;;
      iscsi) "$BIN/iscsi_load" --host "$HOST" --port "$port" --threads "${ISCSI_THREADS:-$THREADS}" --points "$PPC" \
             --profile "$prof" --block $(if [ "$prof" = rand ]; then echo 16384; else echo 1048576; fi) \
             --window-blocks $(if [ "$prof" = rand ]; then echo $((WMIB*512)); else echo $((WMIB*2048)); fi) \
             --plane-offset-blocks $((i*PPC*WMIB*2048)) \
             --tag "$TAG-it$ITER-$plane-$prof" --json "$json" $VERIFY >"$out" 2>&1 & ;;
    esac
    pids+=($!)
    i=$((i+1))
    if [ -n "$seqmode" ]; then wait "${pids[-1]}" || rc=1; pids=(); fi
    sleep 1
  done
  local rc=0
  for p in "${pids[@]}"; do wait "$p" || rc=1; done
  for prof in $PROFS; do
    [ -f "$OUT/$TAG-it$ITER-$plane-$prof.json" ] && cat "$OUT/$TAG-it$ITER-$plane-$prof.json" || { echo "{\"plane\":\"$plane\",\"prof\":\"$prof\",\"error\":\"no-json\"}"; rc=1; }
  done
  return $rc
}
TAG="$TAG-r$(date +%H%M%S)"
T0=$(date +%s)
for plane in nfs cifs iscsi; do
  [ -n "$ONLY" ] && [ "$ONLY" != "$plane" ] && continue
  case $plane in
    nfs) run_plane nfs "$NFS_PORTS" & ;;
    cifs) run_plane cifs "$SMB_PORTS" & ;;
    iscsi) run_plane iscsi "$ISCSI_PORTS" & ;;
  esac
done
wait
T1=$(date +%s)
# canon aggregate: sum of all cell bytes / iteration wall (ADR-123 §2.2)
TOTAL=$(awk 'match($0,/"bytes":[0-9]+/){s+=substr($0,RSTART+8,RLENGTH-8)} END{print s+0}' "$OUT/$TAG-it$ITER-"*.json 2>/dev/null)
awk -v iter="$ITER" -v tag="$TAG" -v w=$((T1-T0)) -v b="$TOTAL" \
  'BEGIN{printf "== matrix iter=%d tag=%s wall=%ds total_bytes=%d aggregate_mbps=%.1f\n", iter, tag, w, b, b/1048576.0/w}'
