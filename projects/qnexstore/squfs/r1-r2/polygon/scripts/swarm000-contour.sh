#!/bin/bash
# polygon contour (stage7) — inner body. Runs INSIDE: unshare -Urm bash swarm000-contour.sh
# Layout on swarm000 (no root): tmpfs in user namespace holds SQUFS01 volumes
# and posix export roots; squfs targets bind LAN IP on unprivileged ports.
set -u
# isolate mount propagation: our tmpfs must not propagate to the host tree
mount --make-rprivate / 2>/dev/null || true
LAN_IP=<swarm000-lan-ip>
BASE=/tmp/squfs-poly
IMG=$BASE/img
EXP=$BASE/export
BIN=$HOME/squfs-stage7/bin
LOGS=$HOME/squfs-stage7/logs
RUN=$HOME/squfs-stage7/run
mountpoint -q "$BASE" || mount -t tmpfs -o size=2500m tmpfs "$BASE" || { echo "contour: tmpfs mount failed"; exit 1; }
mkdir -p "$IMG" "$EXP/nfs" "$EXP/cifs" "$LOGS" "$RUN"

# --- SQUFS01 volumes (labels per polygon canon) ------------------------------
[ -f "$IMG/nfs.squfs" ]   || "$BIN/squfs" mkimg "$IMG/nfs.squfs"   --size 512MiB --label polygon-nfs   || exit 1
[ -f "$IMG/cifs.squfs" ]  || "$BIN/squfs" mkimg "$IMG/cifs.squfs"  --size 512MiB --label polygon-cifs  || exit 1
[ -f "$IMG/iscsi.squfs" ] || "$BIN/squfs" mkimg "$IMG/iscsi.squfs" --size 900MiB --label polygon-iscsi || exit 1

stop() {
  [ -f "$RUN/nfsd.pid" ]   && kill "$(cat "$RUN/nfsd.pid")"   2>/dev/null
  [ -f "$RUN/smbd.pid" ]   && kill "$(cat "$RUN/smbd.pid")"   2>/dev/null
  [ -f "$RUN/iscsi.pid" ]  && kill "$(cat "$RUN/iscsi.pid")"  2>/dev/null
  exit 0
}
trap stop TERM INT

# --- targets ------------------------------------------------------------------
"$BIN/squfs-nfsd" --export "$EXP/nfs" --port 22049 --bind "$LAN_IP" \
  >"$LOGS/nfsd.log" 2>&1 & echo $! > "$RUN/nfsd.pid"
"$BIN/squfs-smbd" --export "$EXP/cifs" --share polygon --port 21445 --bind "$LAN_IP" \
  >"$LOGS/smbd.log" 2>&1 & echo $! > "$RUN/smbd.pid"
"$BIN/squfs-target" "iscsi://$LAN_IP:23260" --backend "$IMG/iscsi.squfs" --buffered \
  >"$LOGS/iscsi.log" 2>&1 & echo $! > "$RUN/iscsi.pid"

echo "contour: nfsd=$(cat $RUN/nfsd.pid) smbd=$(cat $RUN/smbd.pid) iscsi=$(cat $RUN/iscsi.pid)"
echo "contour: volumes: $(ls -la "$IMG" | awk '/squfs/{print $9, $5}' | tr '\n' ' ')"
# keep the namespace alive; targets are our children
wait
