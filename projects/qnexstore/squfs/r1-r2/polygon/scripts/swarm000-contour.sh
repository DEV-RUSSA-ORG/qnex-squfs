#!/bin/bash
# polygon contour (stage7) — inner body. Runs INSIDE: unshare -Urm --propagation private bash swarm000-contour.sh
# Supervised design: the mount ns (tmpfs + volumes) lives as long as this body.
# Targets are supervised children; control via host-visible flag files in
#   ~/squfs-stage7/run/ :
#     restart-targets        kill + respawn nfsd/smbd/target
#     verify-now             squfs verify all volumes -> logs/verify-<vol>-<ts>.log
#     recreate-<vol>         stop target owning <vol>, rm + mkimg fresh, restart
#     shutdown               kill targets and exit (mount ns dies with us)
set -u
mount --make-rprivate / 2>/dev/null || true
LAN_IP=<swarm000-lan-ip>
BASE=/tmp/squfs-poly
IMG=$BASE/img
EXP=$BASE/export
BIN=$HOME/squfs-stage7/bin
LOGS=$HOME/squfs-stage7/logs
RUN=$HOME/squfs-stage7/run
mkdir -p "$IMG" "$EXP/nfs" "$EXP/cifs" "$LOGS" "$RUN"

mountpoint -q "$BASE" || mount -t tmpfs -o size=2500m tmpfs "$BASE" || { echo "contour: tmpfs mount failed"; exit 1; }
mkdir -p "$IMG" "$EXP/nfs" "$EXP/cifs"

vol_owner() { # which target pid-file owns a volume
  case "$1" in
    nfs.squfs) echo "nfsd";; cifs.squfs) echo "smbd";; iscsi.squfs) echo "iscsi";; *) echo "";;
  esac
}

start_target() {
  case "$1" in
    nfsd)  "$BIN/squfs-nfsd" --export "$EXP/nfs" --port 22049 --bind "$LAN_IP" >>"$LOGS/nfsd.log" 2>&1 & echo $! > "$RUN/nfsd.pid";;
    smbd)  "$BIN/squfs-smbd" --export "$EXP/cifs" --share polygon --port 21445 --bind "$LAN_IP" >>"$LOGS/smbd.log" 2>&1 & echo $! > "$RUN/smbd.pid";;
    iscsi) "$BIN/squfs-target" "iscsi://$LAN_IP:23260" --backend "$IMG/iscsi.squfs" --buffered >>"$LOGS/iscsi.log" 2>&1 & echo $! > "$RUN/iscsi.pid";;
  esac
}
stop_target() {
  local pf="$RUN/$1.pid"
  [ -f "$pf" ] && kill "$(cat "$pf")" 2>/dev/null
  rm -f "$pf"
}
target_running() { [ -f "$RUN/$1.pid" ] && kill -0 "$(cat "$RUN/$1.pid")" 2>/dev/null; }

# --- SQUFS01 volumes (labels per polygon canon) ------------------------------
[ -f "$IMG/nfs.squfs" ]   || "$BIN/squfs" mkimg "$IMG/nfs.squfs"   --size 512MiB --label polygon-nfs   || exit 1
[ -f "$IMG/cifs.squfs" ]  || "$BIN/squfs" mkimg "$IMG/cifs.squfs"  --size 512MiB --label polygon-cifs  || exit 1
[ -f "$IMG/iscsi.squfs" ] || "$BIN/squfs" mkimg "$IMG/iscsi.squfs" --size 900MiB --label polygon-iscsi || exit 1

echo "contour: up pid=$$ volumes=$(ls "$IMG" | tr '\n' ' ')"

cleanup() { stop_target nfsd; stop_target smbd; stop_target iscsi; rm -f "$RUN/contour.pid"; exit 0; }
trap cleanup TERM INT

# --- supervisor loop ----------------------------------------------------------
while true; do
  for t in nfsd smbd iscsi; do target_running "$t" || { echo "contour: (re)starting $t"; start_target "$t"; }; done

  if [ -f "$RUN/restart-targets" ]; then
    rm -f "$RUN/restart-targets"
    echo "contour: restart-targets requested"
    for t in nfsd smbd iscsi; do stop_target "$t"; sleep 1; done
  fi

  if [ -f "$RUN/verify-now" ]; then
    rm -f "$RUN/verify-now"
    ts=$(date +%Y%m%d-%H%M%S)
    for v in nfs.squfs cifs.squfs iscsi.squfs; do
      echo "verify-gate: $v ..."
      "$BIN/squfs" verify "$IMG/$v" > "$LOGS/verify-$v-$ts.log" 2>&1
      tail -1 "$LOGS/verify-$v-$ts.log" | sed "s/^/verify-gate: $v: /"
    done
    touch "$LOGS/verify-$ts.done"
  fi

  for f in "$RUN"/recreate-*; do
    [ -e "$f" ] || continue
    vol=$(basename "$f" | sed 's/^recreate-//')
    owner=$(vol_owner "$vol")
    rm -f "$f"
    echo "contour: recreate $vol (owner=$owner)"
    [ -n "$owner" ] && stop_target "$owner"
    sleep 1
    rm -f "$IMG/$vol"
    "$BIN/squfs" mkimg "$IMG/$vol" --size 900MiB --label "polygon-${vol%.squfs}" || echo "contour: recreate $vol FAILED"
    [ -n "$owner" ] && start_target "$owner"
  done

  [ -f "$RUN/shutdown" ] && { rm -f "$RUN/shutdown"; cleanup; }
  sleep 2
done
