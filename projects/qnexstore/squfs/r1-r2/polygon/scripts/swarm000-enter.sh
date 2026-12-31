#!/bin/bash
# polygon contour (stage7) — persistent launcher for swarm000.
# Self-reexecs into a user namespace (map root + new mount ns), detached from
# the calling session (setsid + nohup) so the contour survives ssh logout.
# Usage: swarm000-enter.sh [start|stop|status]
set -u
CMD=${1:-start}
RUN=$HOME/squfs-stage7/run
BODY=$HOME/squfs-stage7/scripts/swarm000-contour.sh
case "$CMD" in
  start)
    if [ -f "$RUN/contour.pid" ] && kill -0 "$(cat "$RUN/contour.pid")" 2>/dev/null; then
      echo "contour already running pid=$(cat "$RUN/contour.pid")"; exit 0
    fi
    setsid nohup unshare -Urm --propagation private bash "$BODY" >"$HOME/squfs-stage7/logs/contour.log" 2>&1 < /dev/null &
    echo $! > "$RUN/contour.pid"
    sleep 2
    cat "$HOME/squfs-stage7/logs/contour.log"
    echo "contour pid=$(cat "$RUN/contour.pid")"
    ;;
  stop)
    touch "$RUN/shutdown"
    sleep 4
    if [ -f "$RUN/contour.pid" ] && kill -0 "$(cat "$RUN/contour.pid")" 2>/dev/null; then
      kill -TERM "$(cat "$RUN/contour.pid")" 2>/dev/null
      rm -f "$RUN/contour.pid"
    fi
    echo "contour stopped (tmpfs and mount ns released with the body)"
    ;;
  status)
    for n in contour nfsd smbd iscsi; do
      [ -f "$RUN/$n.pid" ] && kill -0 "$(cat "$RUN/$n.pid")" 2>/dev/null && echo "$n: running pid=$(cat "$RUN/$n.pid")" || echo "$n: down"
    done
    ss -lnt 2>/dev/null | grep -E '22049|21445|23260' || true
    ;;
  *) echo "usage: $0 [start|stop|status]"; exit 2;;
esac
