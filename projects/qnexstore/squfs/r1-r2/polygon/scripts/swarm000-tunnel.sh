#!/bin/bash
# polygon contour (stage7) — persistent reverse tunnel swarm000 -> ai.lan.
# Data path for the stress matrix: generators on ai.lan connect 127.0.0.1:22xxx
# on ai.lan; sshd forwards over this single encrypted channel to the targets
# bound on swarm000 LAN IP. Loopback-only binds on ai.lan (no extra exposure).
# Trust: swarm000 id_ed25519 authorized on ai.lan (fact in phase-2 facture, ADR-123 D5).
set -u
AI_LAN="sarm@178.76.194.150"
AI_PORT=2023
RUN=$HOME/squfs-stage7/run
LOGS=$HOME/squfs-stage7/logs
export RUN LOGS AI_LAN AI_PORT
mkdir -p "$RUN" "$LOGS"

start_one() {
  while true; do
    ssh -N -p $AI_PORT \
      -R 127.0.0.1:22049:<swarm000-lan-ip>:22049 \
      -R 127.0.0.1:21445:<swarm000-lan-ip>:21445 \
      -R 127.0.0.1:23260:<swarm000-lan-ip>:23260 \
      -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
      -o ExitOnForwardFailure=yes -o BatchMode=yes \
      "$AI_LAN" >>"$LOGS/tunnel.log" 2>&1
    echo "$(date '+%F %T') tunnel exited rc=$?; restarting in 5s" >>"$LOGS/tunnel.log"
    sleep 5
  done
}

case "${1:-start}" in
  start)
    if [ -f "$RUN/tunnel.pid" ] && kill -0 "$(cat "$RUN/tunnel.pid")" 2>/dev/null; then
      echo "tunnel already running pid=$(cat "$RUN/tunnel.pid")"; exit 0
    fi
    setsid nohup bash -c "$(declare -f start_one); start_one" > /dev/null 2>&1 < /dev/null &
    echo $! > "$RUN/tunnel.pid"
    sleep 3
    tail -2 "$LOGS/tunnel.log" 2>/dev/null
    echo "tunnel pid=$(cat "$RUN/tunnel.pid")"
    ;;
  stop)
    [ -f "$RUN/tunnel.pid" ] && kill -TERM "$(cat "$RUN/tunnel.pid")" 2>/dev/null
    pkill -f "ssh -N -p 2023 -R 127.0.0.1:22049" 2>/dev/null
    rm -f "$RUN/tunnel.pid"
    echo "tunnel stopped"
    ;;
  status)
    [ -f "$RUN/tunnel.pid" ] && kill -0 "$(cat "$RUN/tunnel.pid")" 2>/dev/null && echo "tunnel: running pid=$(cat "$RUN/tunnel.pid")" || echo "tunnel: down"
    ;;
  *) echo "usage: $0 [start|stop|status]"; exit 2;;
esac
