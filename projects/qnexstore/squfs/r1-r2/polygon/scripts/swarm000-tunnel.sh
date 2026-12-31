#!/bin/bash
# polygon contour (stage7) — persistent reverse tunnels swarm000 -> ai.lan.
# 3 parallel ssh channels to lift the transport ceiling (single TCP ssh
# channel starved the matrix: swarm000 stayed 97% idle). ai.lan loopback
# binds only; each channel lands on the same three targets.
# Trust: swarm000 id_ed25519 authorized on ai.lan (ADR-123 D5).
set -u
AI_LAN="sarm@178.76.194.150"
AI_PORT=2023
RUN=$HOME/squfs-stage7/run
LOGS=$HOME/squfs-stage7/logs
export RUN LOGS AI_LAN AI_PORT
mkdir -p "$RUN" "$LOGS"

channel() { # $1=index, then -R triplets as args
  local idx=$1; shift
  while true; do
    ssh -N -p $AI_PORT "$@" \
      -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
      -o ExitOnForwardFailure=yes -o BatchMode=yes \
      "$AI_LAN" >>"$LOGS/tunnel-$idx.log" 2>&1
    echo "$(date '+%F %T') tunnel-$idx exited rc=$?; restarting in 5s" >>"$LOGS/tunnel-$idx.log"
    sleep 5
  done
}
export -f channel

case "${1:-start}" in
  start)
    for i in 0 1 2; do
      if [ -f "$RUN/tunnel-$i.pid" ] && kill -0 "$(cat "$RUN/tunnel-$i.pid")" 2>/dev/null; then
        echo "tunnel-$i already running"; continue
      fi
    done
    setsid nohup bash -c 'channel 0 -R 127.0.0.1:22049:<swarm000-lan-ip>:22049 -R 127.0.0.1:21445:<swarm000-lan-ip>:21445 -R 127.0.0.1:23260:<swarm000-lan-ip>:23260' >/dev/null 2>&1 </dev/null & echo $! > "$RUN/tunnel-0.pid"
    setsid nohup bash -c 'channel 1 -R 127.0.0.1:22050:<swarm000-lan-ip>:22049 -R 127.0.0.1:21446:<swarm000-lan-ip>:21445 -R 127.0.0.1:23261:<swarm000-lan-ip>:23260' >/dev/null 2>&1 </dev/null & echo $! > "$RUN/tunnel-1.pid"
    setsid nohup bash -c 'channel 2 -R 127.0.0.1:22051:<swarm000-lan-ip>:22049 -R 127.0.0.1:21447:<swarm000-lan-ip>:21445 -R 127.0.0.1:23262:<swarm000-lan-ip>:23260' >/dev/null 2>&1 </dev/null & echo $! > "$RUN/tunnel-2.pid"
    sleep 3
    echo "tunnels started (3 channels)"
    ;;
  stop)
    for i in 0 1 2; do [ -f "$RUN/tunnel-$i.pid" ] && kill -TERM "$(cat "$RUN/tunnel-$i.pid")" 2>/dev/null; rm -f "$RUN/tunnel-$i.pid"; done
    pkill -f "ssh -N -p 2023 -R 127.0.0.1:2204[9]" 2>/dev/null
    echo "tunnels stopped"
    ;;
  status)
    for i in 0 1 2; do [ -f "$RUN/tunnel-$i.pid" ] && kill -0 "$(cat "$RUN/tunnel-$i.pid")" 2>/dev/null && echo "tunnel-$i: running" || echo "tunnel-$i: down"; done
    ;;
  *) echo "usage: $0 [start|stop|status]"; exit 2;;
esac
