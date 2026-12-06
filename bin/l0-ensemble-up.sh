#!/bin/bash
# l0-ensemble-up.sh — подъём/снос ансамбля N узлов QNEX OS (mcast-mesh, n-тор) на ai.lan.
# usage: l0-ensemble-up.sh <N> [run_dir]   — поднять N узлов (N ≤ 16)
#        l0-ensemble-up.sh down [run_dir]  — снести ансамбль
set -euo pipefail
OUT=/csj001/projects/QNEX/os-build/qnexos/work/out
NAMES="creep0000-A creep0001-B creep0010-C creep0011-D creep0100-E creep0101-F creep0110-G creep0111-H creep1000-I creep1001-J creep1010-K creep1011-L creep1100-M creep1101-N creep1110-O creep1111-P"

if [ "${1:-}" = "down" ]; then
  RUN="${2:-/csj001/projects/QNEX/os-build/qnexos/run/ens}"
  for P in "$RUN"/*.pid; do
    [ -f "$P" ] || continue
    kill "$(cat "$P")" 2>/dev/null && echo "DOWN $(basename "$P" .pid)"
    rm -f "$P"
  done
  exit 0
fi

N="${1:?usage: l0-ensemble-up.sh <N>|down [run_dir]}"
RUN="${2:-/csj001/projects/QNEX/os-build/qnexos/run/ens$N}"
mkdir -p "$RUN"
i=0
for H in $NAMES; do
  [ "$i" -ge "$N" ] && break
  IMG="$OUT/qnexos-v0.3-$H.img"
  [ -f "$IMG" ] || { echo "SKIP $H (нет образа)"; continue; }
  qemu-system-x86_64 -enable-kvm -m 512 -smp 1 \
    -kernel "$OUT/vmlinuz" -initrd "$IMG" \
    -append "console=ttyS0 panic=-1 loglevel=3" \
    -display none -serial "file:$RUN/$H.log" \
    -netdev socket,id=n0,mcast=239.77.0.1:47000 -device e1000,netdev=n0 \
    -daemonize -pidfile "$RUN/$H.pid" -no-reboot
  echo "UP $H pid=$(cat "$RUN/$H.pid")"
  i=$((i+1))
done
echo "ENSEMBLE-UP N=$i run=$RUN (метрики: l0-qubit-swarm.py $RUN)"
