#!/bin/bash
# l0-collect.sh — съём результатов live-прогонов QNEX OS с флешки (раздел QNEXDATA, папка QNEX/).
# Запуск в Fedora после возврата: l0-collect.sh [/dev/sda2]
set -u
DEV="${1:-/dev/sda2}"
MNT=/run/media/sme/QNEXDATA
DST=/swarm/telemetry/qnex-live
mkdir -p "$DST"

if ! mount | grep -q " $MNT "; then
  udisksctl mount -b "$DEV" >/dev/null 2>&1 || { echo "COLLECT-FAIL: $DEV не смонтирован (udisksctl)"; exit 1; }
fi
[ -d "$MNT/QNEX" ] || { echo "COLLECT-FAIL: $MNT/QNEX отсутствует (прогонов не было?)"; exit 1; }

cp -rn "$MNT"/QNEX/* "$DST"/ 2>/dev/null
echo "== собрано в $DST =="
ls -lat "$DST" | head -10

# конвертация fb0-скринов в png (по .txt с геометрией)
for f in "$DST"/*.fb0; do
  [ -f "$f" ] || continue
  TXT="${f%.fb0}.txt"; PNG="${f%.fb0}.png"
  [ -f "$TXT" ] && [ ! -f "$PNG" ] || continue
  SIZE=$(sed -n '1p' "$TXT"); BP=$(sed -n '2p' "$TXT")
  W=${SIZE%,*}; H=${SIZE#*,}
  case "$BP" in
    32) FMT=bgra ;; 24) FMT=bgr24 ;; 16) FMT=rgb565le ;; *) FMT=bgra ;;
  esac
  ffmpeg -y -f rawvideo -pix_fmt "$FMT" -s "${W}x${H}" -i "$f" "$PNG" >/dev/null 2>&1 \
    && echo "png: $PNG (${W}x${H}, $FMT)"
done
echo "COLLECT-OK"
