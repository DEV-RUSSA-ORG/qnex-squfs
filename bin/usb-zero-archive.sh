#!/bin/bash
# usb-zero-archive.sh — обнуление USB-накопителя devpc000 и подготовка носителя
# архивов задач Роя (автовосстановление, SEC-1). Приказ Повелителя Роя 2026-12-04.
# Запуск: sudo bash /swarm/bin/usb-zero-archive.sh [--full]
#   без флага — wipefs + обнуление первых 256 МиБ (быстро);
#   --full    — полное обнуление всего носителя (долго, ~15-30 мин).
set -euo pipefail
DEV=/dev/sda

# --- предохранители (анти-ошибка адреса, D9) ---
[ -b "$DEV" ] || { echo "СТОП: $DEV отсутствует"; exit 1; }
[ "$(cat /sys/block/sda/removable)" = "1" ] || { echo "СТОП: $DEV не съёмный"; exit 1; }
sectors=$(cat /sys/block/sda/size); gb=$((sectors / 2 / 1024 / 1024))
[ "$gb" -ge 25 ] && [ "$gb" -le 32 ] || { echo "СТОП: размер ${gb}G вне 25–32G"; exit 1; }
model=$(cat /sys/block/sda/device/model 2>/dev/null | tr -d ' ')
echo "цель: $DEV (${gb}G, модель '$model')"
lsblk -no LABEL "${DEV}1" 2>/dev/null | grep -q 'Fedora-WS-Live' \
  || { echo "СТОП: метка раздела не Fedora-WS-Live — не та флешка?"; exit 1; }

echo "== обнуление =="
umount "${DEV}1" "${DEV}2" 2>/dev/null || true
wipefs -a "$DEV"
if [ "${1:-}" = "--full" ]; then
  dd if=/dev/zero of="$DEV" bs=4M status=progress conv=fsync
else
  dd if=/dev/zero of="$DEV" bs=4M count=64 status=none conv=fsync
fi

echo "== файловая система: ext4, LABEL=ARCHIVE (цель roj-archive.sh) =="
mkfs.ext4 -q -F -L ARCHIVE "$DEV"

echo "== монтирование от пользователя sme =="
runuser -u sme -- udisksctl mount -b "$DEV" || { echo "СТОП: не смонтировался"; exit 1; }
MNT=$(findmnt -no TARGET "$DEV")
[ -n "$MNT" ] || { echo "СТОП: точка монтирования не найдена"; exit 1; }
mkdir -p "$MNT/swarm"
chown -R sme:sme "$MNT/swarm"

echo "== первый архив задач (SEC-1) =="
runuser -u sme -- /swarm/bin/roj-archive.sh
echo "== ГОТОВО: носитель $MNT, автовосстановление — roj-archive.timer (ежедневно) =="
