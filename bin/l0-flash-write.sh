#!/bin/bash
# l0-flash-write.sh — полное затирание SanDisk (включая загрузчики) + запись QNEX OS ISO.
# Приказ Повелителя Роя 2026-12-05: «всё затереть, чистая флэшка для тестов».
# Защита: серийник носителя обязан совпасть с SanDisk Повелителя (D9).
# Запуск: sudo bash /swarm/bin/l0-flash-write.sh [--full]
#   без флага — wipefs + нули первых 2ГБ и хвоста (все загрузчики/GPT уничтожены), ~1 мин;
#   --full    — полное обнуление 28.7ГБ (~10-15 мин).
set -euo pipefail
DEV=/dev/sda
ISO=/csj001/projects/QNEX/os-build/qnexos/work/out/qnexos-v0.3.iso
WANT_FULL=0
for A in "$@"; do
  case "$A" in
    --installer) ISO=/csj001/projects/QNEX/os-build/qnexos/work/out/qnexos-installer-v0.3.iso ;;
    --full) WANT_FULL=1 ;;
  esac
done
WANT=0501fe53518408ebd8be62a954a3ab707be47ae00b886d0b91555c4cbc17fdab7489000000000000000000002ff60797ff9e0c108a558107c9a6e09c

[ -b "$DEV" ] || { echo "СТОП: $DEV отсутствует"; exit 1; }
[ -f "$ISO" ] || { echo "СТОП: нет ISO $ISO"; exit 1; }
SERIAL=$(udevadm info --query=property --name="$DEV" 2>/dev/null | grep ^ID_SERIAL_SHORT= | cut -d= -f2)
[ "$SERIAL" = "$WANT" ] || { echo "СТОП: серийник не совпал (${SERIAL:0:24}…) — не тот носитель"; exit 1; }
[ "$(cat /sys/block/sda/removable)" = "1" ] || { echo "СТОП: $DEV не съёмный"; exit 1; }
echo "цель подтверждена: SanDisk Ultra, серийник …${SERIAL: -16}"

echo "== 1/3 затирание =="
umount "${DEV}"* 2>/dev/null || true
wipefs -a "$DEV" >/dev/null 2>&1 || true
if [ "$WANT_FULL" = 1 ]; then
  dd if=/dev/zero of="$DEV" bs=4M status=progress conv=fsync
else
  dd if=/dev/zero of="$DEV" bs=4M count=512 status=none conv=fsync
  SIZE=$(blockdev --getsz "$DEV")
  dd if=/dev/zero of="$DEV" bs=512 seek=$((SIZE-4096)) count=4096 status=none conv=fsync
fi
echo "  загрузчики и таблицы разделов уничтожены"

echo "== 2/3 запись $(basename "$ISO") =="
dd if="$ISO" of="$DEV" bs=4M status=progress conv=fsync

echo "== 3/3 сверка (sha256 первых байтов носителя против ISO) =="
ISOSHA=$(sha256sum "$ISO" | awk '{print $1}')
ISOSZ=$(stat -c %s "$ISO")
DEVSHA=$(head -c "$ISOSZ" "$DEV" | sha256sum | awk '{print $1}')
echo "  iso: $ISOSHA"
echo "  dev: $DEVSHA"
if [ "$ISOSHA" = "$DEVSHA" ]; then
  echo "FLASH-WRITE-OK: чистая флешка + QNEX OS v0.3. Грузись."
else
  echo "FLASH-WRITE-FAIL: сверка не сошлась — перезаписать"
  exit 1
fi
