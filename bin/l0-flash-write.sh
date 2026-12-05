#!/bin/bash
# l0-flash-write.sh — полное затирание USB-носителя (включая загрузчики) + запись QNEX OS ISO.
# Приказ Повелителя Роя 2026-12-05: «всё затереть, чистая флэшка для тестов».
# Защита: носитель обязан быть съёмным (removable=1); серийник НЕ проверяется —
#   флешка может быть любой (приказ Повелителя 2026-12-05: «лишнее действие»).
# Запуск: sudo bash /swarm/bin/l0-flash-write.sh [--installer] [--full]
#   без флагов — wipefs + нули первых 2ГБ и хвоста (все загрузчики/GPT уничтожены), ~1 мин;
#   --installer — записать установочный ISO (QNEX_INST);
#   --full    — полное обнуление носителя (~10-15 мин).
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

[ -b "$DEV" ] || { echo "СТОП: $DEV отсутствует"; exit 1; }
[ -f "$ISO" ] || { echo "СТОП: нет ISO $ISO"; exit 1; }
[ "$(cat /sys/block/sda/removable)" = "1" ] || { echo "СТОП: $DEV не съёмный — запись на стационарный диск запрещена"; exit 1; }
MODEL=$(cat /sys/block/sda/device/model 2>/dev/null)
SERIAL=$(udevadm info --query=property --name="$DEV" 2>/dev/null | grep ^ID_SERIAL_SHORT= | cut -d= -f2)
SIZE_G=$(blockdev --getsize64 "$DEV" 2>/dev/null)
echo "цель: $DEV ($MODEL, $((SIZE_G/1024/1024/1024)) GiB, серийник …${SERIAL: -12}) — съёмный, подтверждён"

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
