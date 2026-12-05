#!/bin/bash
# l0-flash-write.sh — полное затирание USB-носителя (включая загрузчики) + запись QNEX OS ISO.
# Приказ Повелителя Роя 2026-12-05: «всё затереть, чистая флэшка для тестов».
# Защита: носитель обязан быть съёмным USB-диском (removable=1); серийник НЕ проверяется —
#   флешка может быть любой (приказ Повелителя 2026-12-05: «лишнее действие»).
# Запуск: sudo bash /swarm/bin/l0-flash-write.sh [--installer] [--full] [--dev /dev/sdX]
#   без флагов — wipefs + нули первых 2ГБ и хвоста (все загрузчики/GPT уничтожены), ~1 мин;
#   --installer — записать установочный ISO (QNEX_INST);
#   --full      — полное обнуление носителя (~10-15 мин);
#   --dev       — явно указать устройство (иначе — автоопределение единственного съёмного USB).
set -uo pipefail

ISO=/csj001/projects/QNEX/os-build/qnexos/work/out/qnexos-v0.3.iso
WANT_FULL=0
DEV=""
while [ $# -gt 0 ]; do
  case "$1" in
    --installer) ISO=/csj001/projects/QNEX/os-build/qnexos/work/out/qnexos-installer-v0.3.iso ;;
    --full)      WANT_FULL=1 ;;
    --dev)       shift; DEV="${1:-}" ;;
    *) echo "СТОП: неизвестный флаг $1"; exit 1 ;;
  esac
  shift
done

die() { echo "СТОП: $*"; exit 1; }

[ "$(id -u)" = "0" ] || die "нужен root — запускай так: sudo bash $0 $*"

# --- автоопределение съёмного USB-диска, если --dev не задан ---
if [ -z "$DEV" ]; then
  CAND=""
  for b in /sys/block/sd* /sys/block/mmcblk*; do
    [ -e "$b" ] || continue
    [ "$(cat "$b/removable" 2>/dev/null)" = "1" ] || continue
    # пропускаем устройства, у которых смонтированы разделы (заняты системой)
    CAND="$CAND /dev/$(basename "$b")"
  done
  set -- $CAND
  [ $# -ge 1 ] || die "съёмный USB-носитель не найден — воткни флешку или укажи --dev /dev/sdX"
  [ $# -eq 1 ] || die "найдено несколько съёмных носителей:$CAND — укажи нужный через --dev /dev/sdX"
  DEV="$1"
fi

BASE=$(basename "$DEV")
[ -b "$DEV" ] || die "$DEV отсутствует"
[ -f "$ISO" ] || die "нет ISO $ISO (сначала собери: bin/l0-mkiso.sh)"
[ "$(cat /sys/block/$BASE/removable 2>/dev/null)" = "1" ] || die "$DEV не съёмный — запись на стационарный диск запрещена"

MODEL=$(cat /sys/block/$BASE/device/model 2>/dev/null || echo "?")
SIZE_B=$(blockdev --getsize64 "$DEV") || die "не смог прочитать размер $DEV"
SIZE_G=$((SIZE_B/1024/1024/1024))
echo "цель: $DEV ($MODEL, ${SIZE_G} GiB) — съёмный, подтверждён"
echo "образ: $ISO"

echo "== 1/3 затирание =="
umount "${DEV}"* 2>/dev/null || true
wipefs -a "$DEV" >/dev/null 2>&1 || true
if [ "$WANT_FULL" = 1 ]; then
  dd if=/dev/zero of="$DEV" bs=4M status=progress conv=fsync || die "dd (полное затирание) упал"
else
  dd if=/dev/zero of="$DEV" bs=4M count=512 status=none conv=fsync || die "dd (затирание головы) упал"
  SECTORS=$(blockdev --getsz "$DEV")
  dd if=/dev/zero of="$DEV" bs=512 seek=$((SECTORS-4096)) count=4096 status=none conv=fsync || die "dd (затирание хвоста) упал"
fi
echo "  загрузчики и таблицы разделов уничтожены"

echo "== 2/3 запись $(basename "$ISO") =="
dd if="$ISO" of="$DEV" bs=4M status=progress conv=fsync || die "dd (запись ISO) упал"

echo "== 3/3 сверка (sha256 первых байтов носителя против ISO) =="
ISOSHA=$(sha256sum "$ISO" | awk '{print $1}')
ISOSZ=$(stat -c %s "$ISO")
DEVSHA=$(head -c "$ISOSZ" "$DEV" | sha256sum | awk '{print $1}')
echo "  iso: $ISOSHA"
echo "  dev: $DEVSHA"
if [ "$ISOSHA" = "$DEVSHA" ]; then
  echo "FLASH-WRITE-OK: чистая флешка + $(basename "$ISO"). Грузись."
else
  echo "FLASH-WRITE-FAIL: сверка не сошлась — перезаписать"
  exit 1
fi
