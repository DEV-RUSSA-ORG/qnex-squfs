#!/bin/bash
# l0-flash-write.sh — запись QNEX OS ISO на USB-носитель с ИНТЕРАКТИВНЫМ выбором носителя.
# Приказ Повелителя Роя 2026-12-06: выбор флешки — в процессе исполнения (не через --dev).
# Защита: только съёмные USB-диски; серийник НЕ проверяется (флешка любая, приказ 2026-12-05);
#   носитель с меткой QNEX_BACK (бэкап-флешка) — двойное подтверждение.
# Запуск: sudo bash /swarm/bin/l0-flash-write.sh [--installer|--live] [--full] [--dev /dev/sdX]
#   без флагов — меню выбора образа (если ISO несколько) и меню выбора носителя;
#   --full — полное обнуление носителя перед записью (~10-15 мин);
#   --list — только показать кандидатов и выйти (root не нужен).
set -uo pipefail

DL=/home/sme/Downloads
OUT=/csj001/projects/QNEX/os-build/qnexos/work/out
ISO=""
WANT_FULL=0
DEV=""
LIST_ONLY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --installer) ISO=installer ;;
    --live)      ISO=live ;;
    --full)      WANT_FULL=1 ;;
    --dev)       shift; DEV="${1:-}" ;;
    --list)      LIST_ONLY=1 ;;
    *) echo "СТОП: неизвестный флаг $1"; exit 1 ;;
  esac
  shift
done

die() { echo "СТОП: $*"; exit 1; }

iso_path() { # $1=live|installer -> путь к ISO (Downloads приоритетнее дерева сборки)
  local n="qnexos-v0.3.iso"; [ "$1" = installer ] && n="qnexos-installer-v0.3.iso"
  for d in "$DL" "$OUT"; do [ -f "$d/$n" ] && { echo "$d/$n"; return 0; }; done
  return 1
}

# --- кандидаты: съёмные USB-диски ---
mapfile -t CAND < <(lsblk -d -n -o NAME,RM,TRAN | awk '$2=="1" && $3=="usb" {print "/dev/"$1}')
[ "${#CAND[@]}" -ge 1 ] || die "съёмный USB-носитель не найден — воткни флешку"

echo "== съёмные USB-носители =="
i=0
for c in "${CAND[@]}"; do
  i=$((i+1))
  MODEL=$(lsblk -d -n -o MODEL "$c" 2>/dev/null | xargs)
  SERIAL=$(lsblk -d -n -o SERIAL "$c" 2>/dev/null | xargs)
  SIZE=$(lsblk -d -n -o SIZE "$c" 2>/dev/null | xargs)
  LABELS=$(lsblk -n -o LABEL "$c" 2>/dev/null | xargs)
  echo "  [$i] $c  ${SIZE}  ${MODEL:-?}  s/n:${SERIAL:-?}  ${LABELS:+метки:$LABELS}"
done
[ "$LIST_ONLY" = 1 ] && exit 0

[ "$(id -u)" = "0" ] || die "нужен root — запускай так: sudo bash $0 $*"

# --- выбор носителя ---
if [ -z "$DEV" ]; then
  if [ "${#CAND[@]}" -eq 1 ]; then
    DEV="${CAND[0]}"
    echo "носитель один: $DEV (подтверждение ниже)"
  else
    echo -n "номер носителя для записи [1-${#CAND[@]}]: "
    read -r N
    [[ "$N" =~ ^[0-9]+$ ]] && [ "$N" -ge 1 ] && [ "$N" -le "${#CAND[@]}" ] || die "нет такого номера"
    DEV="${CAND[$((N-1))]}"
  fi
fi

BASE=$(basename "$DEV")
[ -b "$DEV" ] || die "$DEV отсутствует"
[ "$(cat /sys/block/$BASE/removable 2>/dev/null)" = "1" ] || die "$DEV не съёмный — запись на стационарный диск запрещена"

# --- выбор образа ---
if [ -z "$ISO" ]; then
  HAVE_LIVE=$(iso_path live || true); HAVE_INST=$(iso_path installer || true)
  echo "== образы =="
  [ -n "$HAVE_LIVE" ] && echo "  [1] live      ($(basename "$HAVE_LIVE"), $(du -h "$HAVE_LIVE" | cut -f1))"
  [ -n "$HAVE_INST" ] && echo "  [2] installer ($(basename "$HAVE_INST"), $(du -h "$HAVE_INST" | cut -f1))"
  [ -n "$HAVE_LIVE$HAVE_INST" ] || die "ISO не найдены ни в $DL, ни в $OUT"
  echo -n "номер образа: "
  read -r M
  case "$M" in
    1) ISO=live ;;
    2) ISO=installer ;;
    *) die "нет такого номера" ;;
  esac
fi
ISO=$(iso_path "$ISO") || die "ISO не найден (сначала собери: bin/l0-mkiso.sh на ai.lan)"

MODEL=$(lsblk -d -n -o MODEL "$DEV" | xargs)
SERIAL=$(lsblk -d -n -o SERIAL "$DEV" | xargs)
SIZE_B=$(blockdev --getsize64 "$DEV") || die "не смог прочитать размер $DEV"
ISO_B=$(stat -c %s "$ISO")
[ "$SIZE_B" -ge "$ISO_B" ] || die "носитель меньше образа ($((SIZE_B/1024/1024)) MiB < $((ISO_B/1024/1024)) MiB)"

echo
echo "!!! ЗАПИСЬ УНИЧТОЖИТ ВСЁ СОДЕРЖИМОЕ !!!"
echo "  носитель: $DEV  $(lsblk -d -n -o SIZE "$DEV" | xargs)  $MODEL  s/n:$SERIAL"
echo "  образ:    $ISO"
if lsblk -n -o LABEL "$DEV" | grep -q "QNEX_BACK"; then
  echo "  ВНИМАНИЕ: на носителе метка QNEX_BACK (бэкап Роя)!"
  echo -n "  введи WIPE для продолжения: "; read -r W; [ "$W" = "WIPE" ] || die "отменено"
fi
echo -n "  введи имя устройства для подтверждения (например ${BASE}): "
read -r C
[ "$C" = "$BASE" ] || die "подтверждение не совпало — отменено"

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
DEVSHA=$(head -c "$ISO_B" "$DEV" | sha256sum | awk '{print $1}')
echo "  iso: $ISOSHA"
echo "  dev: $DEVSHA"
if [ "$ISOSHA" = "$DEVSHA" ]; then
  echo "FLASH-WRITE-OK: $DEV + $(basename "$ISO"). Грузись."
else
  echo "FLASH-WRITE-FAIL: сверка не сошлась — перезаписать"
  exit 1
fi
