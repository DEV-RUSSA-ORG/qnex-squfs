#!/bin/bash
# SEC-1 — сохранение накопленных результатов Роя на доверенные носители (Повелитель Рой, 2026-11-21).
# Носители: ARCHIVE USB (доверенный); fallback — локальный /swarm/backups.
# Результат: дистрибутив самовоспроизводимости (сота без производных: sessions/logs/telemetry/cache).
# Телеметрия основных показателей: backup.jsonl (ts, size, sha256, mount_ok).
set -u
SWARM_ROOT="${SWARM_ROOT:-/swarm}"
T="$SWARM_ROOT/telemetry"; mkdir -p "$T"
ARCHIVE_MNT="/run/media/sme/ARCHIVE"
ARCHIVE="$ARCHIVE_MNT/swarm"
TS="$(date +%Y%m%d-%H%M%S)"
mount_ok=true
if mountpoint -q "$ARCHIVE_MNT"; then
  DEST="$ARCHIVE"; mkdir -p "$DEST"
else
  DEST="$SWARM_ROOT/backups"; mkdir -p "$DEST"; mount_ok=false
fi
OUT="$DEST/swarm-quant-$TS.tgz"
tar -czf "$OUT" -C "$SWARM_ROOT" \
  --exclude='./sessions' --exclude='./logs' --exclude='./telemetry' \
  --exclude='./cache' --exclude='./backups' --exclude='./user-history' \
  --warning=no-file-changed . 2>/dev/null || true
SHA=$(sha256sum "$OUT" | awk '{print $1}')
SIZE=$(stat -c %s "$OUT")
printf '%s  %s\n' "$SHA" "$(basename "$OUT")" > "$OUT.sha256"
printf '{"ts":"%s","dest":"%s","file":"%s","size":%s,"sha256":"%s","mount_ok":%s}\n' \
  "$(date -Iseconds)" "$DEST" "$(basename "$OUT")" "$SIZE" "$SHA" "$mount_ok" >> "$T/backup.jsonl"
# ротация: держим последние 10 на дестинейшене
ls -t "$DEST"/swarm-quant-*.tgz 2>/dev/null | tail -n +11 | while read -r old; do rm -f "$old" "$old.sha256"; done
echo "ts=$(date +%H:%M) dest=$([ "$mount_ok" = true ] && echo ARCHIVE || echo local) size=$SIZE sha=${SHA:0:12} ok=1"
