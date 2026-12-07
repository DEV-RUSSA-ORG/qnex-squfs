#!/bin/bash
# gen-context.sh — дайджест состояния проекта для qnex.ai (промпт FE) + синк журналов на ai.lan.
# Таймер roj-context-sync (10 мин, devpc000). Приказ Повелителя 2026-12-05: «LLM должна быть в курсе».
set -u
T=/csj001/projects/QNEX/tasks/A0000
OUT=/swarm/artifacts/qnex-frontend/context.md
mkdir -p /swarm/context
{
  echo "# Состояние проекта QNEX (автосводка $(date '+%Y-%m-%d %H:%M'))"
  echo
  echo "## ГЛАВНОЕ СЕЙЧАС (последние записи журнала)"
  grep '^## \|^Дополнение' "$T/REPORT.md" | tail -8
  grep -m1 'ЭТАП ЭВОЛЮЦИИ' "$T/STATUS.md" | cut -c1-400
  echo
  echo "## ТОЧНЫЕ ПУТИ (для run_command на ai.lan; НЕ выдумывать другие)"
  echo "/swarm/context/STATUS.md /swarm/context/REPORT.md /swarm/context/KNOWLEDGE.md /swarm/context/EVOLUTION-4.md /swarm/const/domains-hosts.md"
  echo "Команды-примеры: grep -i 'эволюц' /swarm/context/STATUS.md | tail -5 ; tail -60 /swarm/context/REPORT.md"
  echo
  sed -n '/## Точка входа/,/## Открытые пункты/p' "$T/STATUS.md" | head -30
  echo
  echo "## Последние записи журнала (REPORT.md, хвост)"
  tail -45 "$T/REPORT.md"
} > "$OUT.tmp" && mv "$OUT.tmp" "$OUT"
# журналы — на ai.lan (цель run_command): модель ищет grep'ом
timeout 40 ssh -o BatchMode=yes -o ConnectionAttempts=2 ai.lan 'mkdir -p /swarm/context' 2>/dev/null
timeout 60 rsync -az --timeout=20 -e 'ssh -o BatchMode=yes -o ConnectionAttempts=2' \
  "$T/STATUS.md" "$T/REPORT.md" "$T/KNOWLEDGE.md" ai.lan:/swarm/context/
timeout 30 scp -q -o BatchMode=yes "/home/sme/Downloads/Ход эволюции №4.md" ai.lan:/swarm/context/EVOLUTION-4.md 2>/dev/null 2>/dev/null
# дайджест — на оба FE (в системный промпт приложения)
for FE in ai.russa.org qnexai.org; do
  timeout 30 scp -q -o BatchMode=yes -o ConnectTimeout=8 "$OUT" "$FE":/opt/qnex-frontend/context.md 2>/dev/null \
    && timeout 20 ssh -o BatchMode=yes "$FE" 'chown qnex:qnex /opt/qnex-frontend/context.md' 2>/dev/null
done
echo "context: $(wc -c < "$OUT") bytes, sync done $(date +%H:%M)"
