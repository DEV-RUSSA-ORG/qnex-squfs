#!/usr/bin/env bash
# Зерлинг-демон узла: приём приказов из /swarm/bus, исполнение, heartbeat.
# v2026-11-22: (1) Т3.13 фаза 1 — опциональный HMAC mac: до claim;
#              (2) dispatch-развязка — спавн в фоне, очередь не блокируется зависшим исполнителем;
#              (3) потолок параллелизма спавнов KIMI_CAP.
set -u
NODE="${SWARM_NODE:-$(hostname -s 2>/dev/null || hostname)}"  # D9: имя узла ≡ hostname
ROOT="${SWARM_ROOT:-/swarm}"  # SWARM_ROOT: песочницы и bootstrap-тесты
BUS="${ZBUS:-$ROOT/bus}"
Z="$ROOT/zerlings"
KIMI_CAP="${KIMI_CAP:-2}"
export KIMI_CODE_HOME="$ROOT"
export PATH="$HOME/.kimi-code/bin:$PATH"
export KIMI_CODE_TRUST_WORKSPACE=1
# Провайдер параллельного роя (например DeepSeek): файл подключается через ZPROV (с экспортом)
[ -n "${ZPROV:-}" ] && [ -f "$ZPROV" ] && { set -a; . "$ZPROV"; set +a; }
mkdir -p "$Z" "$BUS/done" "$BUS/processed" "$BUS/claims" "$BUS/inbox/any"
beat(){ printf 'node: %s\npid: %s\nts: %s\nstate: %s\n' "$NODE" "$$" "$(date -Is)" "$1" > "$Z/$NODE.yaml.tmp" && mv "$Z/$NODE.yaml.tmp" "$Z/$NODE.yaml"; }
log(){ echo "$(date -Is) $*" >> "$ROOT/audit/zerling-$NODE.log"; }
beat idle
shopt -s nullglob
for f in "$BUS"/inbox/any/*.md "$BUS"/inbox/"$NODE"/*.md; do
  id="$(basename "$f" .md)"
  claim="$BUS/claims/$id.$NODE"
  [ -e "$claim" ] && continue
  # потолок параллелизма: зависшие спавны не копятся бесконечно
  n="$(pgrep -fc 'kimi -p' 2>/dev/null || true)"; n="${n:-0}"
  if [ "$n" -ge "$KIMI_CAP" ]; then log "BUSY cap=$KIMI_CAP running=$n, $id отложен"; beat idle; continue; fi
  printf 'node: %s\npid: %s\nclaimed_at: %s\n' "$NODE" "$$" "$(date -Is)" > "$claim"
  beat "running:$id"
  log "CLAIM $id"
  # Т3.13 (фаза 1, МОСТ): mac: опционален; HMAC-SHA256 от ключа узла, проверка до исполнения
  if grep -q '^mac: ' "$f" 2>/dev/null; then
    cardmac="$(sed -n 's/^mac:[[:space:]]*//p' "$f" | tr -d '[:space:]')"
    calc="$(grep -v '^mac: ' "$f" | openssl dgst -sha256 -hmac "$(cat "$HOME/.qnex/keys/bus_signing_devpc000.key" 2>/dev/null)" 2>/dev/null | awk '{print $NF}')"
    if [ -z "$calc" ] || [ "$cardmac" != "$calc" ]; then
      out="$BUS/done/$id"; mkdir -p "$out"
      printf 'REJECTED: mac mismatch or key unreadable (Т3.13 phase 1)\n' > "$out/REJECTED.md"
      echo "status: rejected-mac" >> "$claim"
      log "REJECTED-MAC $id"
      mv "$f" "$BUS/processed/" 2>/dev/null || rm -f "$f"
      beat idle
      continue
    fi
    log "SIGNED-OK $id"
  else
    log "UNSIGNED $id"
  fi
  out="$BUS/done/$id"; mkdir -p "$out"
  # dispatch-развязка: карточка уходит в processed сразу, спавн — в фоне
  mv "$f" "$BUS/processed/" 2>/dev/null || rm -f "$f"
  pf="$BUS/processed/$id.md"
  (
    if cd "$ROOT" && timeout 1800 kimi -p "Приказ Роя: файл $pf. Прочитай его и выполни. Соблюдай /swarm/policy/global.md и матрицу среды узла $NODE (см. /swarm/policy/env/). Результат и отчёт сохрани в $out/ (REPORT.md — обязателен). Операции уровня YELLOW — только с change-записью; RED — остановись и зафиксируй причину в $out/STOPPED.md." > "$out/kimi.log" 2>&1; then
      echo "status: done" >> "$claim"
      log "DONE $id"
    else
      rc=$?
      echo "status: error" >> "$claim"
      log "ERROR $id (exit=$rc)"
    fi
  ) &
  disown
  log "DISPATCHED $id"
  beat idle
done
exit 0
