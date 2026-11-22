#!/usr/bin/env bash
# bootstrap-swarm.sh — П2: протокол воспроизводимости Разума Улья (policy/mind.md).
# Воспроизводит квант Роя на любой Linux-подобной системе.
# Использование: bootstrap-swarm.sh --from <host> [--root /swarm] [--owner sarm]
#            или: bootstrap-swarm.sh --from-tar <swarm-dist.tgz> [--root /swarm]
set -euo pipefail

ROOT="/swarm"; SRC=""; TAR=""; OWNER=""
usage(){ echo "Использование: $0 --from <host> | --from-tar <file.tgz> [--root /swarm] [--owner <user>]"; exit 1; }
[ $# -ge 1 ] || usage
while [ $# -gt 0 ]; do
  case "$1" in
    --from) SRC="$2"; shift 2;;
    --from-tar) TAR="$2"; shift 2;;
    --root) ROOT="$2"; shift 2;;
    --owner) OWNER="$2"; shift 2;;
    *) usage;;
  esac
done
[ -n "$OWNER" ] || OWNER="${SUDO_USER:-$USER}"

echo "[bootstrap] П2.0 предусловия"
for c in bash ssh rsync curl; do
  command -v "$c" >/dev/null || { echo "[bootstrap] FAIL: нет $c"; exit 1; }
done

echo "[bootstrap] П2.1 сота $ROOT (владелец $OWNER)"
mkdir -p "$ROOT"
CORE=(AGENTS.md policy bin bus busds queue audit zerlings reports)
if [ -n "$SRC" ]; then
  echo "[bootstrap] П2.2 дистрибутив rsync с $SRC"
  for z in "${CORE[@]}"; do
    rsync -az --mkpath --timeout=30 "$SRC/swarm/$z/" "$ROOT/$z/" 2>/dev/null \
      || rsync -az --mkpath --timeout=30 "$SRC/$z/" "$ROOT/$z/"
  done
elif [ -n "$TAR" ]; then
  echo "[bootstrap] П2.2 дистрибутив из $TAR"
  tar -xzf "$TAR" -C "$ROOT" --strip-components=1
else
  usage
fi

echo "[bootstrap] П2.3 структура соты"
mkdir -p "$ROOT"/bus/inbox/{any,devpc000,devpc001,hub,ai.lan,qnexai-org} \
         "$ROOT"/bus/{claims,done,processed} \
         "$ROOT"/busds/inbox/{any,ai.lan-ds} "$ROOT"/busds/{claims,done} \
         "$ROOT"/queue/{inbox,claims,done,reports} \
         "$ROOT"/policy/{changes,env,inbox} \
         "$ROOT"/{audit,zerlings,reports,bin}
chown -R "$OWNER:$OWNER" "$ROOT" 2>/dev/null || sudo -n chown -R "$OWNER:$OWNER" "$ROOT"
chmod +x "$ROOT/bin/zerlingd.sh" 2>/dev/null || true

echo "[bootstrap] П2.4 Kimi Code"
if ! command -v kimi >/dev/null 2>&1 && [ ! -x "$HOME/.kimi-code/bin/kimi" ]; then
  curl -fsSL https://code.kimi.com/kimi-code/install.sh | bash
fi

echo "[bootstrap] П2.5 self-check (policy/mind.md п. 7)"
rc=0
[ -f "$ROOT/AGENTS.md" ]            && echo "  OK AGENTS.md"        || { echo "  FAIL AGENTS.md"; rc=1; }
[ -x "$ROOT/bin/zerlingd.sh" ]      && echo "  OK zerlingd"         || { echo "  FAIL zerlingd"; rc=1; }
{ command -v kimi >/dev/null 2>&1 || [ -x "$HOME/.kimi-code/bin/kimi" ]; } \
                                    && echo "  OK kimi"             || { echo "  FAIL kimi"; rc=1; }
[ -w "$ROOT/queue/reports" ]        && echo "  OK отчёты"           || { echo "  FAIL отчёты"; rc=1; }

echo "[bootstrap] П2.6 первый heartbeat + тестовый приказ"
SWARM_ROOT="$ROOT" SWARM_NODE="${SWARM_NODE:-$(hostname -s 2>/dev/null || hostname)}" \
  timeout 300 bash "$ROOT/bin/zerlingd.sh" || true
printf -- '---\nid: bootstrap-%s\ntarget: any\nissuer: bootstrap\nstatus: new\n---\nТестовый приказ bootstrap: записать в done/<id>/REPORT.md одну строку «BOOTSTRAP_OK $(hostname) $(date -Is)».\n' \
  "$(date +%Y%m%d-%H%M%S)" > "$ROOT/bus/inbox/any/bootstrap-$(date +%Y%m%d-%H%M%S).md"
SWARM_ROOT="$ROOT" SWARM_NODE="${SWARM_NODE:-$(hostname -s 2>/dev/null || hostname)}" \
  timeout 300 bash "$ROOT/bin/zerlingd.sh" || true

[ "$rc" -eq 0 ] && echo "[bootstrap] СТАБИЛЬНА: квант Роя воспроизведён в $ROOT" \
                || { echo "[bootstrap] FAIL: self-check не пройден"; exit 1; }
