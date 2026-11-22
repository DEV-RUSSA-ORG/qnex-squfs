#!/bin/bash
# L0-CONTROL — передача контроля Повелителю Роя по кодовой фразе (Приказ.7).
# enroll:   рой выпускает одноразовый код в файл 600 ВНЕ соты (~/.roj/enroll/l0.code), TTL 900 с.
# derive:   Повелитель локально превращает код в ed25519-пару (scrypt+соль-константа).
# register: рой вносит публичный ключ в registry/instances.jsonl и ВЫЖИГАЕТ код.
# burn:     принудительное сожжение кода.
# Правило: код НИКОГДА не выводится в чат/журналы — только путь к файлу.
set -euo pipefail
SWARM_ROOT="${SWARM_ROOT:-/swarm}"
ENROLL_DIR="$HOME/.roj/enroll"
L0_SALT="ROJ-L0-CONTROL-v1"
TTL=900

die() { echo "l0-control: $*" >&2; exit 1; }

cmd_enroll() {
  mkdir -p "$ENROLL_DIR"; chmod 700 "$ENROLL_DIR"
  local f="$ENROLL_DIR/l0.code"
  if [ -f "$f" ] && [ -s "$f" ]; then
    local age=$(( $(date +%s) - $(stat -c %Y "$f") ))
    [ "$age" -lt "$TTL" ] && { echo "ACTIVE: $f (TTL осталось $((TTL-age))с, one-time)"; return 0; }
  fi
  rm -f "$f"
  ( umask 077; python3 - <<'PY' > "$f"
import secrets, base64, sys
sys.stdout.write(base64.b32encode(secrets.token_bytes(15)).decode().rstrip("=") + "\n")
PY
  )
  echo "code issued: $f"
  echo "TTL ${TTL}s, one-time. Читайте ЛОКАЛЬНО (cat $f); в чат не вставлять."
}

cmd_derive() { # выполняет Повелитель (локально, ввод кода скрыт)
  python3 -c "import cryptography" 2>/dev/null || {
    echo "нужна библиотека cryptography; установка без root:" >&2
    echo "  python3 -m pip install --user cryptography" >&2
    exit 1; }
  local code
  read -rs -p "Введите L0-код (не отображается): " code; echo
  [ "${#code}" -ge 16 ] || die "код слишком короткий"
  local out="$HOME/.roj/l0"
  mkdir -p "$out"; chmod 700 "$out"
  python3 - "$code" "$L0_SALT" "$out" <<'PY'
import os, sys
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
code, salt, outdir = sys.argv[1], sys.argv[2].encode(), sys.argv[3]
seed = Scrypt(salt=salt, length=32, n=2**18, r=8, p=1).derive(code.encode())
k = Ed25519PrivateKey.from_private_bytes(seed)
kf = os.path.join(outdir, "l0_ed25519")
with open(kf, "wb") as f:
    f.write(k.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()))
os.chmod(kf, 0o600)
pub = k.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                  serialization.PublicFormat.OpenSSH)
with open(kf + ".pub", "w") as f:
    f.write(pub.decode() + " l0-root\n")
os.chmod(kf + ".pub", 0o644)
print("OK. Публичный ключ (прислать Рою для register):")
print(pub.decode())
PY
  ssh-keygen -lf "$out/l0_ed25519" >/dev/null && echo "selftest: ключ читается OpenSSH"
}

cmd_register() { # $1 = путь к .pub (или inline-ключ) — выполняет Рой
  [ $# -ge 1 ] || die "register <pubkey-file | pubkey-string>"
  local pub
  if [ -f "$1" ]; then pub="$(cat "$1")"; else pub="$1"; fi
  case "$pub" in
    "ssh-ed25519 "*) ;;
    *) die "не ed25519-публичный ключ" ;;
  esac
  local ts; ts="$(date -Iseconds)"
  python3 - "$SWARM_ROOT/registry/instances.jsonl" "$pub" "$ts" <<'PY'
import json, sys
reg, pub, ts = sys.argv[1], sys.argv[2], sys.argv[3]
rows = [json.loads(l) for l in open(reg) if l.strip()]
for r in rows:
    if r["id"] == "L0-swarm-master":
        r["id_key"] = pub.split()[1]
        r["trust"] = "key-bound"
        r["status"] = "active"
        r["note"] = "ed25519 L0; церемония " + ts
        break
else:
    rows.append({"id":"L0-swarm-master","class":"sovereign","node":"any",
                 "trust":"key-bound","id_key":pub.split()[1],
                 "issued_by":"self","status":"active",
                 "note":"корневой ключ Повелителя Роя; церемония "+ts})
tmp = reg + ".tmp"
with open(tmp, "w") as f:
    for r in rows:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")
os_rename = __import__("os").rename
os_rename(tmp, reg)
print("registry updated: L0-swarm-master id_key=" + pub.split()[1][:16] + "…")
PY
  cmd_burn
  echo "control transferred: L0 key-bound, enroll code burned."
}

cmd_burn() {
  rm -f "$ENROLL_DIR/l0.code" && echo "enroll code burned"
}

cmd_status() {
  if [ -f "$ENROLL_DIR/l0.code" ]; then
    echo "enroll: ACTIVE (TTL $(( TTL - $(date +%s) + $(stat -c %Y "$ENROLL_DIR/l0.code") ))с)"
  else
    echo "enroll: none"
  fi
  grep -o '"id":"L0-swarm-master"[^}]*"trust":"[^"]*"' "$SWARM_ROOT/registry/instances.jsonl" 2>/dev/null | head -1 || echo "registry: L0 not bound"
}

case "${1:-}" in
  enroll)  cmd_enroll ;;
  derive)  cmd_derive ;;
  register) shift; cmd_register "$@" ;;
  burn)    cmd_burn ;;
  status)  cmd_status ;;
  *) die "usage: l0-control.sh {enroll|derive|register <pub>|burn|status}" ;;
esac
