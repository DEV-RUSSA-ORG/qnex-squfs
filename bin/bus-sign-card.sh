#!/usr/bin/env bash
# Подпись карточки шины Роя: HMAC-SHA256 по содержимому без mac:, hex.
# Использование: bus-sign-card.sh <card.md>   (mac: дописывается в конец файла)
set -euo pipefail
f="${1:?usage: bus-sign-card.sh <card.md>}"
key="$HOME/.qnex/keys/bus_signing_devpc000.key"
[ -f "$key" ] || { echo "key not found: $key" >&2; exit 1; }
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
grep -v '^mac: ' "$f" > "$tmp"
mac="$(openssl dgst -sha256 -hmac "$(cat "$key")" "$tmp" | awk '{print $NF}')"
printf 'mac: %s\n' "$mac" >> "$tmp"
cat "$tmp" > "$f"
echo "signed: $f"
