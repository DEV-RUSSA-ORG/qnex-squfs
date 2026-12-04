#!/bin/bash
# l0-reproduce.sh — размножение нулевого слоя RT_Core QNEX OS (АФП, протокол П2).
# Образ -> целевой узел -> self-test (DOMAIN-MATRIX 8/8 + LINK-SELFTEST) -> регистрация.
# usage: l0-reproduce.sh [local|ai.lan|<ssh-host>] [image]
set -u
TARGET="${1:-local}"
IMG="${2:-localhost/qnex/rtcore:0.4}"
REG=/swarm/registry/instances.jsonl
TS="$(date -Iseconds)"

echo "== L0-REPRODUCE: $IMG -> $TARGET =="
if [ "$TARGET" = "local" ]; then
  podman image exists "$IMG" || { echo "REPRODUCE-FAIL: нет образа $IMG"; exit 1; }
  R1=$(podman run --rm --entrypoint /opt/qnex/bin/domain_matrix "$IMG" | tail -1)
  R2=$(podman run --rm --entrypoint /opt/qnex/bin/qnex_link "$IMG" selftest)
else
  command -v podman >/dev/null || { echo "REPRODUCE-FAIL: нет podman на devpc000"; exit 1; }
  podman save "$IMG" | gzip | ssh -o ConnectTimeout=15 "$TARGET" 'gunzip | podman load' || {
    echo "REPRODUCE-FAIL: передача образа"; exit 1; }
  R1=$(ssh "$TARGET" "podman run --rm --entrypoint /opt/qnex/bin/domain_matrix $IMG | tail -1")
  R2=$(ssh "$TARGET" "podman run --rm --entrypoint /opt/qnex/bin/qnex_link $IMG selftest")
fi

echo "matrix: $R1"
echo "link:   $R2"
if [ "$R1" = "DOMAIN-MATRIX-OK 8/8" ] && [ "$R2" = "LINK-SELFTEST-OK" ]; then
  mkdir -p "$(dirname "$REG")"
  printf '{"ts":"%s","target":"%s","image":"%s","matrix":"8/8","link":"selftest-ok","event":"l0-reproduce"}\n' \
    "$TS" "$TARGET" "$IMG" >> "$REG"
  echo "L0-REPRODUCE-OK target=$TARGET (зарегистрировано в $REG)"
else
  echo "L0-REPRODUCE-FAIL"
  exit 1
fi
