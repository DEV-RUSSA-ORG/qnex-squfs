#!/bin/bash
# l0-key-issue.sh — выдача ключа Роя (мастер link.key) узлу/образу (приказ 2026-12-05).
# Мастер-ключ: /swarm/credentials/swarm-link.key (git-ignored, mode 600).
# usage:
#   l0-key-issue.sh fingerprint          — отпечаток мастер-ключа (sha256, для сверки)
#   l0-key-issue.sh inject <initrd.img>  — вписать мастер-ключ в образ initramfs (etc/qnex/link.key)
#   l0-key-issue.sh rotate               — новый мастер-ключ (старый -> .bak-<ts>)
set -euo pipefail
KEY=/swarm/credentials/swarm-link.key
CMD="${1:?usage: l0-key-issue.sh fingerprint|inject <initrd.img>|rotate}"

case "$CMD" in
  fingerprint)
    [ -f "$KEY" ] || { echo "ISSUE-FAIL: нет $KEY"; exit 1; }
    echo "SWARM-KEY-FP: $(sha256sum "$KEY" | awk '{print $1}')"
    ;;
  inject)
    IMG="${2:?usage: l0-key-issue.sh inject <initrd.img>}"
    [ -f "$KEY" ] || { echo "ISSUE-FAIL: нет $KEY"; exit 1; }
    [ -f "$IMG" ] || { echo "ISSUE-FAIL: нет $IMG"; exit 1; }
    T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
    ( cd "$T" && zcat "$IMG" | cpio -id --quiet 2>/dev/null )
    [ -d "$T/etc/qnex" ] || { echo "ISSUE-FAIL: в образе нет etc/qnex"; exit 1; }
    cp "$KEY" "$T/etc/qnex/link.key"; chmod 600 "$T/etc/qnex/link.key"
    ( cd "$T" && find . | cpio -o -H newc --quiet 2>/dev/null | gzip -9 ) > "$IMG.issued"
    mv "$IMG.issued" "$IMG"
    echo "ISSUE-OK: мастер-ключ вписан в $IMG (fp: $(sha256sum "$KEY" | awk '{print substr($1,1,16)}')…)"
    ;;
  rotate)
    [ -f "$KEY" ] && cp "$KEY" "$KEY.bak-$(date +%Y%m%d-%H%M%S)"
    head -c 32 /dev/urandom > "$KEY"; chmod 600 "$KEY"
    echo "ISSUE-ROTATE-OK: новый мастер-ключ (старый сохранён .bak). Пересоберите ISO (l0-mkos.sh)."
    ;;
  *) echo "usage: l0-key-issue.sh fingerprint|inject <initrd.img>|rotate"; exit 2 ;;
esac