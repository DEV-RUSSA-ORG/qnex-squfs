#!/bin/bash
# l0-after-reboot.sh — восстановление роя после перезагрузки devpc000 (одна команда).
set -u
echo "== РОЙ: восстановление после перезагрузки =="
echo "-- таймеры systemd --user (автостарт):"
systemctl --user list-timers --no-pager 2>/dev/null | grep -cE 'roj|qnex|zerling' | xargs echo "  активных таймеров:"
echo "-- туннель kimi-vpn:"
systemctl --user is-active kimi-vpn-tunnel.service 2>/dev/null
echo "-- noVNC стенд:"
pgrep -f 'websockify.*6080' >/dev/null && echo "  up (:6080)" || echo "  down — поднять: /csj001/projects/QNEX/os-build/novnc-web/start-stand.sh &"
echo "-- VM-рой QNEX OS:"
pgrep -c qemu-system-x86_64 2>/dev/null | xargs echo "  qemu процессов:" || echo "  0 (поднять без creep000: SKIP0=1 /swarm/bin/l0-swarm-up.sh N)"
echo "-- git /swarm:"
git -C /swarm log --oneline -1
echo "-- ISO для флешки:"
ls -la /csj001/projects/QNEX/os-build/qnexos/work/out/qnexos-v0.3.iso 2>/dev/null | awk '{print "  "$5" B  "$9}'
echo "== готов к работе =="
