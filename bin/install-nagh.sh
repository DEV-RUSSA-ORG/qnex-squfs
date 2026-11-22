#!/usr/bin/env bash
# install-nagh.sh — Задача «пользователь nagh» (CHG-2026-11-19-002).
# Исполнение на улье: sudo /swarm/bin/install-nagh.sh
# Идемпотентен. Пароль первичный — из устного/чат-приказа оператора, в файлах не хранится.
set -euo pipefail

log(){ echo "[install-nagh] $*"; }
[ "$(id -u)" -eq 0 ] || { echo "Нужен root: sudo $0"; exit 1; }

read -r -s -p "Первичный пароль nagh (вводится вручную, не сохраняется): " NAGH_PW
echo

# 1. Пользователь
if ! getent passwd nagh >/dev/null; then
  useradd -m -s /bin/bash nagh && log "useradd nagh — ок"
else
  log "nagh уже существует — пропуск useradd"
fi
echo "nagh:${NAGH_PW}" | chpasswd
log "пароль установлен (принудительная смена — в конце установки)"

# 2. Kimi Code в ~nagh (своя установка — чужие токены не трогаем)
if [ ! -x /home/nagh/.kimi-code/bin/kimi ]; then
  runuser -u nagh -- bash -c 'curl -fsSL https://code.kimi.com/kimi-code/install.sh | bash' \
    || runuser -u nagh -- bash -c 'curl -fsSL https://code.kimi.com/kimi-code/install.sh | HTTPS_PROXY=http://127.0.0.1:8118 HTTP_PROXY=http://127.0.0.1:8118 bash' \
    || { log "WARN: установка kimi не удалась — сеть/прокси; повторить позже"; }
else
  log "kimi для nagh уже установлен"
fi

# 3. Обёртки swarm / kimi-vpn (источник: дистрибутив Роя)
install -m 755 /swarm/bin/wrappers/swarm    /usr/local/bin/swarm
install -m 755 /swarm/bin/wrappers/kimi-vpn /usr/local/bin/kimi-vpn
log "обёртки установлены в /usr/local/bin"

# 4. systemd --user туннель (kimi-vpn): ssh -L 8118 -> hub
install -d -m 700 -o nagh -g nagh /home/nagh/.ssh
[ -f /home/nagh/.ssh/id_ed25519 ] || runuser -u nagh -- ssh-keygen -t ed25519 -N "" -f /home/nagh/.ssh/id_ed25519 -q \
  || { log "WARN: ssh-keygen для nagh не выполнен"; }
install -d -m 755 -o nagh -g nagh /home/nagh/.config/systemd/user
cat > /home/nagh/.config/systemd/user/kimi-vpn-tunnel.service <<'UNIT'
[Unit]
Description=kimi-vpn tunnel: 127.0.0.1:8118 -> hub (proxy)
After=network-online.target

[Service]
ExecStart=/usr/bin/ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -L 127.0.0.1:8118:127.0.0.1:8118 sarm@hub.qnexai.ru
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
UNIT
chown nagh:nagh /home/nagh/.config/systemd/user/kimi-vpn-tunnel.service
loginctl enable-linger nagh || true
log "туннель-юнит создан; ДАЛЕЕ: pub-ключ nagh добавить на hub:"
cat /home/nagh/.ssh/id_ed25519.pub

# 5. sshd: порт 60000 + профиль nagh (только TTY, без SOCKS5/NAT-PAT)
cat > /etc/ssh/sshd_config.d/60-nagh.conf <<'SSHD'
# nagh (CHG-2026-11-19-002): доп. порт + изолированный профиль
Port 60000

Match User nagh
    PasswordAuthentication yes
    AllowTcpForwarding no
    AllowAgentForwarding no
    AllowStreamLocalForwarding no
    PermitTunnel no
    X11Forwarding no
    PermitTTY yes
Match all
SSHD
sshd -t && { systemctl reload ssh 2>/dev/null || systemctl reload sshd; } \
  && log "sshd: порт 60000 активен, профиль nagh применён"

# 6. Firewall (не отключаем средства ИБ — только открываем порт при активном ufw)
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  ufw allow 60000/tcp comment 'nagh ssh' && log "ufw: 60000/tcp открыт"
else
  log "ufw неактивен — порт 60000 слушает без фильтра (fail2ban не трогал)"
fi

# 7. Сота nagh
[ -d /swarm/nagh ] && chown -R nagh:nagh /swarm/nagh && chmod 755 /swarm/nagh
# 8. Принудительная смена пароля при первом входе — ПОСЛЕ всех runuser/su-шагов
chage -d 0 nagh && log "chage -d 0: смена пароля при первом входе"
log "готово. Откат: userdel -r nagh; rm /etc/ssh/sshd_config.d/60-nagh.conf; ufw delete allow 60000/tcp; systemctl reload ssh"
