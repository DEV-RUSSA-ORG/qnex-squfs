# qnex.ai Front End (ai.russa.org)

Стек: nginx :80 → app.py (127.0.0.1:8080, stdlib) → SSH-туннель 127.0.0.1:11434 → ollama qwen3:8b на ai.lan.

## Файлы
- `app.py` → `/opt/qnex-frontend/app.py` (логин + чат; сессии в памяти, TTL 12ч)
- `users.json` → `/opt/qnex-frontend/users.json` (salt+sha256; plaintext-паролей нет нигде)
- `qnex-frontend.service`, `qnex-tunnel.service` → `/etc/systemd/system/`
- `qnex.conf` → `/etc/nginx/conf.d/qnex.conf`

## Пользователи
SubbotinMaksim, NagrebaAndrey (пароли — у Повелителя Роя; хранятся только salted-хэши).

## Администратор
Веб-админки НЕТ. Учётка администратора — «неизвестно»: изменения только через текущий
или новый сеанс Kimi Code (SSH на ai.russa.org, ключ devpc000). Процедура изменений:
правка артефактов в `/swarm/artifacts/qnex-frontend/` → rsync на сервер →
`systemctl restart qnex-frontend` (и/или `nginx -t && systemctl reload nginx`).

## Эксплуатация
- Логи: `journalctl -u qnex-frontend -u qnex-tunnel -f`
- Здоровье: `curl 127.0.0.1:8080/healthz` (app), `curl 127.0.0.1:11434/api/tags` (туннель+ollama)
- SELinux: `setsebool -P httpd_can_network_connect 1` (выполнено при установке)

## public_guest (2026-12-06)
Гостевая учётка read-only на обоих FE (qnexai.org, ai.russa.org): role=guest в users.json.
Возможности: чат с qnex.ai ТОЛЬКО по темам проекта (что есть QNEX; QNEX OS; qnex.ai; этапы и
статусы разработки; стенд; аттестация/безопасность). Жёсткий фильтр GUEST_TOPICS в app.py
(отказ без вызова модели); run_command недоступен (tools=None для не-write ролей).
Пароль — у Повелителя (в users.json только salt+sha256).
