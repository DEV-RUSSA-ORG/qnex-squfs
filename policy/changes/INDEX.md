# Индекс change-записей (ведёт рой)

## Открытые
- CHG-2026-11-22-007 — gf2sum.sh: GF(2)-свертка (детектор миграции символов рядом с HMAC карточек bus) — инструмент внедрён (self-test OK); применение к карточкам — по отмашке Повелителя Роя
- CHG-2026-11-19-004 — vLLM-native на ai.lan (P100 CC 6.0) — ожидает приказа/лимита Повелителя Роя; sudo-пароль sarm@ai.lan неизвестен- CHG-2026-11-19-002 — пользователь nagh + sshd:60000 (ai.lan, hub; qnexai.org отложен) — ждёт sudo-пароль/ручной запуск install-nagh.sh
- CHG-2026-11-19-003 — GlusterFS replica 3 для /swarm — ждёт qnexai.org (порт 22 недоступен) и решение оператора (вариант A/B)

## Закрытые
- CHG-2026-11-19-001 — sudoers dropin 90-swarm-zerling на ai.lan — result: ok
