# CHG-2026-12-06-OMNIROUTE — переустановка OmniRoute (QNEX AI Gateway upstream)

Приказ Повелителя Роя (2026-12-06): «OmniRoute, переставляем и получаем API ключи».

## Основание и границы
- Выполняется ПОСЛЕ снятия evidence B5 (RC2-B-local-fix-1, frozen shim sha256 7f8f856d…);
  на замороженные артефакты прогонов не влияет.
- Шим v0.7.2-FROZEN не изменялся (код, слушатель 127.0.0.1:20129, контракт alias'ов).

## Выполнено
1. Бэкап: `/home/sarm/omniroute-backup-<ts>/` (старые devpc000.key, dashboard-password.txt,
   image-digest, tar тома данных).
2. Образ перетянут: ghcr.io/cheaper-inference/omniroute:latest, digest sha256:2c4c755a…
   (без изменений — тот же, что в первичном развёртывании).
3. Том qnex-omniroute-data пересоздан (чистая установка).
4. Контейнер пересоздан с теми же параметрами + `INITIAL_PASSWORD` (файл 600 на ai.lan;
   в логи/отчёты не выводится).
   Причина: bootstrap-запись пароля (`POST /api/settings/require-login`) разрешена только
   с loopback-пира (GHSA-7pq4-8pvv-rx7r), а контейнер видит NAT-адрес slirp → 401.
   Документированный путь — env INITIAL_PASSWORD (docs/architecture/AUTHZ_GUIDE.md).
5. Перевыпущены секреты: новый пароль панели (dashboard-password.txt 600), новый
   внутренний API-ключ OmniRoute (devpc000.key 600). Старые — *.bak-pre-omni-<ts>.
6. Провайдер ollama: тип `ollama-local` (реестр типов образа: ollama-local/ollama-cloud/…),
   имя `ollama-local` — контракт шима UPSTREAM_MODEL=ollama-local/qwen3:8b-24k.

## Найденные особенности API (для KNOWLEDGE)
- POST /api/providers: поле базового URL — `baseUrl`; при создании с `url` значение
  не сохраняется (test → «Invalid outbound URL:» пусто).
- PATCH/PUT /api/providers/{id} не принимает baseUrl («No valid fields to update») —
  исправление только пересозданием соединения.
- Модели провайдера попадают в /v1/models после sync-models по живому upstream;
  при недоступном upstream — 502 local_catalog (каталог-заглушка без локальных моделей).
- Ответ создания: {"connection": {...}} (id внутри connection).

## Результат (2026-12-06, завершено)
- Соединение `ollama-local` (id 81c3c283…): URL задан через PATCH
  `{"providerSpecificData":{"baseUrl":"http://host.containers.internal:11434/v1"}}` → test valid:true (17 мс).
- sync-models: 200; добавлены qwen3:8b-24k, qwen3:8b-16k, qwen3:8b, qwen3:4b, deepseek-r1:8b (+ embeddings).
- `/v1/models`: контрактная `ollama-local/qwen3:8b-24k` видна (427 моделей всего).
- Combo `qnex-local` → priority [ollama-local/qwen3:8b-24k] — создано (201).
- Дымовой прогон шима v0.7.2-FROZEN (код не менялся): chat non-stream **200**, content «работает»,
  usage reported (prompt 21 / completion 310), 11.3 с; overflow-preflight **413** за 1.3 мс.
- Клиентские ключи шима (instance-keys.txt) не перевыпускались — не затронуты.
- API-ключи ПЕРЕВЫПУЩЕНЫ: внутренний ключ OmniRoute (devpc000.key) и пароль панели — новые, 600;
  старые — *.bak-pre-omni-20261206T105811Z. Бэкап тома: /home/sarm/omniroute-backup-<ts>/.
- Следствие для openrouter_activate.py: при добавлении провайдера OpenRouter использовать
  поле providerSpecificData.baseUrl (если тип не реестровый) и sync-models перед проверкой видимости.

## Статус: ЗАКРЫТО. Открытый остаток — ключ OpenRouter за Повелителем (в47).
