# Шина команд Роя (/swarm/bus)

## Формат файла-команды: `inbox/<цель>/<YYYYMMDD-HHMMSS>-<pid>.md`
```
---
id: <имя файла без .md>
target: any | devpc000 | hub | ai.lan | qnexai-org
issuer: <кто передал: operator@devpc000 | telegram | vllm | рой>
created: ISO-8601
status: new
priority: normal | high
---
<текст приказа: что сделать, критерий результата, ограничения>
```

## Протокол зерлинга
1. Читает `inbox/any/` и `inbox/<свой узел>/`.
2. claim: создаёт `claims/<id>.<node>` с pid и временем — до начала работы. Чужой claim не трогает.
3. Исполняет неинтерактивно (`kimi -p`, cwd=/swarm, KIMI_CODE_HOME=/swarm), соблюдая `/swarm/policy/`.
4. Результат: `done/<id>/REPORT.md` + `kimi.log`; статус дописывается в claim (`done`/`error`).
5. Исходник команды переносится в `processed/`.
6. Heartbeat узла — `/swarm/zerlings/<node>.yaml`.

## Передача приказа
Консоль оператора: `рой <цель> <текст>` (скрипт `~/bin/roy`). Каналы Telegram/vLLM пишут в ту же структуру — зерлинги не меняются.
