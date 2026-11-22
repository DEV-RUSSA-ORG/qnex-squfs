# Change-записи

Файл `YYYY-MM-DD-<id>.md` на каждое YELLOW/GRAY-действие:

```
---
id: CHG-...
date: ...
node: ai.lan
env: E3
action: "apt install build-essential"
reason: сборка LLM-модулей (задача ...)
risk: низкий
approved_by: <operator|рой>
approved_at: ...
result: ok|fail
---
```

Без approved_by/approved_at действие не исполняется. Открытые change-записи (без result) — в начале файла-индекса `INDEX.md` (ведёт рой).
