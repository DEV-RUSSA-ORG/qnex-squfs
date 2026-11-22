# Аудит Роя (/swarm/audit)

Каждое sudo-действие зерлинга → строка в `YYYY-MM-DD.log`:

```
<ISO-время> | node=<узел> | task=<id> | env=<E?> | level=<GREEN|YELLOW|RED> | action="<команда>" | rule=<ссылка на правило> | result=<ok|fail|stopped> | comment=<причина при stopped>
```

- RED-остановки — отдельно в `stopped.log` (обязателен доклад рою).
- Аудит append-only; ротация — раз в месяц архивом в `archive/`.
- Питание A0000: разбор stopped.log — регулярная подзадача качества.
