# REPORT — 20261119-231109-1652828

**Задача:** каркас проекта QNEX для пересоздания продуктов из архива (GREEN, локально).
**Узел:** devpc000. **Политика:** /swarm/policy/global.md + env/E1-workstation.md — нарушений нет; операции вне /swarm ограничены /csj001 (разрешённая зона), YELLOW/RED не задействованы. Существующие `tasks/`, `docs/`, `watchdog/` не изменялись.

## Создано

### /csj001/projects/QNEX
- `README.md` — верхнего уровня: миссия проекта QNEX, правило «N стадий, границы стадий = продукты из архива, стадии определяются по мере постановки задач», ссылки на `docs/`.
- `stages/S0-platform/README.md` — назначение: платформенная основа.
- `stages/S1-archive-inventory/README.md` — назначение: инвентаризация архива.
- `stages/S2-product-restore/README.md` — назначение: восстановление одного продукта.
- `restore/README.md` — сюда распаковываются продукты из архива.
- `export/README.md` — индекс прибывающих экспортов оператора.

### /csj001/upload
- `QNEX-EXPORT/README.md` — папка оператора для экспорта архивов проекта.

## ls -la на новые каталоги

```
/csj001/projects/QNEX/:
total 4
drwxr-xr-x. 1 sme sme  90 Nov 19 23:11 .
drwxr-xr-x. 1 sme sme   8 Nov 19 11:25 ..
drwxr-xr-x. 1 sme sme 258 Nov 19 21:07 docs
drwxr-xr-x. 1 sme sme  18 Nov 19 23:11 export
-rw-r--r--. 1 sme sme 1281 Nov 19 23:11 README.md
drwxr-xr-x. 1 sme sme  18 Nov 19 23:11 restore
drwxr-xr-x. 1 sme sme  98 Nov 19 23:11 stages
drwxr-xr-x. 1 sme sme  10 Nov 19 11:25 tasks
drwxr-xr-x. 1 sme sme  46 Nov 19 11:34 watchdog

/csj001/projects/QNEX/stages/:
total 0
drwxr-xr-x. 1 sme sme 98 Nov 19 23:11 .
drwxr-xr-x. 1 sme sme 90 Nov 19 23:11 ..
drwxr-xr-x. 1 sme sme 18 Nov 19 23:11 S0-platform
drwxr-xr-x. 1 sme sme 18 Nov 19 23:11 S1-archive-inventory
drwxr-xr-x. 1 sme sme 18 Nov 19 23:11 S2-product-restore

/csj001/projects/QNEX/stages/S0-platform/:
total 4
drwxr-xr-x. 1 sme sme 18 Nov 19 23:11 .
drwxr-xr-x. 1 sme sme 98 Nov 19 23:11 ..
-rw-r--r--. 1 sme sme 401 Nov 19 23:11 README.md

/csj001/projects/QNEX/stages/S1-archive-inventory/:
total 4
drwxr-xr-x. 1 sme sme 18 Nov 19 23:11 .
drwxr-xr-x. 1 sme sme 98 Nov 19 23:11 ..
-rw-r--r--. 1 sme sme 499 Nov 19 23:11 README.md

/csj001/projects/QNEX/stages/S2-product-restore/:
total 4
drwxr-xr-x. 1 sme sme 18 Nov 19 23:11 .
drwxr-xr-x. 1 sme sme 98 Nov 19 23:11 ..
-rw-r--r--. 1 sme sme 408 Nov 19 23:11 README.md

/csj001/projects/QNEX/restore/:
total 4
drwxr-xr-x. 1 sme sme 18 Nov 19 23:11 .
drwxr-xr-x. 1 sme sme 90 Nov 19 23:11 ..
-rw-r--r--. 1 sme sme 261 Nov 19 23:11 README.md

/csj001/projects/QNEX/export/:
total 4
drwxr-xr-x. 1 sme sme 18 Nov 19 23:11 .
drwxr-xr-x. 1 sme sme 90 Nov 19 23:11 ..
-rw-r--r--. 1 sme sme 326 Nov 19 23:11 README.md

/csj001/upload/QNEX-EXPORT/:
total 4
drwxr-xr-x. 1 sme sme 18 Nov 19 23:11 .
drwxr-xr-x. 1 sme sme 22 Nov 19 23:11 ..
-rw-r--r--. 1 sme sme 324 Nov 19 23:11 README.md
```

## Статус: DONE
