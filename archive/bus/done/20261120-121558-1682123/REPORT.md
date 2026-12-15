# Отчёт: приказ 20261120-121558-1682123 — рабочее место qnex_ai (ai.lan)

- **Исполнитель:** ai.lan (пользователь sarm), hostname сверен: `ai.lan`
- **Дата:** 2026-11-20
- **Приказ:** `/swarm/bus/inbox/ai.lan/20261120-121558-1682123.md`
- **Issuer:** sme@devpc000
- **Уровень:** GREEN
- **Статус:** COMPLETED

## 1. Проверка структуры /mnt/array/qnex/llm

```
drwxrwxr-x 6 sarm sarm  checkpoints
drwxrwxr-x 6 sarm sarm  datasets
drwxrwxr-x 6 sarm sarm  models
drwxrwxr-x 6 sarm sarm  vllm-configs
```

Все подкаталоги принадлежат `sarm:sarm`, права `drwxrwxr-x`, пусты.

Файловая система:
```
/dev/sdb  7.3T  166G  7.2T  3%  /mnt/array
```

## 2. Созданные объекты

| Путь | Тип | Размер |
|---|---|---|
| `/mnt/array/qnex/llm/qnex_ai/` | каталог `sarm:sarm drwxrwxr-x` | — |
| `/mnt/array/qnex/llm/qnex_ai/README.md` | файл | 1843 B |
| `/mnt/array/qnex/llm/qnex_ai/workspace/` | каталог | — |
| `/mnt/array/qnex/llm/qnex_ai/tokenizer/` | каталог | — |
| `/mnt/array/qnex/llm/vllm-configs/qnex_ai.base.yaml` | файл | 61 B |

### README.md (содержание, сводно)
- Адрес: `ai.lan/array/qnex/llm/qnex_ai`
- Дата создания и приказ-основание.
- Таблица data flow:
  - raw → `datasets/`
  - tokenized → `qnex_ai/tokenizer/`
  - runs → `checkpoints/` + `qnex_ai/workspace/`
  - exports → `models/`
  - configs → `vllm-configs/`
- Примечание: на P100 нет bf16 → использовать fp16 / QLoRA.

### vllm-configs/qnex_ai.base.yaml
```yaml
name: qnex_ai
arch: placeholder
notes: P100 16GB, bf16/qlora
```

Валидация: `python3 -c "import yaml; yaml.safe_load(open(...))"` →
`{'name': 'qnex_ai', 'arch': 'placeholder', 'notes': 'P100 16GB, bf16/qlora'}` — YAML корректен.

## 3. Классификация уровня

Операции выполнены внутри `/mnt/array/qnex/llm/**` — зона данных стенда.
Согласно `policy/env/E3-gpu-baremetal.md` (стр. 7) защищёнными являются только
`/mnt/array/models` и `/mnt/array/infra-data`; `/mnt/array/qnex/llm` не входит в них →
уровень **GREEN**. Операций YELLOW/RED не выполнялось, change-запись не требуется;
фиксация в настоящем отчёте достаточна (`policy/global.md`). `STOPPED.md` не создавался — причин для остановки не было.

## 4. Решения

- `notes` в заготовке конфига оставляет `bf16/qlora` дословно по требованию приказа; фактическое примечание (на P100 bf16 недоступен → fp16/QLoRA) вынесено в README.
- Письмо приказа оставлено в `/swarm/bus/inbox/ai.lan/` — протокол перемещения оригинала для этого приказа не подтверждён; результат зафиксирован в `bus/done/` и `queue/reports/`.

## 5. Открытые пункты

1. STAND-MANIFEST на узле не сверялся (в приказе не требовался) — при необходимости сверить отдельной задачей.
2. `datasets/`, `models/`, `checkpoints/` пусты — наполнение вне рамок данного приказа.
3. Поля `qnex_ai.base.yaml` — плейсхолдеры; наполнять при задаче сервинга vLLM.

## 6. Файлы результата

- `/swarm/bus/done/20261120-121558-1682123/REPORT.md` (этот файл)
- `/swarm/queue/reports/2026-11-20.md` — запись сессии
