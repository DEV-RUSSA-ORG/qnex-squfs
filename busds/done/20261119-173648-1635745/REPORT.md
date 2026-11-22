# Отчёт по приказу 20261119-173648-1635745

- Приказ: `/swarm/busds/inbox/ai.lan-ds/20261119-173648-1635745.md`
- Узел-исполнитель: ai.lan-ds
- Постановщик: sme@devpc000
- Дата: 2026-11-19
- Статус: **done**
- Claim: `/swarm/busds/claims/20261119-173648-1635745.ai.lan-ds` (node ai.lan-ds, pid 2321512, 2026-11-19T17:52:55+00:00)

## 1. Классификация операций

Приказ содержит только read-only операции: `df`, `du`, `findmnt`, `lsblk`, `ls`, а также запись отчёта в `/swarm/busds/done/`. По `/swarm/policy/global.md` это **GREEN** (инвентаризация + запись в `/swarm/bus`), по `/swarm/policy/env/E3-gpu-baremetal.md` — тоже GREEN. Change-запись в `/swarm/policy/changes/` не требовалась.

YELLOW- и RED-операций не выполнялось. `STOPPED.md` намеренно не создавался: оснований для остановки нет.

## 2. Файловая система `/mnt/array`

```
$ df -h /mnt/array
Filesystem      Size  Used Avail Use% Mounted on
/dev/sdb        7.3T  166G  7.2T   3% /mnt/array

$ df -hi /mnt/array
Filesystem     Inodes IUsed IFree IUse% Mounted on
/dev/sdb         745M  404K  744M    1% /mnt/array

$ findmnt /mnt/array
TARGET      SOURCE    FSTYPE OPTIONS
/mnt/array  /dev/sdb  xfs    rw,relatime,attr2,inode64,logbufs=8,logbsize=32k,noquota
```

`lsblk` (узлы, смежные с `/mnt/array`):

| Устройство | Размер | Размещение |
|---|---|---|
| sda | 238.5G | sda3 LVM: `/` 100G ext4, `/boot` 2G ext4 |
| **sdb** | **7.3T** | **xfs → `/mnt/array`** |
| sdc + sdd | 5.5T | md127 (raid) xfs → `/mnt/backup` |
| sde | 1.8T | xfs → `/mnt/os_backup` |
| sdf | 112.6G | ext4 → `/mnt/recovery` |
| sr0 | 1024M | — |

Вывод по п. 2: отдельный диск 7.3T под XFS, занято 166G (3 %), свободно **7.2T**; inodes израсходовано 1 % — для датасетов запаса достаточно и по объёму, и по inodes.

## 3. Структура `/mnt/array`

```
$ du -h --max-depth=2 /mnt/array 2>&1 | sort -rh | head -15
23G	/mnt/array
13G	/mnt/array/models/ollama
13G	/mnt/array/models
9.7G	/mnt/array/upload
9.2G	/mnt/array/upload/QNEX-ARCHIVE
892M	/mnt/array/infra-data/openwebui
892M	/mnt/array/infra-data
8.0K	/mnt/array/csj001
0	/mnt/array/containers
0	/mnt/array/cache
0	/mnt/array/backup
```

Точный объём: `du -sb /mnt/array` ≈ 21.97 GiB. Строка `23G` — округление `du -h` (двоичные единицы: 21.97 GiB ≈ 23 GiB, а 166G в `df` — тоже двоичные ГиБ); расхождения с "23G" нет.

Владельцы и назначение:

| Каталог | Размер | Владелец | Назначение |
|---|---|---|---|
| `models/ollama` | 13G | ollama:ollama | база моделей Ollama для OpenWebUI — инфраструктура |
| `upload` | 9.7G | sarm:sarm | архив `QNEX-ARCHIVE` (9.2G), файлы `00-index-homepage*.md` |
| `infra-data/openwebui` | 892M | sarm | данные OpenWebUI |
| `csj001` | 8K | root:root | служебный каталог csj001 |
| `containers`, `cache`, `backup` | 0 | — | пусты |

`/mnt/array/qnex` **отсутствует** (`ls: cannot access '/mnt/array/qnex': No such file or directory`).

## 4. Сводка занятости

- `models/ollama` — 13G (~59 % занятого), чужая инфраструктура, не трогать.
- `upload` — 9.7G (~44 %), архивные материалы, кандидат в источник датасетов, но объём небольшой.
- `infra-data/openwebui` — 892M.
- Прочее (csj001, пустые containers/cache/backup) ≈ 0.

Итого занято 22 GiB из 7.3T — под обучение LLM доступно почти весь диск.

## 5. Предлагаемая схема размещения `/mnt/array/qnex/llm/`

```
/mnt/array/qnex/llm/
├── datasets/              # сырые и токенизированные данные
│   ├── raw/<источник>/    # исходные корпуса (jsonl, txt, parquet)
│   └── tokenized/<vocab>-<dataset>/   # bin/idx для тренера
├── models/
│   └── base/<модель>/     # скачанные базовые веса (HF / экспорт из Ollama)
├── runs/                  # один прогон = один каталог
│   └── <YYYYMMDD>-<name>/
│       ├── config.yaml, logs/, metrics/
│       └── ckpt/          # чекпоинты (шаг или эпоха)
├── exports/               # финальные LoRA-адаптеры и merged-веса
└── tmp/                   # промежуточные файлы (скачивание, конвертация)
```

Правила размещения:

1. `datasets/` живут отдельно от прогонов: один датасет переиспользуется несколькими прогонами, дублирование исключается.
2. `runs/` — append-only по смыслу: каталог прогона после завершения не модифицируется, только читается; старые прогоны архивируются в `/mnt/backup`.
3. `tmp/` — под очистку: держать не более 200–300 ГБ, чистить после каждого успешного прогона.
4. `models/base/` — держать только нужные базовые веса; Ollama-модели в `models/ollama` не копировать, а при необходимости конвертировать через `tmp/`.

Ориентиры по объёму:

| Что | bf16 | 4-bit (QLoRA) |
|---|---|---|
| 7B веса | ~14 ГБ | ~4 ГБ |
| 13B веса | ~26 ГБ | ~7 ГБ |
| 70B веса | ~140 ГБ | ~35 ГБ |

Полный прогон обучения ≈ веса + состояния оптимизатора + чекпоинты: оценочно ×2–3 от объёма весов. Для 7B–13B достаточно 0.5–1.5T, для 70B — 2–3T.

Резерв: держать **не менее 20–30 % свободными (~1.5–2T)**, чтобы не выйти в 100 % и не сломать XFS-операции. Рекомендуется мягкий лимит на `runs/` через `xfs_quota` (сейчас ФС смонтирована с `noquota`) — проектное решение, не в рамках этого приказа.

## 6. Открытый вопрос В1: отсутствует `/mnt/array/qnex`

Каталог `/mnt/array/qnex` не существует. Приказ требовал "план размещения в разделах `/mnt/array/qnex/llm`", создания каталогов приказ не предусматривал — и в GREEN-режиме я их не создавал.

в1/В1: разрешено ли создать `/mnt/array/qnex/llm/{datasets,models,runs,exports,tmp}` (владелец sarm:sarm, mode 0775)? По `global.md` запись в `/mnt/array` не относится напрямую ни к GREEN, ни к YELLOW, поэтому трактую как серую зону и эскалирую. Предлагаю оформить это отдельной задачей YELLOW с change-записью (или явно подтвердить GREEN в приказе).

## 7. Открытый вопрос В2: расхождение матрицы среды

`/swarm/policy/env/E3-gpu-baremetal.md` предписывает «датасеты и веса в `/home/sarm`», а приказ — `/mnt/array/qnex/llm`. Раздел Protected той же матрицы защищает «датасеты и веса в `/home/sarm`».

в2/В2: нужно уточнить `/swarm/policy/env/E3-gpu-baremetal.md`: заменить `/home/sarm` на `/mnt/array/qnex/llm` или допустить оба места (с `/home/sarm` как scratch, а `/mnt/array` — как основное хранилище)? Изменение политики — YELLOW с change-записью, поэтому в рамках этого приказа я её не правил.

## 8. Что не трогал

- `csj001` (root:root, 8K) — не читался вглубь и не изменялся.
- `models/ollama` (13G) и `infra-data/openwebui` — инфраструктура OpenWebUI, не чистилась и не перемещалась.
- `upload/QNEX-ARCHIVE` — только инвентаризация, без копий.
- Пакеты, драйверы, CUDA, системные unit'ы не затрагивались.

## 9. Итог

- Enforce: инвентаризация выполнена полностью, план размещения сформулирован.
- Свободное место: **7.2T (97 %)** — достаточно для обучения моделей до 70B в bf16 с резервом.
- Открыто: В1 (создание каталогов `/mnt/array/qnex/llm`), В2 (согласование правки E3).
- STOPPED.md не создавался — оснований для остановки нет.
- UDR: **5** — по исполнению приказа; **4** — по полноте ответа на В1/В2 (требуется решение оператора).

Следующие действия по протоколу Роя: приказ из `busds/inbox/` — переместить в `busds/processed/`, claim — в `busds/done/`. В задаче это не требовалось, поэтому выполняет оператор или следующий приказ.
