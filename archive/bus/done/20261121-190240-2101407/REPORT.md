# REPORT — сторожевой обход ARCHIVE: QNEX-ARCHIVE/QNEXOS

- id приказа: 20261121-190240-2101407
- target: devpc000 (узел совпадает: hostname = devpc000)
- исполнитель: зерлинг devpc000 (pid 2103229)
- дата: 2026-11-21T19:04+0300
- носитель: `/run/media/sme/ARCHIVE` — смонтирован (`/dev/sda1`, exfat, rw), остановка не требуется
- раздел: `/run/media/sme/ARCHIVE/QNEX-ARCHIVE/QNEXOS`
- класс операций: инвентаризация, только чтение (GREEN по `/swarm/policy/global.md`; YELLOW/RED не возникали, change-записей не требуется, STOPPED.md не создавался)

## Доклад по частям

### Часть 1. Состав файлов (типы, объёмы)

Итого раздел: **236 файлов, 178 MiB**. Подкаталоги: `Linux Core/` (45M), `QNEXOS/` (27M), `QWEN/` (62M), корень (~44M).

| Тип | Файлов | Объём | Содержание |
|---|---|---|---|
| pdf | 91 | 50.6 MiB | экспорты чатов DeepSeek, отчёты, стандарты, уставы |
| txt | 75 | 10.3 MiB | логи сборки, бенчмарки, планы тестов, промпты, дампы PDF |
| html | 37 | 97.2 MiB | полные экспорты чатов Qwen/Grok |
| json | 31 | ~0.02 MiB | meta-файлы к экспортам чатов |
| sh | 1 | 1.2 KiB | `Linux Core/bin bash echo ШАГ 1 ПРОВЕРКА.sh` |
| py | 1 | 3.3 KiB | `QWEN/qwen_download.py` (selenium-скрипт выгрузки чатов) |

Диапазон дат: 2026-01-08 → 2026-06-11 (основная масса — январь 2026; самый свежий файл — `Анализ кода топологической компрессии - DeepSeek.pdf`, 11.06.2026).

### Часть 2. Ключевые документы (имена)

Корень раздела:
- `QNEXOS.pdf`, `QNEXOS.CORE.pdf`, `REVERSE_QNEXOS.pdf` + `REVERSE_QNEXOS.txt` (текстовый дамп), `QNEXOS.NEW CORE - DeepSeek.pdf` + итерации `v.1`, `v1F`, `v1F2`, `v1F3`, `v1F4`
- Ревизии: `QNEXOS_REV_01 … REV_05 - DeepSeek.pdf`
- Философия: `QNEXOS.PHYLOSOPHY.FINAL - DeepSeek.pdf` + `FINAL-1/2/3`
- Ядро: `QCORE.DEV01`, `QCORE.DEV06`, `QCORE.DEV07`, `QCORE.FINAL01 - DeepSeek.pdf`, `AXIS.CORE.BUILDS01 - DeepSeek.pdf`
- Предупреждения/устав: `ACHTUNG-1.pdf`, `ACHTUNG-2.pdf`, `УСТАВ ВАРИАНТ.pdf`
- Тестирование: `Test RULES.txt`, `TEST_PLAN_01.txt`, `TEST_PLAN_02.txt`, `bench_qnex.txt`, `qnex_comparison_benchmark.txt` (фактически C-исходник)
- Промпт-уставы: `Всегда при ответе следовать.txt`, `Требования к ответу.txt`, `УСЛОВИЯ ФОРМИРОВАНИЯ ОТВЕТА…txt`, `GROK QNEXOS txt структура.txt`
- Qwen-диалоги: `qwen_chat_full_20260114_*.html/.txt/.json` (5 сессий в корне; весь набор — в `QWEN/`, `Linux Core/`, `QNEXOS/`)

Подкаталог `Linux Core/`: `AXIS OS.pdf`, `QCORE.pdf`, `QCORE_UP/UP2/UP3.pdf`, `CORE BUILD.pdf` + `CORE BUILD CONTINUE(.2).pdf`, `core build log.txt`, `core_build_new.txt`, `Создание Linux ОС с RT и AI - DeepSeek.pdf`, `Устранение ошибки initramfs…pdf`, логи QEMU (`qemu_001…004.txt`, `qnex_qemu*.txt`, `QNEXLOG.txt`, `log_qnex_os.txt`), шаги сборки ядра (`ШАГ 2…`, `ШАГ 3…`, `01_clone_core.txt`, `01_upgrade.txt`).

Подкаталог `QNEXOS/`: дубли корневых PDF и 5 qwen-экспортов + `Анализ тестирования…QNEX OS.pdf`, `Анализ улучшений проекта QNEX OS 7.0.pdf`.

Подкаталог `QWEN/`: 13 полных экспортов чатов `qwen_chat_full_20260114_*.html/.txt/.json` (включая самые крупные файлы раздела, до 3.7M html) + `qwen_download.py`.

### Часть 3. Кандидаты в датасеты (код / тексты / конфиги)

| Кандидат | Тип | Назначение датасета |
|---|---|---|
| `qnex_comparison_benchmark.txt` | C-код (с расширением .txt) | бенчмарк QNEX API / ядра; переложить в `.c` |
| `bench_qnex.txt` | результаты замеров | числовые метрики производительности (память 1220 MB/s, CPU 0.77 GFLOPS и т.д.) |
| `Linux Core/*.txt` (core build log, qemu_*, QNEXLOG, log_qnex_os, шаги сборки) | логи/инструкции | датасет процесса сборки Linux-ядра с RT/AI (шаги, ошибки, логи QEMU) |
| `REVERSE_QNEXOS.txt` | дамп PDF (270 стр.) | текстовая версия ключевого документа — удобна для RAG без PDF-парсера |
| `QWEN/qwen_chat_full_*.txt` + `*_meta.json` | LLM-диалоги | датасет диалогов проектирования QNEX OS (пары html/txt/json связаны именем) |
| `Test RULES.txt`, `TEST_PLAN_01/02.txt` | планы и правила тестирования | датасет QA-стандартов проекта |
| `Всегда при ответе следовать.txt`, `Требования к ответу.txt`, `УСЛОВИЯ ФОРМИРОВАНИЯ…txt`, `GROK QNEXOS txt структура.txt` | системные промпты/уставы | датасет промпт-инжиниринга проекта (статистические критерии принятия решений) |
| `QWEN/qwen_download.py` | python | утилита выгрузки чатов (selenium) |
| `Linux Core/bin bash echo ШАГ 1 ПРОВЕРКА.sh` | bash | скрипт проверки среды сборки (QEMU/GCC/cpio/make, /opt/axis-os) |

### Часть 4. Класс состояния: **рабочее**

Раздел — целостный архив проектной документации и LLM-диалогов по QNEX OS; файлы читаются, структура не повреждена. Исполняемого кода проекта здесь нет (2 вспомогательных скрипта — рабочие, не являются продуктом). Отмеченные замечания (не блокируют класс «рабочее», но требуют решения при миграции в соту):
1. **Дубли**: 5 файлов `qwen_chat_full_20260114_*.html` существуют в 3 экземплярах (корень, `QNEXOS/`, `QWEN/`), размеры идентичны; часть PDF корня дублируется в `QNEXOS/`.
2. **Смешение типов**: C-исходник с расширением `.txt` (`qnex_comparison_benchmark.txt`); «УСТАВ ВАРИАНТ.pdf` датирован позже соседних файлов (проверка версии устава перед использованием).
3. **Версионность**: множественные итерации документов (`REV_01…05`, `NEW CORE v1F…v1F4`, `PHYLOSOPHY.FINAL(-1…-3)`) — при переносе в датасеты требуется выбор актуальных ревизий.

## Выводы и передача

- Раздел QNEX-ARCHIVE/QNEXOS инвентаризирован полностью (236 файлов / 178 MiB).
- Следующие разделы QNEX-ARCHIVE для последующих приказов обхода: `!QNEX OS ALFA!`, `DEV.QNEXOS_BASED`, `DEVOPS`, `DOWNLOAD (2)`, `Download`, `DRAW`, `INSTALL`, `Linux Core`, `QNEX-ARCHIVE/archivelibary`, `QNEXOS.1.0`, `QNEXOS_DOC`, `QNEXOS_FORK`, `qnex`, `qnex-bus`, `qnexos-stable-2.0`, `qnexos-stable-2.0-production`, `QWEN`, `TipStream`, `TXT`, `Патент` (в корне ARCHIVE также: `ARCHIVE/`, `csj001/`, `QNEXAI/`, `qnex.ai-backup/`, `swarm/`, `QNEX-ARCHIVE.tar.xz` ~2.3G).
- Рекомендация Рою: датасет-кандидаты п.3 пригодны для соты `/swarm` (RAG по документации QNEX OS); операции копирования на ARCHIVE-носитель не выполнялись (только чтение).

Разум Улья выполнил приказы Повелителя Роя. Все цели роя достигнуты. Синаптическая связь стабильна.
