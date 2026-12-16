# SQUFS R1–R2 · Инкремент 01 · Матрица трассируемости «канон → ADR → код → тест»

Все пути указаны относительно `projects/qnexstore/squfs/r1-r2/`. Статус всех строк — **PASS** (прогон 16.12.2026, Podman `debian:12-slim`).

| Пункт канона / приказа | Требование | ADR | Компонент / код | Тест | Результат |
|---|---|---|---|---|---|
| A,1 (п. 1.1) | Квант строго 8192 Б, экстент строго 65536 Б; иные размеры не поддерживаются | ADR-102 | `include/squfs01.h` (`valid_geometry`), `src/squfs_image.cpp`, `src/squfs_cli.cpp` | `test_geometry`, `cli_reject_bad_len` | PASS |
| A,1 (п. 1.1.4) | 8 КиБ = 64 `qnex_page` × 128 Б; 64 КиБ = 512 страниц | ADR-102 | `docs/ADR/ADR-102-geometry-8k-64k.{ru,en}.md` | `test_geometry` (константы) | PASS (спецификация) |
| A,2 (п. 1.2) | Выравнивание 64 КиБ; малые записи 8 КиБ агрегируются в WAL и сбрасываются экстентами 64 КиБ | ADR-102, ADR-103 | `src/squfs_wal.cpp` (`write_quantum`, `write_extent`) | `test_wal_crash` (partial mask, ring), `cli_mkimg_write_read_verify` | PASS |
| A,4 (п. 1.4) | ГОСТ Р 34.11-2012 Стрибог-256/512 через проверенную библиотеку + тест-векторы; CRC32C в WAL; SECDED + Стрибог в SB | ADR-101, ADR-103 | `src/squfs_crypto.cpp` (`libgcrypt` + нормализация RFC 6986, CRC32C SSE4.2, `secded32`) | `test_streebog` (M1, M2, CRC32C, SECDED) | PASS |
| Приказ п. 2 | Primary/backup superblocks с версией формата и проверкой геометрии | ADR-101, ADR-105 | `src/squfs_image.cpp` (`create`, `open_common`, `seal_sb`, `validate_sb`) | `test_superblock`, `test_geometry` | PASS |
| Приказ п. 2 | Создание только явно указанного regular-file/sparse образа; отказ от блочного устройства | ADR-101 | `src/squfs_image.cpp` (`Image::create`: `S_ISBLK → -EPERM`, `O_EXCL`) | `test_geometry` (`/dev/null`, dir, existing file; `S_ISBLK` при наличии узла) | PASS (с ограничением контейнера) |
| Приказ п. 3 | Сценарий create/open/write/read/sync/verify на синтетическом образе | ADR-103, ADR-104 | `src/squfs_cli.cpp`, `src/squfs_wal.cpp`, `src/squfs_verify.cpp` | `cli_mkimg_write_read_verify`, `cli_crash_and_recover` | PASS |
| Приказ п. 3 | Порядок WAL → flush/fsync → подтверждение записи (ACK) | ADR-104 | `src/squfs_wal.cpp` (`fdatasync` PREPARED → `COMMITTED` → `fdatasync` → `acked_txns_++`) | `test_wal_crash` (точки 1–8) | PASS |
| Приказ п. 3 | Идемпотентный WAL replay после аварийного прерывания на каждом шаге | ADR-103, ADR-104 | `src/squfs_wal.cpp` (`replay`, `apply` в порядке `seq`) | `test_wal_crash` (8 точек × 2 replay, хэш файла) | PASS |
| Приказ п. 3 | Обнаружение повреждённых SB, WAL и данных; отсутствие потери подтверждённых записей | ADR-103, ADR-105 | `src/squfs_image.cpp`, `src/squfs_wal.cpp` (`-EIO` при битой нагрузке COMMITTED) | `test_corruption`, `test_wal_crash` | PASS |
| Приказ п. 3, 6 | Read-only verify не изменяет образ; negative tests (версия, усечённый WAL, частичная запись) | ADR-105 | `src/squfs_verify.cpp` (`verify_image_ro` через `open_ro`) | `test_corruption` (Стрибог-512 до/после), `test_superblock` | PASS |
| Приказ п. 4 | Версионированная спецификация `qnex-uapi` и feature negotiation для `/dev/qnex` | ADR-106 | `include/qnex_uapi_v1.h`, `src/qnex_abi.cpp`, `docs/QNEX-UAPI-ABI.{ru,en}.md` | `test_abi_negotiation`, `cli_probe_and_abi` | PASS |
| Приказ п. 4 | Безопасный каркас kernel-модуля и сборочные/контрактные тесты в изолированном окружении; без реальных томов | ADR-106 | `kmod/qnex_skel.c`, `kmod/qnex_skel_logic.h`, `kmod/Makefile`, `tests/run-isolated.sh` | Сборка `qnex_skel.ko` + `test_abi_negotiation` | PASS |
| Приказ п. 4 | Граница обязательного kernel data path и user-space recovery fallback; запрет подмены | ADR-106 | `kmod/qnex_skel_logic.h` (`QMEM_MAP` → `KERNEL`, иначе `NONE`) | `test_abi_negotiation` (без `QMEM_MAP` → `NONE`) | PASS |
| Приказ п. 5 | Read-only `squfs-probe` с версионированным JSON и capability matrix; `unknown`/`unsupported`; без автоназначения | ADR-105 | `src/squfs_probe.cpp` (`squfs-probe/1`, `--image`, sysfs, mountinfo) | `test_probe`, `cli_probe_and_abi` | PASS |
| Приказ п. 6 | Unit, contract, integration, version compatibility, corruption, crash-consistency тесты | ADR-103…106 | `tests/test_*.cpp`, `tests/run-tests.sh` | `run-tests.sh` (11 групп) | PASS (11/11) |
| Приказ п. 6 | Синхронная RU/EN документация, команды сборки, окружение, ограничения | Все ADR | `docs/SQUFS01-FORMAT.{ru,en}.md`, `docs/QNEX-UAPI-ABI.{ru,en}.md`, `docs/README.{ru,en}.md` | Визуальная и техническая сверка с кодом | PASS |
| G,2 (п. 7.2) | Лицензирование заморожено; только неблокирующий fail-open usage-metering stub | ADR-106 | `include/qnex_abi.h` (`UsageMeterStub`) | `test_abi_negotiation` | PASS |
| Инвариант 3 (разд. 9) | Recovery/verify/probe работают без LLM, внешнего API, KMS, GPU и лицензионного сервера | ADR-105 | `src/squfs_verify.cpp`, `src/squfs_probe.cpp`, `tests/run-isolated.sh` (`--network=none`) | Прогон в контейнере без сети | PASS |
| Инвариант 5 (разд. 9) | Запрет `git push`, GitHub, релизов; защита `/home/sme/Downloads/qtafs-backup-seclock000/` | — | Локальный worktree `/home/sme/squfs-wt` | Контроль `git status`, отсутствие сетевых операций с Git | PASS |

-[ШТУРМАН] [ЗАСЛОН]
