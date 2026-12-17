# SQUFS R1–R2 · Инкремент 04 · Протокол тестирования и сырые результаты

- **Дата:** 2026-12-17 · **Оркестратор:** `devpc000` · **Исполнитель сборки и прогонов:** `ai.lan`
- **Итог:** изолированный прогон `tests/run-isolated.sh` — **18/18 PASS** (0 FAIL); матрица сбоев WAL namespace
  (6 операций × 8 фаз, fork + немедленный `_Exit`) — **48/48 PASS**; повторный replay после каждого сбоя — no-op
  (хэш образа Стрибог-512 неизменен); находок целостности (`Fs::check`, read-only verify) — **0**.

## 1. Окружение и зафиксированные версии

| Компонент | Версия / значение |
|---|---|
| Хост исполнителя | `ai.lan` (контейнер Podman `localhost/squfs-r1r2-builder:debian12` на базе `debian:12-slim`, `--network=none`, том `squfs-auto/work` на `/mnt/array`) |
| Компилятор / библиотеки | `g++ 12.2.0`, GNU Make 4.3, `libgcrypt20-dev 1.10.1` |
| Команда прогона | `bash tests/run-isolated.sh` (чистая сборка user-space + `kmod` skeleton + все тесты) |
| Сырые результаты | `docs/SQUFS-R1-R2-increment-04-test-output.log` (копия `build/test-output.log` прогона) |
| Запреты | kernel-модули на хост не загружались, ВМ не поднималась, каталог `squfs-auto/baseline` не трогался |

## 2. Состав прогона (tests/run-tests.sh)

| № | Тест | Что доказывает | Результат |
|---|---|---|---|
| 1 | `test_streebog` | Крипто-ядро (нормализация RFC 6986) — регрессия | PASS |
| 2 | `test_geometry` | Строгая геометрия 8/64 КиБ, rev-валидация суперблока — регрессия | PASS |
| 3 | `test_superblock` | Primary/backup, degraded fallback, версии — регрессия | PASS |
| 4 | `test_wal_crash` | DATA WAL: 8 точек сбоя, ring wrap, маски квантов — регрессия (на динамическом `data_offset`) | PASS |
| 5 | `test_corruption` | Порча WAL/payload громко отвергается (-EIO) — регрессия | PASS |
| 6 | `test_probe` | Probe образа — регрессия | PASS |
| 7 | `test_abi_negotiation` | ABI-заглушки — регрессия | PASS |
| 8 | `test_bitmap` (новый) | alloc/free first-fit, фрагментация, -ENOSPC на ёмкости, roundtrip квантов, EIO на порче payload и заголовка, used_bits | PASS |
| 9 | `test_inode` (новый) | alloc/release, roundtrip 3 квантов, EIO на порче записи и поддельном свободном слоте, dirty-группировка, -ENOSPC | PASS |
| 10 | `test_dir` (новый) | insert/lookup/remove, валидация имён, переполнение кванта → следующий квант в том же экстенте, переполнение экстента → 2-й экстент, reuse после удаления, сверка `name_hash` = Стрибог-256(имя) + хранимые байты, EIO на порче, -ENOSPC при 8 экстентах | PASS |
| 11 | `test_namespace` (новый) | e2e: create/mkdir/link/unlink/rename/truncate, `..`/`.`, коды EEXIST/ENOENT/EINVAL/ENOSPC (inode + extent)/EROFS (ro-mount)/EIO (порча корня и bitmap), `check()==0` и verify ok после каждого шага, идемпотентность replay (хэш неизменен) | PASS |
| 12 | `test_wal_ns_crash` (новый) | 6 операций × 8 фаз сбоя = 48 случаев | PASS |
| 13 | `cli_mkimg_write_read_verify` | Регрессия mkimg/write/read/verify на rev1-образе | PASS |
| 14 | `cli_reject_bad_len` | Регрессия отказа `--len 4096` | PASS |
| 15 | `cli_crash_and_recover` | Регрессия `--crash-at 4` + sync + readback | PASS |
| 16 | `cli_probe_and_abi` | Регрессия probe/verify/abi-check | PASS |
| 17 | `cli_namespace_ops` (новый) | Полный CLI-цикл namespace + exit-коды 17/2/22/30 | PASS |
| 18 | `cli_mkimg_inodes` (новый) | `mkimg --inodes 512` → `inode_count=512` в verify | PASS |

## 3. Матрица сбоев WAL namespace (`test_wal_ns_crash`, 48 случаев)

Протокол каждого случая: детерминированный base-state → fork → в ребёнке `Fs` + fault-hook на фазе `fp`
(немедленный `_Exit(1)`) → в родителе `replay()` → свежий mount → структурные проверки → `Fs::check` →
read-only `verify` → повторный `replay` → побайтовая сверка Стрибог-512 образа.

| Фазы | Ожидание | Факт |
|---|---|---|
| fp 1–2 (`AfterWalData/Flush`) | операция отсутствует (PREPARED игнорируется) | 12/12 PASS |
| fp 3 (`AfterCommitMarker`) | допустимо pre или post (нет ACK) | 6/6 PASS |
| fp 4–8 (`AfterCommitFlush` … `AfterAppliedFlush`) | операция применена ровно один раз | 30/30 PASS |
| повторный replay (все 48) | `applied_now=0`, хэш образа неизменен | 48/48 PASS |
| целостность (все 48) | `Fs::check()==0`, `verify ok`, `meta_errors=0` | 48/48 PASS |

Вывод журнала: `test_wal_ns_crash: 48 crash cases ALL PASS`.

## 4. Найдено и исправлено в ходе прогонов (итерации 1–8)

1. **Размеры заголовков квантов** (`BitmapQuantumV1`/`DirQuantumV1` = 8184 ≠ 8192): `reserved[56]` → `reserved[64]`.
2. **`Bitmap::quantum_count()`** вычислял площадь по ёмкости, а не по размеру области тома → импорт квантов bitmap ≥1 → `-EINVAL` при mount (на части образов маскировалось совпадением). Площадь передаётся явно из `MetaLayoutV1`.
3. **`InodeTable::reset`** — та же ошибка площади (выделение под `ceil(count/32)` квантов при T большем).
4. **Цели META в data-области:** кванты каталогов — data-экстенты; guard `write_meta`/replay ослаблен до «квант-выровненный адрес `[конец WAL, total_bytes)`».
5. **Бюджет 8 квантов слота при росте каталога:** вместо печати всех 8 квантов нового экстента — ленивое форматирование (ADR-109 п. 2.5).
6. **Старые тесты:** raw DATA-записи переведены с фиксированного `SQUFS_DATA_OFFSET` на `sb.data_offset + 1 экстент` (экстент 0 данных rev1 — корневой каталог); `test_corruption` аналогично.
7. Тестовые поправки без изменения кода: арифметика ёмкости inode в `test_inode_exhaustion` (6 файлов при `--inodes 8`), выделенный образ для `test_replay_idempotence`, `set -e`-совместимые проверки exit-кодов в `cli_namespace_ops`, отдельный малый том для truncate-ENOSPC.

## 5. Ограничения прогона
- Нет нагрузочных измерений (не входило в задание); прогон функциональный.
- VM/kernel-путь (ЭТАП 1.B) не исполнялся по постановке: `kvolinit` остаётся rev0, `test_qnex_kernel`/`test_wal_vm` собираются, но в `run-tests.sh` не входят (как в инкрементах 01–03).
