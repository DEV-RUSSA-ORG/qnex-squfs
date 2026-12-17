# Инкремент R1–R2-06 — снапшоты, rollback и восстановление + fuzzing метаданных (ЭТАП 1.В)

- **Дата:** 2026-12-17 · **Ветка:** squfs-autonomous-snap (база 03bcb12) · **ADR:** ADR-116 (ru/en)
- **Код:** `include/squfs_snap.h`, `src/squfs_snap.cpp`; дополнения `squfs_fs.{h,cpp}` (Fs::snapshot_*), `squfs_wal.{h,cpp}` (WAL_TYPE_SNAPSHOT), `squfs_bitmap.{h,cpp}` (`alloc_run`), `squfs_dir.{h,cpp}` (`can_fit`, `would_fit_after_remove`, учёт незаписанных квантов), `squfs01.h`, `squfs_image.cpp` (validate_wal_header: type ≤ SNAPSHOT), `squfs_cli.cpp`.
- **CLI:** `squfs snapshot <img> <name>|<ls>|rm`, `squfs rollback <img> <name>`, `squfs ls --snap <name>`, `squfs read --snap <name> <path>`.

## 1. Что сделано
1. **Снапшоты ФС (user-space, уровень Fs).** Точка согласованности = полная копия метаданных (bitmap + inode-таблица + записанные кванты каталогов) в run контигуальных data-экстентов; манифест `QNXSNP01` с таблицей обратного маппинга; anchor A/B в квантах 1–2 экстента суперблока (torn-write safe); Стрибог-256 везде. Канон ЭТАПА 5: удаление только `snapshot rm` (namespace-операции снапшоты не трогают).
2. **Список/чтение.** `SnapshotView` — read-only вид поверх payload (работает на RO-образе): ls/stat/read файловых байт из shared-экстентов.
3. **Rollback.** Восстановление образов WAL_TYPE_META пакетами ≤8 квантов (inode/каталоги сначала, bitmap строго последней — любое промежуточное состояние согласовано), усечение цепочки новее цели с освобождением run (WAL-обнуление экстентов — поддержание инварианта «переиспользуемые экстенты нулевые»), стирание всего региона WAL. Идемпотентность: повторный rollback к той же цели — байт-в-байт тот же образ (проверено хэшем).
4. **Crash-consistency.** Создание/удаление снапшота журналируется WAL_TYPE_SNAPSHOT; anchor — точка видимости. Матрица сбоев 8 фаз (по аналогии test_wal_ns_crash): create (2 фазы: alloc/manifest), rm, rollback (2 фазы: free/restore) — 40 кейсов; повторный replay идемпотентен, половинчатых состояний нет.
5. **CAS-интеграция (ADR-113).** `snapshot_create/rm/rollback(name, CasStore*)`: put+snapshot_pin / snapshot_unpin payload-адресов. Отдельный тест **snapshot/rollback во время CAS GC** (вердикт Повелителя): чтение снапшотов корректно при параллельном GC (pin-vs-sweep гонка, sweep-fault hook, gc_restart); rollback при активном GC идемпотентен (byte-identical); финальный sweep рекламирует ровно незапиненные записи (survivors dedup-exact).
6. **Fuzzing метаданных** (`test_meta_fuzz`): SplitMix64(seed), ≥2000 операций create/mkdir/link/unlink/rename/truncate (+snapshot/rm/rollback), глубина до 6+ (rename поддеревьев); shadow-модель с точной упаковкой квантов каталогов, fs-стилем nlink и битовой картой экстентов (контигуальные run); check() + сверка деревьев каждые 8 оп, цикл snapshot→мутации→rollback каждые 20 оп; кампания битовых инъекций (1–3 бита в кванты bitmap/inode/каталогов на копиях) — verify + mount/walk/check обнаруживают 100%.
7. **Исправлены дефекты базовых операций (найдены fuzz'ем):** rename каталога в собственное поддерево → -EINVAL; ёмкость каталога проверяется точным first-fit (`Dir::can_fit` / `would_fit_after_remove`) — устранены пост-мутационные отказы (осиротевшие inode), восстановлен инвариант ADR-109; PREPARED WAL-заголовок дозапечатывается после присвоения seq; `validate_wal_header` принимает WAL_TYPE_SNAPSHOT; `chain_walk` возвращает -ENOENT при ненайденном имени; `Dir` учитывает незаписанные ленивые кванты (не копирует их в снапшот).

## 2. Регрессия
Изолированный прогон `tests/run-isolated.sh` (Podman debian12, --network=none, чистая сборка + kmod): **SUMMARY: PASS=34 FAIL=0** — прежние 29/29 + test_snap + test_snap_crash + test_snap_gc + test_meta_fuzz + cli_snapshots_rollback. TSan-этапа в изолированном раннере этой ветки нет (рантайм TSan в контейнере недоступен — см. ADR-113 §6); параллелизм pin-vs-sweep покрыт детерминированным стрессом `test_snap_gc`.

## 3. Открытые замечания
- Лимиты rev1: D ≤ 1003 квантов каталогов/снапшот; контигуальность run (фрагментация → -ENOSPC); утечка ≤ run экстентов при сбое до anchor (не перезапись чужих данных).
- Снапшот не копирует данные файлов (by design rev1); защита содержимого — CAS-пины при интеграции data path (ЭТАП 2/3).
- Детектирование порчи по SECDED покрывает суперблок/WAL-заголовки; кванты метаданных защищены Стрибог-256 (checksum/verify), что и детектирует инъекции.

## 4. Traceability
| Требование (задание ЭТАП 1.В) | Реализация | Тест |
|---|---|---|
| snapshot <img> <name> (точка согласованности, эпоха WAL, pin CAS) | Fs::snapshot_create, snap_cas_touch | test_snap, test_snap_gc, cli_snapshots_rollback |
| метаданные снапшота в слоте тома, Стрибог-256 | SnapAnchorV1 (A/B), SnapManifestV1 | test_snap |
| ls --snap / read --snap (read-only) | SnapshotView | test_snap, cli block |
| rollback (идемпотентно, WAL откат/повтор) | Fs::snapshot_rollback (bitmap-last, erase WAL) | test_snap (хэш-идемпотентность), test_snap_crash restore-фаза |
| защита от случайного удаления (rm только явно) | Fs::snapshot_rm только из CLI/API | test_snap, cli block |
| crash-consistency, 8 фаз, «есть или нет» | WAL_TYPE_SNAPSHOT + anchor видимость | test_snap_crash 40 кейсов |
| fuzz ≥2000 итераций, ≥100 снапшотов, check+rollback, инъекции | test_meta_fuzz | stats: 2610 ops, 156 snapshots, 59 rollbacks, 48/48 |
| pin vs sweep-гонка, rollback при активном GC идемпотентен | test_snap_gc | PASS |
| без касания kmod/ABI/геометрии/крипто-ядра; WAL — только новый type | diff: src/include user-space only | run-isolated (kmod build PASS) |

---
[КУЗНЕЦ] · [ЗАСЛОН]
