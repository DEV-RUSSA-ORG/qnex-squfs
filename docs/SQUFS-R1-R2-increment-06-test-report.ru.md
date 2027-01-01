# Тест-отчёт инкремента R1–R2-06 (снапшоты, rollback, fuzz)

- **Дата:** 2026-12-17 · **Окружение:** ai.lan, Podman `localhost/squfs-r1r2-builder:debian12`, `--network=none`, чистая сборка (`rm -rf build`, make -j all), kmod build (без загрузки), `ulimit -c 0`.
- **Лог:** `build/test-output.log` (копируется run-isolated.sh), также `/mnt/array/qnex/squfs-auto/work-snap-isolated.log`.

## Итог
**SUMMARY: PASS=34 FAIL=0** — прежняя регрессия 29/29 + 5 новых точек (test_snap, test_snap_crash, test_snap_gc, test_meta_fuzz, cli_snapshots_rollback).

## Новые тесты
| Тест | Покрытие | Результат |
|---|---|---|
| test_snap | create/list newest-first/эпохи; SnapshotView ls/stat/read (в т.ч. файловые байты); rollback + сверка дерева; идемпотентность rollback (Streebog-512 хэш образа совпадает); rm с освобождением экстентов; ошибки EEXIST/ENOENT; удаление только явное; CAS put+pin (sweep не забирает), rm+unpin (sweep забирает всё) | PASS |
| test_snap_crash | 40 кейсов = create ×2 фазы (alloc/manifest), rm, rollback ×2 фазы (free/restore) × fp 1..8 (fork + _Exit на хуке, восстановление, проверки состояний, verify, повторный replay no-op) | 40/40 PASS |
| test_snap_gc (вердикт Повелителя) | GC-поток (reset/sweep/restart, sweep-fault hook) против читателя снапшотов — представления не расходятся; pinned-записи выживают (entry_count константа); rollback при активном GC идемпотентен (byte-identical); финальный sweep: survivors == distinct payload-дайджесты оставшихся снапшотов (dedup-exact) | PASS |
| test_meta_fuzz | SplitMix64 seed 0x51A9C0DE0001: ops=2610 (≥2000), snapshots=156 (≥100), rollbacks=59, rms=144; shadow-модель (точная упаковка квантов, fs-nlink, битовая карта экстентов, конт. run); check()+сверка деревьев каждые 8 оп; цикл snapshot→3 мутации→rollback каждые 20 оп; инъекции 1–3 бит в кванты bitmap/inode/каталогов на копиях: verify + mount/walk/check детектят 48/48 | PASS |
| cli_snapshots_rollback | E2E: create/ls --snap/read --snap/rollback/rm, errno-коды (17/2), listing newest-first, идемпотентность, verify ok после каждого шага | PASS |

## Замечания
- TSan-этап в изолированном раннере отсутствует (рантайм TSan в данном контейнере не стартует — зафиксировано в ADR-113 §6); гонка pin-vs-sweep покрыта детерминированным стрессом с валидацией инвариантов после join (test_snap_gc).
- Fuzz ENOSPC-кейсы (snapshot при фрагментации) учитываются счётчиками и не являются отказами.
