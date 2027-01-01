# SQUFS — QNEXQMEM kernel mapping (kmod): отчёт волны squfs-autonomous-qmemkmod

- **Дата:** 2026-12-17/18 · **Ветка:** `squfs-autonomous-qmemkmod` (база ccedd46, r2-r6: 34/34 + TSan runs=3)
- **Задача:** ЭТАП 2 продолжения — порт механизмов QNEXQMEM в kmod (НХ-022), per-superblock стейт, дифф-тесты CPU↔kernel, ВМ-прогоны.
- **ADR:** `docs/ADR/ADR-118-qmem-kernel-mapping.{ru,en}.md`
- **Test-report:** `docs/SQUFS-R1-R2-qmem-kmod-test-report.ru.md`

## Состав волны (коммиты, база → HEAD)

| Коммит | Содержание |
|---|---|
| 7cbcc82 | qnex_qmem.ko: GF(2)-банк 512×9 на суперблок-контекст, НХ-022 lifecycle, квоты 512 (7/8 backpressure), ABA-generation, reaper (timeout+teardown), НХ-114 wipe; UAPI-заголовок include/qnex_qmem_uapi.h; Makefile — добавление строк |
| c2e2e08 | Дифф-тесты tests/test_qmem_kmod_{diff,lifecycle}.cpp + ВМ-гарнитура vm/vm-qmem-*.sh |
| a9834de | Трейс-правки: tail-диапазон page_read, reaper 5 с, точный grep KASAN, -Werror |
| 07edbbe | ADR-118 (ru/en) |
| cc6b02c | vm-qmem-prepare: kernel-config.used из $VM/kernel.config |
| c854aa6 | Дифф-сценарии по факту ВМ-1: store() без курсора (образ банка одним вызовом), примитив corrupt_twin (отказ кворума 4/4/1), destroy_slots форсит QUARANTINED, свежий банк alive=1 |
| e623813 | TELEPORT возвращает new_handle; оркестратор: KEEP_KERNEL_CACHE в cleanup |
| 857c23a | rejected_stale семантика uapi.c Э2 (тест) |
| b3872e0 | Крит-фикс: MAPPING→TEARDOWN в таблице переходов (reaper) |
| 4a15bbc | wipe-подтверждение с alive-тегом свежего банка |
| 463d0da + финал | Отчётность волны (report + test-report, финальные факты) |

## Что построено

1. **kmod/qnex_qmem.c** (~1200 строк): /dev/qnex_qmem, GF(2) QMEM-банк (512 линий × 9 плоскостей, кворум 5-из-9, P seed 20261215 byte-exact с эталоном ADR-110) на каждый суперблок-контекст. Порт uapi.c: 128-бит хэндлы (id|generation|epoch|owner|rights), стейт-машина IDLE→MAPPING→ACTIVE→HEAL→TEARDOWN + QUARANTINED, доменные квоты 512, ABA-теги, cancel-once, timeout-reaper + teardown-reaper, НХ-114 wipe, teleport с эпохой handoff. Per-context стейт: lookup по ctx_id (реестр с kref) и по хэндлу; глобального g_ctx-стейта нет.
2. **include/qnex_qmem_uapi.h**: разделяемый UAPI (kernel/userspace), magic 'Q' по канону uapi.c.
3. **Дифф-тесты**: test_qmem_kmod_diff.cpp (6 сценариев: полный банк, матрица коррупции 1367 фолтов, heal, chaos 12/4, граница кворума <5 валидных с отказами обеих сторон, teleport) + test_qmem_kmod_lifecycle.cpp (стейт-машина, ABA, квота 448/512/513, cancel, reaper, wipe, 4-поточная гонка, teardown с утечками).
4. **ВМ-гарнитура vm/vm-qmem-*.sh**: оркестратор (devpc000), prepare/run (ai.lan), init гостя; KASAN+UBSAN+lockdep ядро (kernel-debug.config), 2 загрузки с SysRq hard-reset между фазами, network=none, panic_on_warn, аудит serial.log, зачистка ai.lan.

## Результаты

### User-space регрессия (ai.lan, work-qmem, run-isolated.sh)
- Сборка: все бинарии + kmod (в т.ч. qnex_qmem.ko против заголовков хоста) — OK.
- `SUMMARY: PASS=34 FAIL=0` — базовый контур r2-r6 не пострадал.
- `TSAN-SUMMARY: runs=3 findings=0 status=PASS`.

### ВМ-прогон (KASAN+UBSAN+lockdep, 2 загрузки, SysRq hard-reset)
- **ORCHESTRATE-QMEM-OK** (итоговая итерация 8, `VM-BOOT-COUNT=2`, `TEST-FAIL-MARKERS=0`, `QEMU-EXIT-RC=0`).
- Дифф-тесты CPU↔kernel: **PASS на всех сценариях** — 8 ok-гейтов фазы 1 (map 512 ланов seed 20261215 побайтово, матрица 1367 фолтов, heal 512/512, chaos 12/4, граница кворума с отказами <5 валидных обеих сторон, teleport с эпохами, unmap+ABA-ESTALE) + 11 ok-гейтов фазы 2 (стейт-машина, ABA, квота 448/512/513→-ENOSPC, HANDOFF, CANCEL, reaper, НХ-114 wipe, гонка 4×200, teardown 101 утечек).
- `FULL-SERIAL-LOG-CLEAN`: 0 KASAN/UBSAN/lockdep/BUG/Oops/WARNING за обе загрузки; `QNEX_DMESG_CLEAN`, `QNEX_QMEM_VM_TESTS_PASS`, 10x rmmod/insmod циклов чисто.
- Ядро ВМ 6.1.176-qnex-kasan; модули qnex.ko/qnex_skel.ko/qnex_qmem.ko и /dev/qnex* — только в ВМ; network=none; panic_on_warn=1.
- Зачистка ai.lan: work-qmem-vm удалён оркестратором; kcache и work-qmem — финальной зачисткой (см. ниже).

## Зоны и границы
- `kmod/squfs_vfs_ro.c` и зона RW VFS (`squfs_vfs_rw*` — в базе отсутствуют) не тронуты; Makefile — только добавление строк, существующие строки не переписывались.
- `kmod/qnex.c`, `kmod/qnex_skel*` — без изменений.
- основная линия, ветка r2-r6 — не тронуты; push не выполнялся.

## Замечания для интеграции
- См. ADR-118 §2.2/§3: отличия от uapi.c (TELEPORT/HANDOFF возвращают new_handle; TEARDOWN — синхронный проходной; HANDOFF на ACTIVE без TRANSIT; SECDED зарезервирован).
- «513-й → ENOSPC-эквивалент»: `-ENOSPC` (пул 512 слотов), hard-квота домена — `-EDQUOT`, backpressure 7/8 (448) — `-EAGAIN`.
- Отказ кворума (<5 валидных) требует тестового примитива corrupt_twin — двумя штатными примитивами qtafs кворум не пробивается (corrupt_both даёт группы twin 4/5).
