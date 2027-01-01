# SQUFS — QNEXQMEM kernel mapping (kmod): test-report волны squfs-autonomous-qmemkmod

- **Дата:** 2026-12-17/18 · **Ветка:** `squfs-autonomous-qmemkmod` · **Основание:** ADR-118
- **Тестовый контур:** user-space регрессия (container, ai.lan) + дифф-тесты CPU↔kernel в KASAN-ВМ.

## 1. User-space регрессия (run-isolated.sh, контейнер Debian 12 на ai.lan)

| Прогон | Ожидание | Факт |
|---|---|---|
| Полная сборка (bins + tests + kmod против заголовков хоста) | OK | OK (включая новые test_qmem_kmod_* и qnex_qmem.ko) |
| ./tests/run-tests.sh | PASS=34 FAIL=0 | **PASS=34 FAIL=0** (база r2-r6: 24 бинарных + 10 CLI-гейтов) |
| TSan-контур (ADR-117) | runs=3 findings=0 | **runs=3 findings=0 status=PASS** |

Прогоны выполнялись после каждого содержательного коммита (итерации a9834de, c854aa6, e623813) — результат стабилен.

## 2. Дифф-тесты CPU↔kernel (векторы seed 20261215, эталон ADR-110)

### test_qmem_kmod_diff.cpp (фаза 1 ВМ)
| Сценарий | Факт (serial-лог ВМ-прогона) |
|---|---|
| NEGOTIATE → QNEX_FEAT_QMEM_MAP, path=KERNEL | ok |
| Map 512 ланов (seed 20261215): verify=0 обе стороны, кворум-чтения byte-exact, tail round-trip | ok |
| Матрица коррупции 1367 single-plane фолтов (1..4 на линию): verify etalon=1367 kernel=1367, чтения byte-exact | ok |
| Context heal: etalon=512 kernel=512 восстановлено, verify=0, fetch byte-exact | ok |
| Chaos-вектор (3 single + 1 both-plane): verify=12 healed=4 обе стороны, post-heal fetch byte-exact | ok |
| Граница кворума: 4 потерянные плоскости byte-exact; <5 валидных — отказ обеих сторон (эталон read_lane=-1/heal=0; kernel PAGE_READ=-EIO/OBJ_HEAL=-EIO) | ok |
| Teleport owner 1→2: эпохи etalon N→N+1 / kernel M→M+1, данные целы, старый хэндл мёртв (-ESTALE) | ok (после e623813; в ВМ-1 найден и исправлен дефект new_handle) |
| Unmap: 512 освобождений, хэндлы -ESTALE, slots_used=0 | ok |

### test_qmem_kmod_lifecycle.cpp (фаза 2 ВМ, после SysRq hard-reset)
| Сценарий | Факт (serial-лог, прогон 8) |
|---|---|
| NEGOTIATE negatives (bad magic -EINVAL, major=2 -EPROTONOSUPPORT) | ok |
| State walk: MAPPING→ACTIVE (page_write commit), obj_heal no-op, FREE → хэндлы -ESTALE | ok |
| Transition negatives: HEAL из MAPPING -EPERM, stale generation/epoch хэндлы -ESTALE | ok |
| ABA guard: слот 0 reused, generation 2→3, старый хэндл -ESTALE, новый live | ok |
| Quota 512: 448 аллоков → -EAGAIN (7/8), 512-й ок, 513-й -ENOSPC, квоты возвращаются в 0 | ok |
| HANDOFF домен 4→5: эпоха+1, квота перенесена, старый хэндл мёртв, generation-guard | ok |
| CANCEL: MAPPING-аборт (слот+квота освобождены), повторный -ESTALE, ACTIVE -ENOENT, событий=1 | ok |
| Reaper: 3 stuck MAPPING объекта aged→reaped (квота возвращена, хэндлы отозваны), ACTIVE цел | ok |
| НХ-114 wipe: live -EPERM, 5-plane kill → quarantine, wipe zeroizes+frees, слот reusable, double wipe -EPERM | ok |
| 4-поточная гонка: 800 alloc/write/read/free тразнакций, slots_used=0, 0 stale-отказов | ok |
| Teardown: destroy реапнул 101 утечку (вкл. MAPPING), свежий контекст пуст | ok |

## 3. ВМ-контур (vm/vm-qmem-orchestrate.sh, прогон 8)

| Проверка | Факт |
|---|---|
| Загрузок ВМ (маркер бутов в serial.log) | 2 |
| QMEM_KMOD_DIFF_PASS / QMEM_KMOD_LIFECYCLE_PASS | оба присутствуют |
| 10x rmmod/insmod qnex_qmem cycles clean | ok |
| QNEX_DMESG_CLEAN / QNEX_QMEM_VM_TESTS_PASS | оба присутствуют |
| QEMU-EXIT-RC | 0 |
| FULL-SERIAL-LOG-CLEAN (0 KASAN/UBSAN/lockdep/BUG/Oops/WARNING за обе загрузки) | подтверждено скриптом + ORCHESTRATE-QMEM-OK |
| panic_on_warn=1, network=none, slub_debug=FZPU page_poison=1 init_on_alloc=1 | в cmdline |
| Ядро ВМ | 6.1.176-qnex-kasan (KASAN+UBSAN+lockdep, kernel-debug.config) |

Найдено и исправлено по факту прогонов (см. коммиты cc6b02c…4a15bbc): kernel-config.used, store() без курсора в эталоне, new_handle у TELEPORT, MAPPING→TEARDOWN в таблице переходов, alive-тег в wipe-подтверждении, rejected_stale семантика.

