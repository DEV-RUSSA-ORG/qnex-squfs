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
<!-- LIFECYCLE-RESULTS -->

## 3. ВМ-контур (vm/vm-qmem-orchestrate.sh)
<!-- VM-CONTOUR-RESULTS -->
