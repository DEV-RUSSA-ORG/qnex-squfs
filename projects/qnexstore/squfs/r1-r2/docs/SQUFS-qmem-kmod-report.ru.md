# SQUFS — QNEXQMEM kernel mapping (kmod): отчёт волны squfs-autonomous-qmemkmod

- **Дата:** 2026-12-17 · **Ветка:** `squfs-autonomous-qmemkmod` (база ccedd46)
- **Задача:** ЭТАП 2 продолжения — порт механизмов QNEXQMEM в kmod (НХ-022), per-superblock стейт, дифф-тесты CPU↔kernel, ВМ-прогоны.

## Состав волны (коммиты)

| Коммит | Содержание |
|---|---|
| 7cbcc82 | qnex_qmem.ko: GF(2)-банк на суперблок-контекст, НХ-022 lifecycle, квоты, ABA, reaper, wipe; UAPI-заголовок; Makefile-цели |
| c2e2e08 | Дифф-тесты test_qmem_kmod_{diff,lifecycle}.cpp + ВМ-гарнитура vm/vm-qmem-*.sh |
| a9834de | Правки по трейсу: tail-диапазон page_read, reaper 5 с, точный grep KASAN, -Werror |
| 07edbbe | ADR-118 (ru/en) |

## Результаты

### User-space регрессия (ai.lan, run-isolated.sh)
- `SUMMARY: PASS=34 FAIL=0` — базовый контур не пострадал.
- `TSAN-SUMMARY: runs=3 findings=0 status=PASS`.
- kmod собирается в контейнере против заголовков хоста (Debian 6.1.0-58): qnex_skel.ko, qnex.ko, squfs_vfs_ro.ko, **qnex_qmem.ko**.

### ВМ-прогон (KASAN+UBSAN+lockdep, 2 загрузки, SysRq hard-reset)
<!-- VM-RESULTS -->

## Зоны и границы
- `kmod/squfs_vfs_ro.c`, зона RW VFS — не тронуты; Makefile — добавление строк.
- qnex.ko/qnex_skel.ko — без изменений; модули и /dev/qnex* живут только в ВМ.
- main /swarm, ветка r2-r6 — не тронуты; push не выполнялся.

## Замечания для интеграции
- См. ADR-118 §2.2/§3: отличия от uapi.c (синхронный TEARDOWN, HANDOFF на ACTIVE без TRANSIT, SECDED зарезервирован под отдельную волну).
- ENOSPC-эквивалент 513-й аллокации: `-ENOSPC` (пул 512 слотов исчерпан), hard-квота домена — `-EDQUOT`, backpressure 7/8 — `-EAGAIN`.
