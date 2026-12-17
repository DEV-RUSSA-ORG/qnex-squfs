# ADR-118 — QNEXQMEM kernel mapping (kmod): НХ-022-порт в qnex_qmem.ko, per-superblock контексты

- **Дата:** 2026-12-17 · **Статус:** ACCEPTED · **Ветка:** `squfs-autonomous-qmemkmod`
- **Нормативная база:** `SQUFS-CANON-v1` (A.3.1.г — GF(2)-спаривание; блок C — kernel data path обязателен для смонтированного I/O), ADR-110 (user-space ядро QNEXQMEM, эталон дифф-тестов), ADR-107 (CMPXCHG-эпохи владения), `kernel/qnex-uapi/uapi.c` (канон v2.0 4.3/4.4, НХ-022 lifecycle, НХ-024 descriptor ABI, НХ-108 layout rules, НХ-114 wipe), `docs/qtafs-inheritance-matrix.md` (план ЭТАП 2)

## 1. Контекст

ADR-110 перенёс механику QNEXQMEM в user-space (`squfs::qmem::Qmem`) и явно отложил kernel mapping (`QNEX_FEAT_QMEM_MAP`, page-ioctl группу) до отдельной волны. Эта волна выполняет mapping. Обязательное требование интеграции: **per-superblock/контекстный стейт вместо глобального `g_ctx`** — модуль `kmod/qnex.c` (R1-R2-02) держит единственный глобальный контекст (один attach, одно устройство), что неприемлемо для нескольких суперблоков/экземпляров.

## 2. Решение

### 2.1. Модуль `kmod/qnex_qmem.c` → `qnex_qmem.ko`, устройство `/dev/qnex_qmem`

Порт механизмов uapi.c на GF(2)-ядро ADR-110:

1. **Capability**: `QNEX_FEAT_QMEM_MAP` объявляется через `QMEM_IOC_NEGOTIATE` (hello-структура `qnex_uapi_v1.h`); `active_data_path = KERNEL` при принятии.
2. **Page-ioctl группа** (маппинг страниц дуплетов по канону uapi.c): `QMEM_IOC_ALLOC` (IDLE→MAPPING), `QMEM_IOC_PAGE_WRITE` (commit MAPPING→ACTIVE; байты [0,64) страницы 128 Б = полезная нагрузка дуплета h1 — ядро вычисляет twin = P·h1 и пишет все 9 плоскостей; байты [64,128) — метадан-tail слота), `QMEM_IOC_PAGE_READ` (кворумное восстановление ≤4 потерянных плоскостей, иначе `-EIO`), `QMEM_IOC_FREE` (ACTIVE→TEARDOWN→IDLE, generation++), `QMEM_IOC_DESCRIBE`.
3. **Машина состояний** (по требованию волны, дисциплина uapi.c НХ-022): `IDLE → MAPPING → ACTIVE → HEAL → TEARDOWN`, плюс `QUARANTINED` как error-containment sink (выход только через wipe). Таблица разрешённых переходов; всё прочее `-EPERM` со сбережением состояния, вне диапазона `-EINVAL` (граница CBMC из uapi.c T-011).
4. **Доменные квоты 512** (Э2): per-context `domain_used[8]`, hard `-EDQUOT` при ≥512, backpressure `-EAGAIN` при ≥7/8 (448), исчерпание пула слотов `-ENOSPC`.
5. **ABA-поколения**: тег `generation` на слоте (64-битное контрольное слово не пересекает кэш-линию, НХ-108), инкремент при каждом освобождении; 128-битный хэндл несёт `id | generation | epoch | owner | rights`; несовпадение поколения или эпохи → `-ESTALE`.
6. **Reaper**: timeout-reaper (застрявшие MAPPING/HEAL старше 5 с принудительно TEARDOWN→IDLE с возвратом квоты; периодический таймер модуля + явный `QMEM_IOC_REAP`) и teardown-reaper (`CTX_DESTROY` и выход модуля освобождают всё, включая утечки).
7. **Прочий порт uapi.c**: `HANDOFF` (перенос доменной квоты, эпоха++), `CANCEL` (отмена MAPPING/HEAL, событие ровно один раз), `WIPE` (НХ-114: revoke → memzero_explicit → подтверждение нулями → reuse), `TELEPORT` (handoff владения линии, эпоха++, семантика ADR-107), `VERIFY`/`HEAL`/`OBJ_HEAL` (кворумные пути эталона).
8. **GF(2)-ядро**: P-перестановка seed 20261215 — общая const-таблица, инициируемая в `module_init` (stateless, read-only; дифф-векторы не зависят от эксземпляра). Записи плоскостей байт-в-байт совпадают с эталонным `Duplet` (144 Б). Fault injection (`CORRUPT`, `CORRUPT_BOTH`) повторяет векторы qtafs дословно; `CORRUPT` с plane 9..17 — тестовый примитив подрыва twin одной плоскости (иначе двумя штатными примитивами кворум 5-из-9 не пробить: `corrupt_both` даёт группы twin 4/5, большая всегда ≥5).

### 2.2. Per-superblock стейт (обязательное требование)

- Контекст `qmem_ctx` = суперблок-экземпляр: свой банк (512×9×144 Б), таблица слотов, доменные квоты, счётчик эпох, статистика. Создание/уничтожение — `QMEM_IOC_CTX_CREATE/DESTROY` (`CAP_SYS_ADMIN`).
- Lookup: по `ctx_id` в реестре контекстов (аналог списка суперблоков; защита `mutex` + `kref` — destroy/unload не освобождает память при живых ioctl-ссылках), внутри контекста — по хэндлу (slot id + ABA generation + epoch).
- Глобального изменяемого стейта устройства нет: реестр — инфраструктура перечисления, таймер reaper'а — инфраструктура; никаких разделяемых данных путей ввода-вывода.

### 2.3. Дифф-тесты CPU↔kernel

`tests/test_qmem_kmod_diff.cpp` и `tests/test_qmem_kmod_lifecycle.cpp` (хелпер `tests/qmem_kmod_util.h`) прогоняют **одни и те же векторы** (seed 20261215, банк 512×9, сценарии коррупции qtafs) через эталон `squfs::qmem::Qmem` и через kmod в ВМ, сравнивая побайтово: кворумные чтения, `verify`-счётчики, `healed`-счётчики, post-heal fetch, эпохи teleport, отказы при <5 валидных плоскостей (эталон `-1`, ядро `-EIO`). Покрытие жизненного цикла: map/unmap, ABA (переиспользование слота при живом теге → `-ESTALE`), квота (448-й backpressure `-EAGAIN`, 512-й ок, 513-й `-ENOSPC`), cancel-once, reaper после ageing + teardown с утечками, wipe-путь, гонка 4 потоков.

## 3. Последствия

- ВМ-контур `vm/vm-qmem-*.sh`: debug-ядро KASAN+UBSAN+lockdep (kernel-debug.config), 2 загрузки с SysRq hard-reset между фазами, network=none, panic_on_warn, аудит serial.log (0 KASAN/UBSAN/lockdep/BUG/Oops/WARNING), модули и `/dev/qnex*` только в ВМ, зачистка ai.lan после прогонов.
- Модули `qnex.ko`/`qnex_skel.ko` не изменены; `kmod/squfs_vfs_ro.c` и зона RW VFS не тронуты; Makefile-изменения — только добавление строк.
- Отличия от uapi.c (намеренные): TEARDOWN — синхронный проходной state (внешне наблюдаем через reaper/destroy), HANDOFF выполняется на ACTIVE без TRANSIT-звена (cancel/reaper покрывают MAPPING/HEAL), SECDED-интегрити поле зарезервировано (SECDED-волна отдельно, см. ADR-110 п. 3).
- Зоны parallel waves: `squfs_vfs_rw*` не существует в этой базе; при появлении — зона не пересекается.

## 4. Откат

Ветка изолирована; файлы новые (кроме двух Makefile — добавление строк), revert коммитов откатывает волну целиком.

---
[КУЗНЕЦ]
