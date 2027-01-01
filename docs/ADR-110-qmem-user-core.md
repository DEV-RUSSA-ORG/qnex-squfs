# ADR-110 — User-space ядро QNEXQMEM: GF(2)-дуплеты, кворум 5-из-9, QMEMSNP1 (этап 2, часть 1)

- **Дата:** 2026-12-17 · **Статус:** ACCEPTED · **Ветка:** `squfs-autonomous-qmem`
- **Нормативная база:** `SQUFS-CANON-v1.ru.md` (блок A.3.1.г — GF(2)-спаривание дуплетов; инвариант 3 — recovery без LLM/GPU; блок C — libqnexqmem как fallback), `docs/qtafs-inheritance-matrix.md` (строки QubitBackend/qnexqmem/serialize.c, план ЭТАП 2 п. 3)

## 1. Контекст

Канон требует GF(2)-спаривания дуплетов QNEXQMEM и гарантирует recovery без GPU/LLM (CPU fallback — обязательный путь, а не опция). qtafs содержит два эталонных носителя этой механики: портативный C-API `qnexqmem.cpp` (165 строк) и `QubitBackend` (`qnexstor.cpp:338-557`, банки по 512 линий × 9 плоскостей). Матрица наследования фиксирует перенос в виде нового `src/squfs_qmem.cpp` со статическим линком (требование `squfs-embedded`, канон D.4.1). Kernel mapping (`QNEX_FEAT_QMEM_MAP`, page_io ioctls) в этой волне не выполняется — его делает интеграционная волна координатора.

## 2. Решение

### 2.1. Порт ядра (`src/squfs_qmem.cpp`, `include/squfs_qmem.h`)

Класс `squfs::qmem::Qmem` — детерминированное CPU-ядро без сети и внешнего состояния:

1. **Дуплет**: `h1[64]` + `twin[64] = P·h1` (бит-перестановка над GF(2)). Бит-перестановка P — побайтовый порт `QubitBackend::perm_init` (`qnexstor.cpp:461-470`): xorshift64, **seed 20261215 дословно** — золотой вектор differential tests; изменение seed ломает совместимость с qtafs.
2. **Геометрия**: банки по 512 линий × 9 плоскостей (конструктор `Qmem(banks)`, умолчание 2 — чтобы эталонный сценарий qtafs chaos с линией 777 воспроизводился дословно).
3. **Кворум 5-из-9**: запись дуплета во все 9 плоскостей банка; чтение линии по трёхступенчатому пути qtafs (живая пара → кворум twin ≥ 5 голосов → кворум h1 ≥ 5 с подтверждением recomputed twin ≥ 1). Потеря ≤ 4 плоскостей восстанавливается побайтово без heal.
4. **verify/heal**: сверка пар по всему кольцу; heal восстанавливает повреждённые линии через кворум и перезаписывает 9 плоскостей с сохранением владельца.
5. **Teleport-семантика владения**: `teleport(lane, new_owner, src_plane)` — восстановление полезной нагрузки из исходной плоскости, перезапись всех плоскостей под новым владельцем, инкремент эпохи handoff (семантика CMPXCHG-эпох ADR-107). Без сети; сетевой слой — ЭТАП 4.
6. **Fault injection совместимо с qtafs**: `corrupt(plane, lane)` (h1[0] ^= 0xFF, alive = 0) и `corrupt_both(lane)` (h1[1] ^= 0x55 на всех плоскостях, twin[2] ^= 0xAA на плоскостях 0–3) — те же векторы, что в `run_chaos`.

### 2.2. Сериализация НХ-030 (QPG1/QDP1)

Побайтовый перенос `kernel/qnex-uapi/serialize.c` в user-space (`Qmem::serialize_page/deserialize_page/serialize_duplet/deserialize_duplet`): little-endian, заголовок 8 байт (magic + schema), макеты страницы и дуплета не смешиваются (cross-decode → `-EPROTOTYPE`, неизвестная схема → `-EOPNOTSUPP`). `Page` — макет `qnex_page` 128 Б, `DupletWord` — макет 64 Б из `duplet.h`.

### 2.3. Snapshot QMEMSNP1 — адаптация к SQUFS01-стилю

Исходник qtafs пишет magic + дамп кольца без контроля целостности. В SQUFS-версии:

- заголовок 64 Б: magic, banks, lanes, planes, record_size, schema, эпоха handoff, владелец (всё LE);
- тело: записи дуплетов банк-мажор/плоскость-мажор (h1 ‖ twin ‖ owner ‖ alive ‖ pad, 144 Б);
- footer: **Стрибог-256** от header‖body (32 Б) вместо отсутствующего контроля qtafs — единая криптография целостности с SQUFS01 (squfs_crypto, без SHA-256);
- атомарная запись (tmp + rename + fdatasync), сверка banks/schema/геометрии и footer при загрузке.

### 2.4. Отличия от qtafs (намеренные)

1. Контроль целостности snapshot — Стрибог-256 (SQUFS-канон крипто), не «голый» дамп.
2. API — класс `squfs::qmem::Qmem` в namespace squfs, RAII-кольцо, границы проверяются со всех сторон; плоскость-мажорная адресация банков как в qtafs.
3. Линк — статический в `squfs` и тесты через `LIB_OBJS`; внешних зависимостей нет кроме существующего squfs_crypto (libgcrypt).
4. WAL/биоск/ABI/ioctl не затронуты; kernel mapping отложен до интеграционной волны (page_io + `QNEX_FEAT_QMEM_MAP` — задача координатора).

### 2.5. CPU fallback как обязательный путь

Всё ядро — обычный детерминированный C++17: ни GPU, ни LLM, ни сети, ни внешних сервисов. Recovery (verify → heal → fetch, snapshot_load) работает на любой сборке `squfs`, включая `squfs-embedded` — инвариант 3 канона соблюдён конструктивно, а не конфигурацией.

## 3. Последствия

- `tests/test_qmem_gf2.cpp`: golden roundtrip (3 фиксированных входа), полный перебор потерь 0..4 плоскостей из 9 (3×256 комбинаций) с кворумным чтением до heal, differential self-check перестановки P против независимой реализации, chaos-вектор qtafs (`v1=12, healed=4, verify_after=0`, DATA-INTACT), QMEMSNP1 save→разрушение→load, teleport handoff, I-22 (QPG1/QDP1). Команда `squfs qmem-selftest` для ВМ-проверок.
- Замечания для интеграции: (1) SECDED-волна — Hamming(39,32) из `secded.c` планируется в squfs_crypto (матрица п. 6); страницы/дуплеты здесь SECDED не несут, точки привязки помечены в матрице, при желании — CRC32C из squfs_crypto; (2) kernel mapping должен использовать тот же seed 20261215 и ту же трёхступенчатую схему кворума, иначе differential tests CPU↔kernel расойдутся; (3) snapshot QMEMSNP1 (SQUFS-вариант с footer) и qtafs-вариант несовместимы по формату — миграция snapshot'ов qtafs не предусматривалась.

## 4. Откат

Ветка `squfs-autonomous-qmem` изолирована; файлы новые (кроме Makefile/CLI/run-tests.sh), удаление откатывает изменение.

---
[КУЗНЕЦ]
