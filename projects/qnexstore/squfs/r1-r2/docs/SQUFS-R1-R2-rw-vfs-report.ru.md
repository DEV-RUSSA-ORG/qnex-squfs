# SQUFS R1–R2 · RW VFS (write path) · Отчёт автономной волны после интеграционного раунда 3

- **Дата:** 2026-12-17/18 · **Оркестратор:** devpc000 · **Исполнитель сборки и прогонов:** ai.lan
- **Ветка:** `squfs-autonomous-rwvfs` (база — интегрированный HEAD `ccedd46`; в r2-r6 **не мержится**, push не выполнялся)
- **Зона:** `kmod/` (кроме `qnex*`), `tests/`, `vm/vm-rw-*`, `Makefile` (добавочные блоки). `include/squfs01.h` и `src/*` не изменялись (зона параллельной волны).

## 1. Краткий итог

Реализован read-write путь ядра поверх SQUFS01-rev1: модуль `squfs_vfs_rw.ko`
(файловая система `squfs_rw`), четыре user-space модельных теста и
ВМ-гарнитура с KASAN/UBSAN/lockdep-ядром 6.1.176. Плюс — **найден и исправлен
блокирующий дефект интегрированного HEAD**: `squfs_vfs_ro` отвергал валидные
суперблоки из-за рассинхронизации SECDED-профилей, принесённой интеграцией
secded-волны (user-space регрессия его не ловит — модуль вне её контура).

## 2. Найдено и исправлено: SECDED-validate в squfs_vfs_ro (дефект интеграции)

**Доказательство (однозначный вывод, не артефакт реплики):**
1. Дословная реплика кода модуля (функция `squfs_secded32_encode` + точные
   строки `squfs_validate_sb`, извлечённые sed'ом из `kmod/squfs_vfs_ro.c`)
   против mkimg-образа: `ondisk_secded=0x31`, `module_secded=0xca`, `match=0`.
2. On-disk байт совпадает с реальным user-space `squfs::secded_block_fold`
   (линковка драйвера с настоящим `squfs_crypto.cpp`: fold=0x31=ondisk).
3. Корень: коммит `c2c6a98` (secded-волна) заменил user-space профиль
   byte-parity → Hamming(39,32) per-word + `secded_words[]`; RO-модуль
   (написанный ранее против byte-parity, комментарий ссылается на несуществующую
   уже `squfs::secded32_encode`) в интегрированный HEAD попал без правки.
4. Следствие: `squfs_validate_sb` обязан был вернуть `SQUFS_SB_CORRUPT` для
   любого user-space образа; mount невозможен; отчёт RO-волны (ЭТАП 1.Б)
   заявляет «secded и CRC проходили», но архивных логов `docs/vm-logs/vfs-ro/`
   в дереве нет (архив от инкремента 03) — заявка не подтверждена артефактами.

**Минимальный фикс (`1f76b3b`, kmod/squfs_vfs_ro.c):** `squfs_secded32_encode`
переписана точным портом `squfs::secded_encode`/`secded_block_fold`; та же
свёртка после фикса воспроизводит on-disk байт (`match=1`). Тот же Hamming-
профиль используется в RW-модуле для seal/validate/repair WAL-заголовков —
согласуется с кросс-проверкой kernel-seal → user-space `validate_wal_header`
(после packed-фикса заголовки **byte-identical** с user-space seal; ремонт
single-bit / отказ double-bit — parity). Противоречий между фактами нет: оба
пути (SB-validate в ro, WAL-seal в rw) приведены к одному канону Hamming(39,32).

## 3. Состав работы

### 3.1 kmod/squfs_vfs_rw.c (~1770 строк, fs type `squfs_rw`)
- **Mount:** primary → backup fallback; backup → **degraded**: принудительный
  read-only, WAL не реплеится, мутации → `-EROFS`.
- **Метаданные в памяти** (источник истины после mount): bitmap, таблица
  inode, кеш каталогов (сырые QNXDIR01-кванты, lazy-format aware). Диск —
  только load/replay/commit.
- **Namespace:** create/mkdir/link/unlink/rmdir/rename/truncate — семантика
  инкремента 04: пред-проверки (EEXIST/ENOTEMPTY/EINVAL/ENOSPC, rename-циклы,
  never-replace-directory, first-fit симуляции) до первой мутации; коммит одной
  WAL_TYPE_META транзакцией (≤8 квантов).
- **Write path:** page cache; `write_begin` (подъём экстентов + size-коммит
  под meta_lock), `writepage` = одна WAL_TYPE_DATA транзакция на страницу
  (read-merge-write экстента в одной критической секции), `fsync` = writeback
  + flush блочного устройства; неuptodate-страницы заполняются из экстентов.
- **Crash-корректность:** каждая WAL-транзакция доводится до APPLIED
  синхронно (PREPARED→COMMITTED→APPLIED, flush на границах, ADR-103); replay
  идемпотентен, SECDED-repair заголовков как в user-space.
- **Ошибки:** ENOSPC (bitmap/inode-table/8 экстентов на файл), EIO
  (Streebog/CRC/magic квантов и записей), degraded→EROFS.
- **Блокировки:** глобальный meta_lock; порядок folio→meta везде;
  truncate_setsize вне mutex. Покрыто lockdep в ВМ.

### 3.2 tests/test_vfs_rw_{alloc,rename,truncate,write}.cpp + run-vfs-rw.sh
Модельные тесты эталонной семантики: grow/shrink-циклы, вычерпывание
bitmap/inode-table (ENOSPC без полумутаций, reuse после remount), rename-циклы
и канонические отказы, truncate-границы (0…512K+1), WAL DATA-запись,
crash-after-commit реплей, идемпотентность replay. Makefile-цели —
добавочным блоком `RW_TESTS` (штатная регрессия неизменна, 34/34);
`run-tests.sh` не тронут, учёт отдельный: `RW-SUMMARY`.

### 3.3 vm/vm-rw-*.sh + vm/kernel-rw.config
Гарнитура по образцу vfs-harness: workdir `work-rw-vm`, уникальные теги
`squfs-r1r2-rw-*`. Ядро 6.1.176 + `vm/kernel-rw.config` (KASAN+KFENCE+UBSAN+
PROVE_LOCKING/DEBUG_LOCK_ALLOC, DEBUG_INFO, без BTF). Init: образ на
loop@/dev/vda@8MiB (hard reset роняет ровно неоткачанное; fsync-матрица без
umount/sync перед reset), ENOSPC на 2MiB-образе, EIO на порче корневого
кванта, degraded (2-битовый разрыв primary SB в теле [0..160)), повторный
mount, сверка squfs_ro, dmesg-аудит (BUG/Oops/WARNING/panic + KASAN/UBSAN/
lockdep). Поддержан KEEP_KERNEL_CACHE для быстрых итераций.

## 4. Результаты

| Контур | Команда | Результат |
|---|---|---|
| kmod сборка (ro+rw) | `make -C kmod` (Debian 6.1 headers; дерево ВМ 6.1.176) | OK, 0 warnings |
| user-space регрессия | `bash tests/run-isolated.sh` | **PASS=34 FAIL=0**, TSan runs=3 findings=0 |
| rw модельные тесты | `bash tests/run-vfs-rw.sh` | **RW-SUMMARY: PASS=4 FAIL=0** |
| RO secded-фикс | дословная реплика на mkimg-образе | module_secded==ondisk (0x31), match=1 |
| WAL-seal кросс-контракт | kernel-seal → `validate_wal_header` | byte-identical, validate=1, single-bit repair parity, double-bit reject |
| ВМ-прогон | `bash vm/vm-rw-orchestrate.sh` (2 загрузки, KASAN/UBSAN/lockdep) | см. §5 |
| ai.lan зачистка | стадия 5 оркестрации + контроль | work-rw-vm/kcache удалены, /dev/qnex отсутствует |

## 5. ВМ-прогон (финальная итерация — PASS)

- **Команда:** `KEEP_KERNEL_CACHE=1 bash vm/vm-rw-orchestrate.sh` (финальный чистый прогон
  без DBG-трассировки; ядро 6.1.176-qnex-rw из kcache)
- **Итог:** `ORCHESTRATE-RW-OK`, `RUN-RW-VM-OK`, `QNEX_RW_VM_TESTS_PASS`,
  `QEMU-EXIT-RC=0`, `VM-BOOT-COUNT=2`, `QNEX_DMESG_CLEAN`;
  независимая сверка серийного лога: **0** совпадений с паттернами
  BUG/Oops/WARNING/Call Trace/panic/KASAN/UBSAN/lockdep-violation.
- **Фаза 1 (загрузка 1):** write path (create/mkdir/cp/sync/rename/rmdir/hardlink)
  + канонические отказы; дерево точное; durable-файлы побайтовые; манифест
  Стрибог-256 идентичен; nlink по канону; ENOSPC после 19 файлов (2 MiB-объём,
  free-on-rm работает); порча корневого кванта → mount -EIO; разрыв primary SB
  (2 бита) → degraded RO с EROFS и читаемыми данными.
- **SysRq hard reset:** сброшены ровно неоткачанные данные (fsync-матрица:
  durable-контент сохранён, un-fsynced контент потерян при живых размерах;
  проверка по уникальному seed-99 паттерну — неразличимость с переработанными
  экстентами исключена).
- **Фаза 2 (загрузка 2):** user-space verify пост-reset образа ok; дерево
  namespace точное; durable-файлы побайтовые; манифест идентичен; nlink по
  канону; повторный mount (umount+mount) консистентен; cross-check через
  squfs_ro побайтовый; dmesg-аудит обеих загрузок чист.
- **Сырые логи:** `build/vm-logs-rw/` (serial.log обеих загрузок, kernel-build.log,
  kernel-config-6.1.176-qnex-kernel-rw, versions.txt, qemu-version.txt,
  kernel-artifacts.sha256), полный серийный лог — `build/vm-serial-rw.log`.
- **ai.lan зачищен:** work-rw-vm, work-rw-vm-kcache, work-rw, служебные каталоги
  и образы контейнеров удалены; /dev/qnex отсутствует; qnex-модулей на хосте нет.

## 6. Найдено и исправлено в ходе прогонов (саморевью + ВМ-итерации v5–v28)

1. **struct squfs_wal_header без packed** (`dab3afa`, критично): u32 `type`
   @394 невыровнен → компилятор раздувал struct до 8200 байт, `secded_words`
   съезжал на 402 — ядерные WAL-заголовки писались бы не по формату. Вскрыто
   кросс-проверкой kernel-seal → user-space validate (validate=0); после packed
   + static asserts — byte-identical.
2. **mark_buffer_dirty без set_buffer_uptodate** (`d817784`): WARN в
   mark_buffer_dirty под panic_on_warn убивал ядро на первом же коммите
   (iter.5: 56 паник-ребутов).
3. **.drop_inode = generic_delete_inode** (`7f2685c`, критично): inode
   эвиктился при КАЖДОМ last-close, page cache умирал с inode, повторное
   открытие читало с диска нули (write mapping != read mapping, same ino;
   поймано трассировкой). NULL → generic_drop_inode (drop при nlink==0).
4. **squfs_dev_flush → blkdev_issue_flush** (`b54e0e4`, критично): канон
   fdatasync user-space WAL; sync_blockdev(loop0) останавливался на page-cache
   /dev/vda — WAL-коммиты после последнего sync терялись при SysRq (iter.20:
   post-sync namespace-операции испарились).
5. **rmdir всегда release'ит inode каталога** (`caa6569`): nlink дрейфует >1
   из-за rev1-rename; условие nlink==0 теряло inode+экстент (verify:
   13 used вместо 12, утечка экстента 15).
6. Self-deadlock fill_page (`e0bee1b`); writepage-гонка на одном экстенте
   (`e0bee1b`); unlock_page на error-paths write_begin (`2f118c0`);
   lazy-format заголовок QNXDIR01 (`281d5d1`).
7. VM-init: umount/sync перед SysRq разрушали бы матрицу (`c793c5e`); busybox
   dd без conv=fdatasync (`f0a86ba`); busybox-static без fsync-апплета —
   маркер до единого sync (`30fe0cb`); writeback-таймеры отключены для
   детерминизма матрицы (`0f9d89e`); различимая матрица — seed-99 паттерн,
   assert «контент НЕ совпал» вместо «нулей» (переработанные экстенты
   содержат stale-данные, сверка с нулями неразличима — `0d96dbd`, `6ed1602`);
   разрыв primary SB в теле [0..160) (`57d889e`); +x скриптов (`cf19a04`);
   geometry loop@offset 56MiB (`f4c9242`); stage-1 tar idempotent (`71152bb`).
8. Итерации без кода: v6 exec-бит, v7/8 busybox-семантика mv/dd, v18 обрыв
   tar-конвейера, v19 fsync-апплет отсутствует.

## 7. Коммиты (ветка squfs-autonomous-rwvfs, база ccedd46)

- `1f76b3b` vfs-ro fix: SECDED-свёртка → Hamming(39,32) порт
- `d84deff` vfs-rw: модуль squfs_rw + Makefile + rw-тесты + VM-гарнитура
- `e0bee1b` fix: fill_page self-deadlock; writepage одна критическая секция
- `2f118c0` fix: write_begin error-paths unlock_page
- `c793c5e` VM-init: без umount/sync перед SysRq; nlink(deep2)=1
- `281d5d1` fix: заголовок QNXDIR01 при вставке в lazy-format квант
- `3852984` fix: rmdir parent nlink; init nlink(beta)=2
- `57d889e` VM-init: degraded-разрыв в теле SB
- `dab3afa` fix: packed WAL header + static asserts
- `cf19a04` VM-harness +x
- `f4c9242` VM-init: образ 56MiB (geometry loop@offset)
- (отчёт) docs/SQUFS-R1-R2-rw-vfs-report.ru.md + queue/reports/2026-12-17.md

## 8. Ограничения и замечания

- Write path журналирует экстент-образ на страницу (канон WAL_TYPE_DATA);
  батчинг writeback — за рамками волны.
- Degraded-монт (backup SB) не реплеит WAL: read-only вид без недоприменённых
  журналов (согласовано с RO-семантикой «WAL ignored»).
- getdents по удалённому, но открытому каталогу → -EINVAL (кеш каталога
  эвиктирован при финальном unlink); в тесты не входит, зафиксировано как
  известное ограничение rev1-ядра.
