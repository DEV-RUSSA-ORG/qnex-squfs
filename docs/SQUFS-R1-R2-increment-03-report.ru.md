# SQUFS R1–R2 · Инкремент 03 · Отчёт о выполнении (KASAN/UBSAN/lockdep + матрица 8×3 сбоя WAL через `/dev/qnex`)

- **Дата:** 2026-12-16 · **Ветка:** `squfs-r1-r2-increment-03` · **Базовый commit:** `e19f917687d0f67055d68cff284b05cf5e2b252c` (`squfs-r1-r2-increment-02`)
- **Commit реализации и прогона ВМ:** `4009672329c4156ca112759b421ad3105d35d6b2` (офлайн-сборка ядра `16:43:40Z → 17:07:12Z`, 23 мин 32 с; `ORCHESTRATE-03-OK`); итоговые отчёты оформлены следующим коммитом в той же ветке
- **Итог:** **PASS** — KASAN, UBSAN и lockdep активны и доказанно обнаруживают контрольные отказы; регрессия ABI/владения и **24/24** сценария жёсткого SysRq-сброса ВМ (8 точек WAL × 3 повтора) через `/dev/qnex` пройдены без единой находки санитайзеров; регрессия инкремента 01 — **11/11 PASS**; все временные ресурсы на `ai.lan` удалены.

## 1. Выполненные изменения

### 1.1. Проверка исходного состояния (п. 1 приказа)
1. Подтверждены ветка `squfs-r1-r2-increment-02` и commit `e19f917687d0f67055d68cff284b05cf5e2b252c`; рабочее дерево `/home/sme/squfs-wt` было чистым.
2. Проверено наличие всех отчётов, ADR-101…107, traceability matrix и `SQUFS-R1-R2-increment-02-test-output.log`.
3. Повторный прогон `./tests/run-isolated.sh` до создания ветки 03: **11/11 PASS, 0 FAIL**.
4. На `ai.lan` подтверждено отсутствие процессов QEMU инкремента 02, `/dev/qnex` и модуля `qnex` на хосте; три чужие ВМ `vos-c0..c2` (`/mnt/array/qnexstore-vos/`) не затрагивались.
5. Создана ветка `squfs-r1-r2-increment-03` от проверенного commit.

### 1.2. Сборка отладочного ядра ВМ (п. 2 приказа, ADR-108)
1. **Версия и источник:** сохранена база инкремента 02 — **Linux 6.1.176** в пакетировании Debian **`6.1.176-1`** (источник штатного `6.1.0-50-amd64`). Использованы официальные артефакты `deb.debian.org/debian` (bookworm): `linux-source-6.1_6.1.176-1_all.deb` (дерево с патчами Debian), `linux_6.1.176-1.dsc`, `linux_6.1.176.orig.tar.xz`, `linux_6.1.176-1.debian.tar.xz`.
2. **Криптографическая проверка (`vm/fetch-kernel-src.sh`, `vm/fetch-debs.sh`):** `gpgv` проверяет подпись `InRelease` ключами `Debian Stable Release Key (12/bookworm)` и `Debian Archive Automatic Signing Key (12/bookworm, 13/trixie)`; из секции `SHA256:` проверенного `InRelease` сверяются `Sources.xz` и `Packages.xz`, из которых — SHA256 всех `.deb`, `.dsc` и `.tar.xz`. Все проверки — `OK` (`logs/kernel-checksums.log`).
3. **Контейнерная изоляция (`vm/Containerfile.kernel`):** сборка на `ai.lan` в Podman с `--cpus=4 --memory=8g`, временное хранилище `< 4 ГиБ` (лимит 40 ГиБ). Загрузка — с сетью только на этапе подготовки; компиляция — с `--network=none`. Для удержания пикового RSS GCC 12 с KASAN/UBSAN (`net/mptcp/bpf.o`) ниже 8 ГиБ `bzImage` собирается с `-j2`, модули — с `-j4`. На хост не выполняется `make install`, не ставятся headers/modules/DKMS, не меняются загрузчик и cmdline хоста; бинарники ядра в Git не добавляются.
4. **Конфигурация (`vm/kernel-debug.config` → `logs/kernel-config-6.1.176-qnex-kasan`):** базовый `/boot/config-6.1.0-50-amd64` + `merge_config.sh` + `olddefconfig`, `LOCALVERSION="-qnex-kasan"` (`KERNELRELEASE=6.1.176-qnex-kasan`). Включены `KASAN` (`GENERIC`, `OUTLINE`, `EXTRA_INFO`), `KFENCE`, `UBSAN` (`BOUNDS`, `SHIFT`, `DIV_ZERO`, `BOOL`, `ENUM`, `SANITIZE_ALL`), `PROVE_LOCKING`, `DEBUG_LOCK_ALLOC`, `DEBUG_MUTEXES`, `DEBUG_SPINLOCK`, `DEBUG_RWSEMS`, `DEBUG_ATOMIC_SLEEP`, `DEBUG_OBJECTS` (`WORK`, `TIMERS`, `RCU_HEAD`, `PERCPU_COUNTER`), `DEBUG_LIST`, `DEBUG_SG`, `DEBUG_CREDENTIALS`, `DEBUG_NOTIFIERS`, `DEBUG_WX`. Сохранены `FORTIFY_SOURCE`, `HARDENED_USERCOPY`, `SLUB_DEBUG`, `PAGE_POISONING`, `INIT_ON_ALLOC_DEFAULT_ON`, `STRICT_KERNEL_RWX`, `STRICT_MODULE_RWX`, `LOCKUP_DETECTOR`, `SOFTLOCKUP_DETECTOR`, `DETECT_HUNG_TASK`, `MODVERSIONS`.
   - `UBSAN_ALIGNMENT` оставлен выключенным (дефолт x86_64): ядро намеренно использует невыровненные обращения в `mm/maccess.c` и загрузчике модулей, принудительное включение даёт тысячи ложных отчётов до начала тестов.
   - `DEBUG_INFO`/`DEBUG_INFO_BTF` выключены ради лимита 4 CPU / 8 ГиБ (стек-трейсы через `KALLSYMS_ALL` + `FRAME_POINTER`); `DEBUG_PAGEALLOC` в Kconfig 6.1 несовместим с KASAN (замещён `PAGE_POISONING` + `slub_debug=FZPU` + KASAN).
5. **Загрузка в ВМ:** напрямую через QEMU `-kernel vmlinuz -initrd initramfs.cpio.gz -append ...`, базовый образ ВМ не изменяется.

### 1.3. Подтверждение debug-инструментов (п. 4.1 приказа)
1. Отдельная загрузка `qnex.mode=selftest` со своим свежим `selftest.qcow2` и отдельным `selftest-serial.log`; `qnex.ko` в ней не загружается, `panic_on_warn` не выставляется.
2. Модуль `vm/selftest/qnex_debug_selftest.c` загружается только с `arm=1` и последовательно вызывает:
   - **lockdep** (`WARNING: possible circular locking dependency detected`) — цикл `A→B→A` на двух свободных mutex в одном потоке без реальной взаимоблокировки; выполняется **до** KASAN, т. к. отчёт KASAN штатно отключает lockdep (`add_taint(TAINT_BAD_PAGE, LOCKDEP_NOW_UNRELIABLE)` в `mm/kasan/report.c`);
   - **UBSAN** (`shift-out-of-bounds`, `array-index-out-of-bounds`);
   - **KASAN** (`BUG: KASAN: stack-out-of-bounds` при обращении `arr[7]` за границу стекового `int[4]`, пересекающую stack-redzone).
3. Контрольные маркеры: `SELFTEST_KASAN_DETECTED=1`, `SELFTEST_UBSAN_SHIFT_DETECTED=1`, `SELFTEST_UBSAN_BOUNDS_DETECTED=1`, `SELFTEST_LOCKDEP_DETECTED=1`, `QNEX_SELFTEST_ALL_DETECTED`. Журнал self-test не смешивается с оценкой чистоты `qnex`.

### 1.4. Регрессия ABI и владения (п. 4.2 приказа)
`tests/test_qnex_kernel.cpp` повторяет все проверки инкремента 02 под санитайзерами и усиливает многопоточную нагрузку:
1. ABI v1.0 negotiation и негативные ioctl (версия, magic, size, flags, NULL, неизвестная команда).
2. Геометрия 8/64 КиБ, выравнивание, границы устройства, NULL/invalid user pointers.
3. Эксклюзивный attach `loop`/`ram`/`virtio`, отказ regular-файлу и `/dev/null`, open/close и авто-освобождение владения при `close()`.
4. CMPXCHG-владение: acquire/transfer/release, привязка capability к новому fd, отказ устаревшему владельцу до выдачи bio.
5. Гонка захвата **4 потока × 2000 итераций = 8000 операций** (увеличена в 10 раз против 800 в инкременте 02).
6. Новая гонка **4 потока × 250 итераций = 1000 транзакций** с реальными 8-КиБ записью/чтением через `/dev/qnex` и проверкой данных (`0` новых stale-отказов и `0` ошибок I/O).
7. `WRITE_EIO` и `FLUSH_EIO` — возврат `-EIO` без ложного ACK; сверка kernel Streebog-256 с `libgcrypt`.

### 1.5. Матрица 8×3 сбоя WAL через `/dev/qnex` с hard reset (п. 4.3 приказа)
Новый тест `tests/test_wal_vm.cpp` и цикл в `vm/init.sh`:
1. Каждый из 24 сценариев `(fp=1..8, rep=1..3)` выполняется на **новом независимом наборе данных** (уникальные seed для базового экстента, старого и нового кванта) на свежем `data.qcow2` 64 МиБ.
2. Состояние переживает hard reset, т. к. хранится на самом `/dev/vda` через `/dev/qnex`: `CtrlBlock` (экстент 1, CRC32C+SECDED), таблица 24 × `ResultRecord` (экстент 2, CRC32C), маркер `PHASE3` (экстент 3), целевой экстент (экстент 4, квант №3 по смещению `942080`), sentinel-экстент (экстент 5).
3. В точке `FaultPoint fp` обработчик печатает `CRASH_RESET_NOW` и немедленно инициирует SysRq `b` (с запасным сбросом из `/init`). Всего за прогон — **25 загрузок, 24 жёстких сброса**.
4. После каждого сброса фиксируются: `fp`, `rep`, `commit_durable`, состояние WAL до replay (`empty/prepared/committed_pending/applied`), состояние кванта до replay (`old`/`new`, проверка отсутствия рваных данных и целостности 7 соседних квантов), `committed_found`/`applied_now` первого и второго replay, хэш экстента Стрибог-256, итоговый `verify`.
5. Семантика подтверждения:
   - `fp=1` (`AfterWalData`) и `fp=2` (`AfterWalFlush`): заголовок `PREPARED`, commit ещё не выполнен — данные остаются старыми (`applied_now=0`);
   - `fp=3` (`AfterCommitMarker`): допустимо старое или новое целиком (на `/dev/qnex` commit-маркер уже сброшен flush'ем → восстанавливается новое, `applied_now=1`);
   - `fp=4` (`AfterCommitFlush`): ACK/commit durable, экстент ещё не записан — до replay старый квант и `committed_pending=1`, после replay новый квант (`applied_now=1`);
   - `fp=5,6` (`AfterExtentWrite/Flush`): экстент уже записан, WAL `COMMITTED` — после replay новый квант (`applied_now=1`, повторная запись идемпотентна);
   - `fp=7,8` (`AfterAppliedMarker/Flush`): WAL уже `APPLIED` — `applied_now=0`, новый квант на месте.
6. Повторный replay всегда даёт `applied_now=0`, `committed_found=0` и идентичный хэш экстента; sentinel-экстент неизменен.
7. **Read-only verify до и после** проверяется побитово: Streebog-512 региона `[0, 1 МиБ)` (суперблоки + весь WAL + экстенты 0..5) до и после каждого `verify_image_ro` совпадает во всех 48 проверках (`ro_verify_unchanged=1`).
8. Полный `serial.log` всех 25 загрузок проверяется на хосте: **0** `BUG/Oops/WARNING/Call Trace/KASAN/UBSAN/lockdep` findings в `qnex`.

### 1.6. Повторные циклы и регрессии (п. 4.4 приказа)
1. 10 циклов `rmmod qnex` / `insmod /qnex.ko` + `abi-check` под debug-ядром — PASS.
2. Сценарий SysRq reset после ACK из инкремента 02 (`--crash-at 4`) входит в матрицу как `fp=4, rep=1..3` — 3/3 PASS.
3. Регрессия инкремента 01 `./tests/run-isolated.sh` на дереве инкремента 03 — **11/11 PASS**.
4. VFS/mount, каталоги/inode, CAS, NASM, DMA, кластер, PQC, LLM, GPU/ASIC и root FS не добавлялись.

## 2. Дефекты и исправления
1. **Дефектов в `kmod/qnex.c`, `WalEngine` и коде SQUFS01 не выявлено** — ни KASAN, ни UBSAN, ни lockdep, ни 24 жёстких сброса не обнаружили ошибок памяти, синхронизации или целостности. Производственный код модуля и WAL в инкременте 03 не менялся.
2. Все устранённые в ходе подготовки замечания относились к новому тестовому harness и конфигурации ВМ (подробный перечень — в `SQUFS-R1-R2-increment-03-test-report.ru.md`, разд. 6).
3. Наблюдение на будущее (не дефект в текущей модели): `QNEX_IOC_GET_STATS` читает 64-битные счётчики без удержания `g_ctx.lock`; на x86_64 выравненные 64-битные чтения атомарны и санитайзеры/lockdep нарушений не зафиксировали, но при введении KCSAN в следующих инкрементах чтение стоит обернуть в `g_ctx.lock`.

## 3. Архитектура изменений
- `vm/kernel-debug.config`, `vm/Containerfile.kernel`, `vm/fetch-kernel-src.sh`, `vm/build-kernel.sh` — проверяемая офлайн-сборка debug-ядра `6.1.176-qnex-kasan`.
- `vm/Containerfile.vm`, `vm/prepare-vm.sh`, `vm/fetch-debs.sh`, `vm/run-vm.sh`, `vm/orchestrate.sh`, `vm/init.sh`, `vm/init-selftest.sh` — автоматический жизненный цикл одноразовой ВМ (self-test → main 8×3 → аудит → экспорт → удаление).
- `vm/selftest/qnex_debug_selftest.c` — изолированный позитивный контроль детекторов.
- `tests/test_wal_vm.cpp`, `tests/test_qnex_kernel.cpp`, `Makefile` — матрица 8×3 и усиленные многопоточные тесты.
- `docs/ADR/ADR-108-*.{ru,en}.md`, `docs/README.{ru,en}.md`, `docs/QNEX-UAPI-ABI.{ru,en}.md` — синхронная RU/EN документация.

## 4. Ограничения (явно не реализовано)
1. Нет VFS/mount, каталогов/inode, root FS, снапшотов, CAS-дедупликации, торового представления `T^N_L`, NASM-оптимизаций, DMA, zero-copy SPSC/MPMC и полноценного QNEXQMEM (`QNEX_FEAT_QMEM_MAP` не заявляется).
2. Нет кластера `2N+1` / `NM+AB`, PQC-транспорта, телепортации, тиринга NVMe/LTO, LLM-адаптации, GPU/ASIC, лицензирования (кроме fail-open stub).
3. SysRq `b` проверяет сброс CPU/ВМ **с сохранением** уже сброшенных (`blkdev_issue_flush`) записей на виртуальный диск; отдельная модель внезапной потери питания с отбрасыванием volatile-кэша гипервизора (QMP stop + discard overlay) в этот инкремент не входила.
4. В тестовом ядре выключены `DEBUG_INFO`/`DEBUG_INFO_BTF` (ограничение RAM/CPU) и `UBSAN_ALIGNMENT` (ложные срабатывания на x86_64); KCSAN и `FAULT_INJECTION` не включались.
5. Производительность на ramdisk/loop/qcow2 не измерялась и не заявляется. Production readiness и поддержка непроверенных ОС не заявляются.

## 5. Очистка ресурсов и неизменность хоста
После экспорта журналов автоматически удалены: одноразовая ВМ, `selftest.qcow2` и `data.qcow2`, `/mnt/array/qnex/squfs-r1r2-03` (включая дерево сборки ядра), `/mnt/array/qnex/squfs-r1r2-03-kcache`, временные образы `localhost/squfs-r1r2-kernel-builder:debian12` и `localhost/squfs-r1r2-vm-builder:debian12`. Ядро хоста `ai.lan` (`6.8.0-155-generic`), `/dev`, модули хоста, ВМ `vos-c0..c2`, архив `/home/sme/Downloads/qtafs-backup-seclock000/` и узлы `swarm000`/`seclock000`/QNEX vOS не изменялись. `git push` и публикация релизов не выполнялись.

---
[КУЗНЕЦ] · [ЗАСЛОН]
