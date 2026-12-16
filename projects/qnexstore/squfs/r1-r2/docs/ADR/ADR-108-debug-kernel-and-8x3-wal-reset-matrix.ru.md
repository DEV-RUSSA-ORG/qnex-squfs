# ADR-108 — Отладочное ядро ВМ (KASAN/UBSAN/lockdep) и матрица 8×3 сбоя WAL через `/dev/qnex` (инкремент R1–R2-03)

- **Дата:** 2026-12-16 · **Статус:** ACCEPTED · **Ветка:** `squfs-r1-r2-increment-03`
- **Нормативная база:** `SQUFS-CANON-v1.ru.md` (A,1; C,1; инварианты 1, 2), приказ на инкремент R1–R2-03 (в1 = вариант А, в2 = сборка ядра в изолированном контейнере на `ai.lan`, в3 = `ai.lan` исполнителем ВМ)

## 1. Контекст
В инкременте R1–R2-02 стоковое ядро Debian `6.1.0-50-amd64` не содержало KASAN, UBSAN и lockdep (`# CONFIG_... is not set`), а жёсткий SysRq-сброс ВМ был проверен только на одной точке сбоя (`AfterCommitFlush`). Требуется активировать динамические детекторы памяти, UB и блокировок и доказать сохранность подтверждённых записей и идемпотентность replay на всех восьми точках сбоя WAL (по три независимых повтора) через `/dev/qnex` без установки чего-либо на хост.

## 2. Решение

### 2.1. Происхождение и проверка исходников ядра
1. Используется та же базовая версия, что и в инкременте 02: **Linux 6.1.176** в пакетировании Debian **`6.1.176-1`** (источник штатного `6.1.0-50-amd64`), чтобы эффект debug-конфигурации не смешивался со сменой версии ядра.
2. Загружаются официальные артефакты `deb.debian.org/debian` (bookworm): `InRelease`, `Sources.xz`, `Packages.xz`, `linux-source-6.1_6.1.176-1_all.deb`, `linux_6.1.176-1.dsc`, `linux_6.1.176.orig.tar.xz`, `linux_6.1.176-1.debian.tar.xz`.
3. Цепочка доверия: `gpgv` проверяет подпись `InRelease` ключом `Debian Stable Release Key (12/bookworm)` и автоматическими ключами архива; из расшифрованного `InRelease` берётся строго секция `SHA256:` для `Sources.xz` и `Packages.xz`; из них — SHA256 пакета `linux-source-6.1` и тарболлов исходников. Результат фиксируется в `logs/kernel-checksums.log`.
4. Сборка выполняется в Podman-контейнере (`--cpus=4 --memory=8g`, временный каталог `< 40 ГиБ`) в два этапа: подготовка контейнера/загрузка с сетью → офлайн-сборка с `--network=none`. Компоновка `bzImage` ведётся с `-j2` (GCC 12 с KASAN/UBSAN на `net/mptcp/bpf.o` при `-j4` превышает 8 ГиБ cgroup-лимита), модули — с `-j4`. На хост не выполняется `make install`, не ставятся headers/modules/DKMS, не меняются загрузчик и cmdline хоста.

### 2.2. Конфигурация отладочного ядра (`vm/kernel-debug.config`)
1. Базовый `.config` — `/boot/config-6.1.0-50-amd64` из пакета `6.1.176-1` + `merge_config.sh` + `make olddefconfig`; `CONFIG_LOCALVERSION="-qnex-kasan"` (`KERNELRELEASE=6.1.176-qnex-kasan`).
2. Включаются: `CONFIG_KASAN=y` (`GENERIC`, `OUTLINE`, `EXTRA_INFO`), `CONFIG_KFENCE=y` (`SAMPLE_INTERVAL=100`), `CONFIG_UBSAN=y` (`BOUNDS`, `SHIFT`, `DIV_ZERO`, `BOOL`, `ENUM`, `SANITIZE_ALL`), `CONFIG_PROVE_LOCKING=y`, `CONFIG_DEBUG_LOCK_ALLOC=y`, `DEBUG_MUTEXES`, `DEBUG_SPINLOCK`, `DEBUG_RWSEMS`, `DEBUG_ATOMIC_SLEEP`, `DEBUG_OBJECTS` (`WORK`, `TIMERS`, `RCU_HEAD`, `PERCPU_COUNTER`), `DEBUG_LIST`, `DEBUG_SG`, `DEBUG_CREDENTIALS`, `DEBUG_NOTIFIERS`, `DEBUG_WX`. `CONFIG_UBSAN_ALIGNMENT` оставлен выключенным (архитектурный дефолт x86_64: ядро намеренно выполняет невыровненные обращения в `mm/maccess.c`, загрузчике модулей и string-функциях, из-за чего принудительное включение даёт тысячи ложных отчётов ещё до запуска тестов).
3. Сохраняются проверки инкремента 02: `FORTIFY_SOURCE`, `HARDENED_USERCOPY`, `SLUB_DEBUG`, `PAGE_POISONING`, `INIT_ON_ALLOC_DEFAULT_ON`, `STRICT_KERNEL_RWX`, `STRICT_MODULE_RWX`, `LOCKUP_DETECTOR`, `SOFTLOCKUP_DETECTOR`, `DETECT_HUNG_TASK`, `MODVERSIONS`.
4. `CONFIG_DEBUG_INFO=n` и `CONFIG_DEBUG_INFO_BTF=n` отключают только DWARF/BTF (экономия RAM/диска при лимите 4 CPU / 8 ГиБ); символы и трассировки стеков обеспечиваются `KALLSYMS_ALL` + `FRAME_POINTER`. `DEBUG_PAGEALLOC` в 6.1 несовместим с KASAN на уровне Kconfig (вытесняется `olddefconfig`); отраву страниц и SLUB-объектов обеспечивают `PAGE_POISONING` + `slub_debug=FZPU` + KASAN.
5. Загрузка ВМ — напрямую через QEMU `-kernel vmlinuz -initrd initramfs.cpio.gz -append ...`; собранные ядра и `.ko` в Git не добавляются.

### 2.3. Контрольный self-test детекторов (изолированная загрузка)
1. Модуль `vm/selftest/qnex_debug_selftest.c` отказывается загружаться без параметра `arm=1` и загружается **только** в отдельной загрузке `qnex.mode=selftest` со своим свежим `selftest.qcow2` и отдельным `selftest-serial.log`; `qnex.ko` в этой загрузке не загружается.
2. Намеренно вызываются: цикл `A→B→A` на двух свободных mutex в одном потоке (lockdep `possible circular locking dependency detected` **без** реальной взаимоблокировки), сдвиг `1U << 40` и индекс `arr[7]` для стекового `int[4]` (UBSAN `shift-out-of-bounds` и `array-index-out-of-bounds`; обращение `arr[7]` также пересекает stack-redzone, поэтому KASAN фиксирует `stack-out-of-bounds`, а последующее чтение за границей 32-байтного `kmalloc` подавляется штатным single-shot режимом KASAN).
3. Проверка lockdep выполняется **до** KASAN: отчёт KASAN вызывает `add_taint(TAINT_BAD_PAGE, LOCKDEP_NOW_UNRELIABLE)` (`mm/kasan/report.c`), штатно отключая lockdep. В self-test загрузке `panic_on_warn` не выставляется; модуль выгружается штатно через `rmmod`. Журнал self-test хранится отдельно и не смешивается с оценкой чистоты `qnex`.

### 2.4. Матрица 8×3 сбоя WAL через `/dev/qnex` с SysRq hard reset
1. Основная загрузка (`qnex.mode=main`) выполняется с `slub_debug=FZPU page_poison=1 init_on_alloc=1 panic_on_warn=1 oops=panic`, `-nic none`, 2 vCPU, 2 ГиБ RAM, свежий `data.qcow2` 64 МиБ.
2. Состояние испытаний хранится на самом `/dev/vda` (поэтому переживает SysRq `b`):
   - экстент 1 (`720896`) — `CtrlBlock` (8 КиБ, CRC32C + SECDED): `(fp, rep, stage, commit_durable, seeds, acked_writes_before, region_streebog512)`;
   - экстент 2 (`786432`) — таблица 24 × `ResultRecord` (256 Б каждая, CRC32C);
   - экстент 3 (`851968`) — маркер `PHASE3` для ветвления `/init` после сброса;
   - экстент 4 (`917504`) — целевой экстент WAL (квант №3 по смещению `942080`);
   - экстент 5 (`983040`) — контрольный sentinel-экстент (проверка отсутствия побочной записи).
3. Каждая серия `(fp, rep)` начинается с записи исходного экстента (`seed_base` + `q_old` в кванте №3) через `WalEngine` на `/dev/qnex`, затем вооружается `CtrlBlock.stage=1` и выполняется `write_quantum(TARGET_QUANT, q_new)`. В момент `FaultPoint fp` обработчик пишет `CRASH_RESET_NOW` и немедленно инициирует SysRq `b` (с запасным сбросом из `/init`).
4. После перезагрузки `/init` видит `PHASE3` и запускает `test_wal_vm --recover`:
   - read-only `verify` до replay + побитовое сравнение Streebog-512 региона `[0, 1 МиБ)` (суперблоки + весь WAL + экстенты 0..5) до и после `verify`;
   - проверка отсутствия рваных квантов и целостности всех 7 соседних квантов экстента;
   - `fp=1` (`AfterWalData`: заголовок `PREPARED` и payload записаны, явный `sync` ещё не вызван) и `fp=2` (`AfterWalFlush`: `sync` выполнен): на диске `PREPARED`, replay игнорирует транзакцию (`applied_now=0`), данные остаются старыми; `fp=3`: допустимо старое или новое целиком; `fp=4..8`: подтверждённая запись применяется ровно один раз (`applied_now=1` для `4..6`, `0` для `7..8`, где WAL уже `APPLIED`);
   - повторный `replay` → `applied_now=0`, `committed_found=0`, хэш экстента до/после второго replay совпадает;
   - повторный read-only `verify` после replay + проверка неизменности региона и sentinel-экстента.
5. Весь `serial.log` всех 25 загрузок проверяется на хосте: ровно 24 `CRASH_RESET_NOW`, 24 `CRASH_CASE_RESULT` (по 3 на каждую точку), `CRASH_MATRIX_8x3_ALL_PASS`, отсутствие `BUG/Oops/WARNING/Call Trace/KASAN/UBSAN/KFENCE/lockdep`.

## 3. Последствия
- Динамические детекторы KASAN, UBSAN и lockdep активны и доказанно обнаруживают контрольные отказы; все регрессии ABI/владения (включая гонку захвата 8000 операций и гонку 4 потоков с реальным 8-КиБ I/O — 1000 транзакций) и все 24 сценария hard-reset WAL проходят под санитайзерами.
- ВМ, overlay, дерево сборки ядра и временные контейнеры удаляются после экспорта журналов; хост `ai.lan` не изменяется.

## 4. Откат
Ветка `squfs-r1-r2-increment-03` изолирована; откат — удаление ветки/worktree и каталога `/mnt/array/qnex/squfs-r1r2-03` на `ai.lan`.

---
[КУЗНЕЦ] · [ЗАСЛОН]
