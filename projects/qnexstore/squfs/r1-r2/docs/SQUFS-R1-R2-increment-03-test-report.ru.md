# SQUFS R1–R2 · Инкремент 03 · Протокол тестирования и сырые результаты

- **Дата:** 2026-12-16 · **Оркестратор:** `devpc000` · **Исполнитель ВМ и сборки ядра:** `ai.lan`
- **Итог:** self-test KASAN/UBSAN/lockdep — **PASS**; все тесты в ВМ — **PASS** (`QNEX_ALL_VM_TESTS_PASS`, `QNEX_DMESG_CLEAN`, `FULL-SERIAL-LOG-CLEAN`); матрица 8×3 hard-reset WAL через `/dev/qnex` — **24/24 PASS**; регрессия инкремента 01 — **11/11 PASS**; находок санитайзеров/lockdep в `qnex` — **0**.

## 1. Окружение и зафиксированные версии

| Компонент | Версия / значение |
|---|---|
| Хост ВМ и сборки | `ai.lan` (Ubuntu 24.04.5, ядро хоста `6.8.0-155-generic`, 2×Intel Xeon E5-2690 @ 2.90 GHz, 251 ГиБ RAM) |
| Пользователь на хосте | `sarm` (без `sudo`; пакеты и модули в хост не устанавливались) |
| Контейнеры сборки | Podman (`localhost/squfs-r1r2-kernel-builder:debian12`, `localhost/squfs-r1r2-vm-builder:debian12` на базе `debian:12-slim`), `--cpus=4 --memory=8g`; компиляция ядра с `--network=none` |
| Компилятор ядра / user-space | `gcc-12 (Debian 12.2.0-14+deb12u1) 12.2.0`, `g++ 12.2.0`, GNU Make 4.3, GNU ld 2.40, `libgcrypt20-dev 1.10.1-3+deb12u1` |
| Исходники ядра | Debian `linux-source-6.1` **`6.1.176-1`** (`pool/main/l/linux/linux-source-6.1_6.1.176-1_all.deb`, SHA256 `9305d1a1…d99c094`); подлинность `InRelease` подтверждена `gpgv` |
| Ядро ВМ | **`6.1.176-qnex-kasan`** (`#1 SMP PREEMPT_DYNAMIC`), базовый `.config` от `6.1.0-50-amd64` + `vm/kernel-debug.config` |
| SHA256 `vmlinuz` | `ecec2a0bb45f8969b36a2a696f5dfc75fae55bbdcfb7d7ff6e24d6f33634b045` (`docs/vm-logs/kernel-artifacts.sha256`); все 9 `.ko` модулей ядра побитно совпали между двумя независимыми холодными сборками, `vmlinuz` различается только встроенной строкой `UTS_VERSION` (временная метка/имя контейнера, `KBUILD_BUILD_TIMESTAMP` не фиксировался) |
| vermagic `qnex.ko` / `qnex_debug_selftest.ko` | `6.1.176-qnex-kasan SMP preempt mod_unload modversions` |
| QEMU / qemu-img | `QEMU emulator version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.20)` с KVM (`-enable-kvm -cpu host`) |
| Параметры ВМ | `-smp 2 -m 2048`, свежий `qcow2` **64 МиБ** (`if=virtio`), `-nic none`, `-display none`, `-monitor none`; таймаут self-test 120 с, main 900 с |
| Команда запуска | `./tests/run-isolated.sh` (регрессия 01) и `./vm/orchestrate.sh` (холодный цикл `KEEP_KERNEL_CACHE=0`) |

## 2. Команды воспроизведения
```sh
cd /home/sme/squfs-wt/projects/qnexstore/squfs/r1-r2

# 1. Чистая сборка user-space + kmod skeleton и регрессия инкремента 01 (11/11 PASS)
./tests/run-isolated.sh

# 2. Полный холодный цикл на ai.lan: проверка GPG/SHA256 -> офлайн-сборка 6.1.176-qnex-kasan ->
#    self-test детекторов -> регрессия ABI/владения + 24 SysRq hard reset -> экспорт логов -> удаление всего
./vm/orchestrate.sh
```

## 3. Подтверждение активности детекторов (изолированный self-test)
Выполняется в отдельной загрузке `qnex.mode=selftest` (`docs/vm-logs/selftest-serial.log`):
```text
SELFTEST_KASAN_DETECTED=1        (BUG: KASAN: stack-out-of-bounds in qnex_debug_selftest_init)
SELFTEST_UBSAN_SHIFT_DETECTED=1  (UBSAN: shift-out-of-bounds ... shift exponent 40 is too large for 32-bit type)
SELFTEST_UBSAN_BOUNDS_DETECTED=1 (UBSAN: array-index-out-of-bounds ...)
SELFTEST_LOCKDEP_DETECTED=1      (WARNING: possible circular locking dependency detected)
QNEX_SELFTEST_ALL_DETECTED
QEMU-SELFTEST-EXIT-RC=0
```

## 4. Матрица испытаний внутри ВМ (`qnex.mode=main`)

| № | Фаза / тест | Что проверено | Результат |
|---|---|---|---|
| S | Positive control | Обнаружение контрольных KASAN, UBSAN (shift + bounds) и lockdep отказов в отдельной загрузке | PASS |
| A.1–A.5 | ABI, geometry, ownership | Согласование v1.0, негативные ioctl, границы 8K/64K, эксклюзивный attach, CMPXCHG transfer/release, авто-освобождение при `close`, отказ stale-записи до bio | PASS |
| A.6 | I/O errors без ложного ACK | `WRITE_EIO` и `FLUSH_EIO` → `-EIO`, счётчик записей не растёт, данные целы (`/dev/vda`, `/dev/ram0`) | PASS |
| A.7 | 8K merge & Streebog | Частичная запись 8K в 64K экстент; kernel Streebog-256 == `libgcrypt` | PASS |
| A.8 | Гонка захвата 4×2000 | 8000 операций acquire/release на 4 потоках: `wins=2786 busy=5214` (финальный холодный прогон), ровно один владелец | PASS |
| A.9 | Гонка I/O 4×250 | 1000 транзакций acquire → 8K write → 8K read+memcmp → release на 4 потоках: `0` новых stale-отказов, `0` ошибок I/O | PASS |
| B | Loop + SQUFS01 | `losetup /dev/loop0` → `kvolinit 4MiB` → `write/read --via-qnex` + `cmp` → `verify --via-qnex` (`ok:true`) → `squfs-probe --system` | PASS |
| C | Load/unload | 10 циклов `rmmod qnex` / `insmod /qnex.ko` + `abi-check` под санитайзерами | PASS |
| D–E | Матрица 8×3 hard reset | 8 точек сбоя WAL × 3 повтора через `/dev/qnex` + SysRq `b`; 25 загрузок, 24 сброса, 24 recovery | **24/24 PASS** |
| F | Kernel log audit | Полный `serial.log` всех 25 загрузок и `dmesg` финальной загрузки | CLEAN (0 совпадений) |
| G | Regression 01 | `./tests/run-isolated.sh` на дереве инкремента 03 | PASS (11/11) |
| H | Host cleanup | Удаление ВМ, qcow2, дерева ядра, кэша и временных контейнеров; неизменность хоста | PASS |

## 5. Статистика матрицы 8×3 сбоя WAL через `/dev/qnex` (все серии включены в `test-output.log`)

| Fault point | Название (момент сбоя) | Повторы | `commit_durable` | Состояние кванта до replay | `applied_now` (1-й replay) | `applied_now` (2-й replay) | RO-verify неизменность | Итог |
|---|---|---|---|---|---|---|---|---|
| 1 | `AfterWalData` (PREPARED+payload записаны, `sync` не вызван) | 3/3 | 0 | `old` (без рваных квантов) | 0 | 0 | 3/3 неизменен | PASS |
| 2 | `AfterWalFlush` (WAL сброшен, commit-маркер не записан) | 3/3 | 0 | `old` | 0 | 0 | 3/3 неизменен | PASS |
| 3 | `AfterCommitMarker` (commit записан, `sync` не вызван) | 3/3 | 0 | `old` → после replay `new` | 1 | 0 | 3/3 неизменен | PASS |
| 4 | `AfterCommitFlush` (commit durable / ACK, экстент не записан) | 3/3 | 1 | `old`, `committed_pending=1` → `new` | 1 | 0 | 3/3 неизменен | PASS |
| 5 | `AfterExtentWrite` (экстент записан, `sync` не вызван) | 3/3 | 1 | `new`, WAL `COMMITTED` | 1 | 0 | 3/3 неизменен | PASS |
| 6 | `AfterExtentFlush` (экстент сброшен, WAL `COMMITTED`) | 3/3 | 1 | `new`, WAL `COMMITTED` | 1 | 0 | 3/3 неизменен | PASS |
| 7 | `AfterAppliedMarker` (WAL `APPLIED` записан) | 3/3 | 1 | `new` | 0 | 0 | 3/3 неизменен | PASS |
| 8 | `AfterAppliedFlush` (WAL `APPLIED` сброшен) | 3/3 | 1 | `new` | 0 | 0 | 3/3 неизменен | PASS |

Каждая из 24 серий дополнительно проверяет: целостность всех 7 соседних квантов целевого экстента, неизменность sentinel-экстента (экстент 5), CRC32C `ResultRecord`, отсутствие `invalid_headers` и `payload_errors` в `squfs verify`, а также побитовую неизменность 1-МиБ региона `[0, 1 МиБ)` (суперблоки + WAL + данные) до и после read-only `verify`.

## 6. Конфигурация отладочных проверок ядра ВМ и устранённые проблемы harness

### 6.1. Активные проверки (`logs/kernel-config-6.1.176-qnex-kasan`)
| Проверка | Статус | Примечание |
|---|---|---|
| KASAN + KFENCE | **Активны** (`CONFIG_KASAN=y`, `GENERIC`, `OUTLINE`, `EXTRA_INFO`, `STACK`; `CONFIG_KFENCE=y`, `SAMPLE_INTERVAL=100`) | Обнаружение OOB/UAF в ядре и модулях |
| UBSAN | **Активен** (`BOUNDS`, `SHIFT`, `DIV_ZERO`, `BOOL`, `ENUM`, `SANITIZE_ALL`) | `UBSAN_ALIGNMENT` выключен (дефолт x86_64 из-за штатных unaligned-доступов ядра) |
| lockdep / PROVE_LOCKING | **Активен** (`CONFIG_PROVE_LOCKING=y`, `DEBUG_LOCK_ALLOC=y`, `LOCKDEP=y`, `DEBUG_MUTEXES/SPINLOCK/RWSEMS/ATOMIC_SLEEP`) | Проверка порядка блокировок и рекурсивных захватов |
| DEBUG_OBJECTS / LIST / SG / WX | **Активны** (`WORK`, `TIMERS`, `RCU_HEAD`, `PERCPU_COUNTER`, `DEBUG_LIST`, `DEBUG_SG`, `DEBUG_WX`, `STRICT_*_RWX`) | Контроль жизненного цикла объектов и W^X |
| SLUB / Page poisoning / Init-on-alloc | **Активны** (`SLUB_DEBUG=y`, `slub_debug=FZPU`, `PAGE_POISONING=y`, `page_poison=1`, `INIT_ON_ALLOC_DEFAULT_ON=y`, `init_on_alloc=1`) | Сохранены из инкремента 02 |
| FORTIFY / HARDENED_USERCOPY / LOCKUP / HUNG_TASK | **Активны** (`=y`), `panic_on_warn=1 oops=panic` в main-загрузке | Сохранены из инкремента 02 |
| `DEBUG_INFO` / `DEBUG_INFO_BTF` / `DEBUG_PAGEALLOC` / KCSAN | Выключены / не включались | DWARF/BTF отключены ради лимита 4 CPU / 8 ГиБ; `DEBUG_PAGEALLOC` несовместим с KASAN в Kconfig 6.1 |

### 6.2. Дефекты продукта и устранённые проблемы harness
**Дефектов в `kmod/qnex.c`, `src/squfs_wal.cpp` и коде SQUFS01 не выявлено.** В ходе подготовки и отладки harness устранены:
1. Парсер `InRelease` захватывал секцию `SHA512:` вместе с `SHA256:` — ограничен строго секцией `SHA256:`.
2. `fetch-debs.sh` использовал жёсткий путь хоста внутри контейнера — переведён на `WORK=${WORK:-...}`; запуск перенесён в контейнер с `debian-archive-keyring`.
3. В `Containerfile.kernel` не было `CC=gcc-12`/`HOSTCC=gcc-12`; в `Containerfile.vm` не хватало `libelf1` для `objtool` — добавлены.
4. Потребление RAM GCC 12 с KASAN/UBSAN на `net/mptcp/bpf.o` при `-j4` превышало 8 ГиБ cgroup-лимита — `bzImage` собирается с `-j2` (без изменения конфигурации ядра).
5. Сборка отдельных `.ko` в Kbuild 6.1 запускала `single_modules` без общего `Module.symvers` — применён двухпроходный вариант (заполнение `Module.symvers` по каталогам `drivers/virtio/ drivers/block/ crypto/`, затем линковка 9 модулей).
6. `CONFIG_UBSAN_ALIGNMENT=y` давал тысячи ложных `misaligned-access` в штатном коде x86_64 — возвращён архитектурный дефолт `is not set`.
7. Self-test lockdep изначально выполнялся после KASAN, который отключает lockdep (`LOCKDEP_NOW_UNRELIABLE`) — порядок изменён на lockdep → UBSAN → KASAN.
8. В тестах исправлены: базовое значение глобального `rejected_stale` в гонке I/O, длина чтения 64-КиБ экстента в `read_block`, учёт накопленных `PREPARED`-слотов кольца (`>= 1`) и ожидание старого кванта до replay на `fp=4`.
9. Сканер serial-лога приведён к точным сигнатурам сбоев, исключив самосовпадение с информационными баннерами (`RCU callback double-/use-after-free debug is enabled.` и собственным `echo`-заголовком).

## 7. Подтверждение очистки ресурсов
```text
VM-OVERLAY-KERNEL-TREE-CACHE-AND-CONTAINERS-DELETED: /mnt/array/qnex/squfs-r1r2-03 and /mnt/array/qnex/squfs-r1r2-03-kcache removed; host kernel/devices untouched
HOST-KERNEL: 6.8.0-155-generic
```
Полный необработанный журнал — `docs/SQUFS-R1-R2-increment-03-test-output.log`; отдельные файлы — `docs/vm-logs/`.

-[ЗАСЛОН] [КУЗНЕЦ]
