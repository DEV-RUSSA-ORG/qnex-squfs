# SQUFS R1–R2 · Инкремент 02 · Протокол тестирования и сырые результаты

- **Дата:** 2026-12-16 · **Оркестратор:** `devpc000` · **Исполнитель ВМ:** `ai.lan`
- **Итог:** все тесты в ВМ — **PASS** (`QNEX_ALL_VM_TESTS_PASS`, `QNEX_DMESG_CLEAN`), регрессия инкремента 01 — **11/11 PASS**, аномалий ядра в обеих загрузках — **0**.

## 1. Окружение и зафиксированные версии

| Компонент | Версия / значение |
|---|---|
| Хост ВМ | `ai.lan` (Ubuntu 24.04.5, ядро хоста `6.8.0-155-generic`, 2×E5-2690, 251 ГиБ RAM) |
| Пользователь на хосте | `sarm` (без `sudo`; пакеты в систему не устанавливались) |
| QEMU / qemu-img | `QEMU emulator version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.20)` с KVM (`-enable-kvm -cpu host`) |
| Параметры ВМ | `-smp 2 -m 2048`, диск `qcow2` **64 МиБ** (`if=virtio`), `-nic none`, `-display none`, таймаут 180 с |
| Ядро ВМ | Debian `6.1.0-50-amd64` (`6.1.176-1`, `#1 SMP PREEMPT_DYNAMIC Debian 6.1.176-1`) |
| Компилятор / kbuild | `g++ 12.2.0 (Debian 12.2.0-14+deb12u1)`, `linux-kbuild-6.1 = 6.1.176-1` |
| vermagic `qnex.ko` | `6.1.0-50-amd64 SMP preempt mod_unload modversions` |
| Криптография | `libgcrypt20-dev 1.10.1-3+deb12u1` (user-space) + `streebog_generic.ko` (kernel Crypto API) |
| Initramfs | `busybox-static 1:1.35.0-4+deb12u1+b1`, минимальный `/init` (~3 МБ gzip) |
| Команда запуска | `./vm/orchestrate.sh` (полностью автоматический цикл с удалением ВМ) |

## 2. Команды воспроизведения
```sh
# Регрессия инкремента 01 (devpc000, Podman debian:12-slim --network=none)
cd /home/sme/squfs-wt/projects/qnexstore/squfs/r1-r2
./tests/run-isolated.sh

# Полный цикл одноразовой ВМ на ai.lan (подготовка -> тесты -> SysRq reset -> recovery -> удаление ВМ)
./vm/orchestrate.sh
```

## 3. Матрица испытаний внутри ВМ

| № | Фаза / тест | Что проверено | Результат |
|---|---|---|---|
| A.1 | ABI negotiation | `GET_ABI`/`NEGOTIATE` v1.0 → `KERNEL_BLOCK_IO \| EPOCH_OWNERSHIP \| SQUFS01`, `path=KERNEL` | PASS |
| A.2 | Negative ioctl | `major=2` (`-EPROTONOSUPPORT`), bad `magic`/`struct_size`/`flags` (`-EINVAL`), `NULL` (`-EFAULT`), unknown cmd (`-ENOTTY`) | PASS |
| A.3 | Attach guard | Regular file, `/dev/null`, `fd=-1` → `-EINVAL`; эксклюзивный attach `/dev/vda` (67 108 864 Б, major 254); повторный attach → `-EBUSY` | PASS |
| A.4 | Geometry & pointers | Смещение +512, 64K запись по +8192, длины 4096/16384, выход за границу, `NULL`, `(void*)1` → `-EINVAL`/`-EFAULT` | PASS |
| A.5 | CMPXCHG ownership | Повторный acquire `-EBUSY`; transfer `epoch+1`; привязка capability к новому fd; запись/освобождение старым владельцем и чужим fd → `-EACCES`; `close()` авто-освобождает (`epoch+1`) | PASS |
| A.6 | I/O errors без ложного ACK | `WRITE_EIO` → `-EIO`, данные старые, `ack_seq` неизменен; `FLUSH_EIO` → `-EIO`, ACK отсутствует, данные целы (old/new) | PASS |
| A.7 | 8K merge & Streebog | Частичная запись 8K в 64K экстент; kernel Streebog-256 == `libgcrypt` (64 КиБ и M1 RFC 6986) на `/dev/vda` и `/dev/ram0` | PASS |
| A.8 | Race 4 потоков | 800 операций acquire/release на 4 потоках: ровно один владелец в каждый момент | PASS |
| B | Loop + SQUFS01 | `losetup /dev/loop0` → `kvolinit 4MiB` → `write/read --via-qnex` + `cmp` → `verify --via-qnex` (`ok:true`) → `squfs-probe --system` | PASS |
| C | Load/unload | 10 циклов `rmmod qnex` / `insmod /qnex.ko` + `abi-check` | PASS |
| D | Hard VM reset & recovery | `--crash-at 4` после ACK → `_exit(1)` → SysRq hard reset → Boot #2: `verify` до (`committed_pending=1`), `sync` (`applied_now=1`), `verify` после (`committed_pending=0`), `cmp` кванта, повторный `sync` (`applied_now=0`) | PASS |
| E | Kernel log scan | `dmesg` в ВМ и полный serial-лог обеих загрузок на `BUG/Oops/WARNING/Call Trace/GPF/UAF/lockup` | CLEAN (0 совпадений) |
| F | Regression 01 | `./tests/run-isolated.sh` на дереве инкремента 02 | PASS (11/11) |
| G | Host cleanup | Удаление `/mnt/array/qnex/squfs-r1r2-02`, отсутствие процесса ВМ, `/dev/qnex` и модуля на `ai.lan` | PASS |

## 4. Ключевые сырые фрагменты (полный журнал — `SQUFS-R1-R2-increment-02-test-output.log`)

```text
=== PHASE A: /dev/qnex contract, ownership, geometry, fault & roundtrip tests ===
ok: /dev/qnex ABI v1.0 negotiation -> KERNEL_BLOCK_IO | EPOCH_OWNERSHIP | SQUFS01, path=KERNEL
ok: negative ioctl (major=2, bad magic/size/flags, NULL ptr, unknown cmd) rejected
ok: attach refuses regular file, /dev/null and invalid fd
ok: [virtio-blk] exclusive attach ok (67108864 B, maj=254), second attach -EBUSY
ok: [virtio-blk] geometry/alignment/bounds/NULL/invalid user pointer rejected
ok: [virtio-blk] CMPXCHG transfer + capability bind; stale write/release rejected; close auto-releases (epoch+1)
ok: [/dev/vda] injected write/flush -EIO (no false ACK), 8K merge, kernel Streebog == libgcrypt
ok: [/dev/ram0] injected write/flush -EIO (no false ACK), 8K merge, kernel Streebog == libgcrypt
ok: 4-thread CMPXCHG acquire/release race (800 ops): wins=636 busy=164
ok: SQUFS01 superblocks initialized and read-only verified over /dev/qnex on /dev/vda
ALL-QNEX-KERNEL-TESTS-PASS
...
ok: loop-device SQUFS01 write/read/verify + system probe
ok: 10x rmmod/insmod qnex cycles clean
QNEX_PHASE1_CRASH_DONE rc=1 -> issuing immediate SysRq hard reset
[    3.909149] sysrq: Resetting
...
=== QNEX_PHASE2_AFTER_RESET (direct recovery path) ===
--- verify BEFORE replay: "committed_pending": 1, "ok": true, "payload_errors": 0 ---
sync ok: applied_now=1 prepared_ignored=0 invalid_headers=0
--- verify AFTER replay: "committed_pending": 0, "ok": true, "payload_errors": 0 ---
ok: ACKed quantum identical after hard VM reset + WAL replay via /dev/qnex
sync ok: applied_now=0 prepared_ignored=0 invalid_headers=0
QNEX_DMESG_CLEAN
QNEX_ALL_VM_TESTS_PASS
QEMU-EXIT-RC=0
VM-AND-OVERLAY-DELETED: /mnt/array/qnex/squfs-r1r2-02 removed; host kernel/devices untouched
SUMMARY: PASS=11 FAIL=0
```

## 5. Конфигурация отладочных проверок ядра ВМ (доказательства из `/boot/config-6.1.0-50-amd64`)

| Проверка | Статус в ядре ВМ | Комментарий |
|---|---|---|
| SLUB debug (`F/Z/P/U`) | **Активна** (`CONFIG_SLUB_DEBUG=y`, `slub_debug=FZPU`) | Sanity, red zoning, poisoning, tracking всех slab-аллокаций |
| Page poisoning / init_on_alloc | **Активна** (`CONFIG_PAGE_POISONING=y`, `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y`, `page_poison=1 init_on_alloc=1`) | Отравление страниц и обнуление аллокаций |
| FORTIFY / HARDENED_USERCOPY / RWX | **Активна** (`=y`) | Защита `copy_*_user`, переполнений строк и W^X |
| DEBUG_LIST / LOCKUP / HUNG_TASK | **Активна** (`=y`) | Контроль списков, soft/hard lockup и зависших задач |
| Panic on warn / oops | **Активна** (`panic_on_warn=1 oops=panic`) | Любой WARNING/Oops немедленно останавливает ВМ |
| KASAN | **Недоступна** (`# CONFIG_KASAN is not set`) | Не собрана в стоковом ядре Debian 12 |
| UBSAN | **Недоступна** (`# CONFIG_UBSAN is not set`) | Не собрана в стоковом ядре Debian 12 |
| lockdep (`PROVE_LOCKING`) | **Недоступна** (`# CONFIG_PROVE_LOCKING is not set`, `# CONFIG_DEBUG_LOCK_ALLOC is not set`) | Не собрана в стоковом ядре Debian 12 |
| `DEBUG_PAGEALLOC` / `DEBUG_OBJECTS` / `KMEMLEAK` / `FAULT_INJECTION` | **Недоступны** (`# CONFIG_... is not set`) | Использована собственная инъекция ошибок `QNEX_IOC_SET_FAULT` |

## 6. Дефекты, выявленные и устранённые в ходе испытаний ВМ
1. Неизвестный ioctl с `NULL`-аргументом возвращал `-EFAULT` вместо `-ENOTTY` — проверка команды перенесена выше проверки указателя.
2. Счётчик `rejected_stale` не увеличивался при раннем отказе `-EACCES` в `TRANSFER`/`RELEASE` — исправлено.
3. Обёртка `qnex_ioctl_io` обновляла `ack_seq` при ошибке `-EIO` и при чтении — теперь `ack_seq` обновляется только при успешной записи с ACK.
4. В `/init` отсутствовал `insmod /qnex.ko` перед Фазой A, а при повторной загрузке после reset Фазы A–C переинициализировали `/dev/vda` — добавлена прямая ветка recovery по маркеру `PHASE1`.

-[ЗАСЛОН] [КУЗНЕЦ]
