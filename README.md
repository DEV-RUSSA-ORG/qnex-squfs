# qnex-squfs (SQUFS)

**SQUFS (Squash-QNEX Fault-tolerant Storage)** — автономная отказоустойчивая файловая
система и испытательный контур для неё: жёстко специфицированный on-disk формат
`SQUFS01`, WAL-транзакции с идемпотентным replay, снапшоты и откат, CAS-слой,
read-only и read-write VFS-модули ядра, userspace-шлюзы NFS/SMB/iSCSI, REST/gRPC
интерфейсы и CSI-адаптер.

**SQUFS (Squash-QNEX Fault-tolerant Storage)** is an autonomous fault-tolerant
filesystem with its own test contour: a strictly specified `SQUFS01` on-disk
format, WAL transactions with idempotent replay, snapshots and rollback, a CAS
layer, read-only and read-write kernel VFS modules, userspace NFS/SMB/iSCSI
frontends, REST/gRPC interfaces and a CSI adapter.

Репозиторий — самодостаточное дерево продукта: корень = продукт.
*The repository is a self-contained product tree: the repository root is the product.*

## Ключевая механика / Key mechanics

1. **Геометрия / Geometry:** квант 8 КиБ, экстент 64 КиБ (строго; ADR-102).
   *8 KiB quantum, 64 KiB extent (strict; see ADR-102).*
2. **Суперблоки / Superblocks:** primary/backup, CRC32C + SECDED Hamming(39,32)
   (коррекция одиночных, детект двойных ошибок) + ГОСТ Стрибог-256 (`libgcrypt`,
   порядок RFC 6986). Отказ primary → degraded-режим через backup.
   *Primary/backup superblocks with CRC32C + SECDED Hamming(39,32) + GOST
   Streebog-256 (libgcrypt, RFC 6986 byte order).*
3. **WAL:** агрегация записей 8 КиБ в экстенты 64 КиБ, `fdatasync → COMMITTED → ACK`,
   идемпотентный replay после сбоя питания/процесса (ADR-103, ADR-104).
   *WAL coalescing with fdatasync → COMMITTED → ACK and idempotent replay.*
4. **Метаданные rev1:** bitmap `QNXBM01`, таблица inode 256 Б, каталоги `QNXDIR01`
   (Стрибог-256 хэши имён); пространство имён: create/mkdir/link/unlink/rename/truncate
   как WAL-транзакции (ADR-109). Спецификация: `docs/SQUFS01-FORMAT.ru.md` / `.en.md`.
5. **Снапшоты:** полная копия метаданных в run-окне битмапа, откат с восстановлением
   bitmap; pin-поддержка против CAS-GC (ADR-116).
6. **Kernel data path:** `/dev/qnex` — ABI v1.0 с эпохами владения (CMPXCHG),
   эксклюзивное подключение только synthetic-устройств (brd/loop/virtio-blk);
   VFS-модули `squfs_ro`/`squfs_rw` (порты на API ядра 6.1 и 6.18).
   *`/dev/qnex` ownership-epoch ABI; VFS modules for 6.1 and 6.18 kernel APIs.*
7. **Frontends:** userspace NFSv3 (RFC 1813 + MOUNTv3), SMB2.1, iSCSI target
   (RFC 3720 подмножество) — без внешних зависимостей вроде samba/nfs-utils.
8. **Готовность к постквантовой криптографии:** PQC-канал ретрансляции и
   криптографические примитивы в дереве (`squfs_pqc`, ADR-120).

## Сборка и тесты / Build and tests

Зависимости: `g++` (C++17, SSE4.2), `make`, `libgcrypt20-dev`, `linux-headers`
(для каркаса kmod), `nasm`.
*Dependencies: g++ (C++17, SSE4.2), make, libgcrypt20-dev, kernel headers (kmod
skeleton), nasm.*

```sh
make -j"$(nproc)" all      # userland: squfs, squfs-probe, squfs-verify, таргеты, REST, тесты
./tests/run-tests.sh       # unit/contract/integration/crash/corruption
./tests/run-isolated.sh    # чистая сборка + kmod + все тесты в Podman debian:12-slim (--network=none)
```

Контур ядра воспроизводится одноразовой ВМ (QEMU, `-nic none`, без host-устройств):
`vm/orchestrate.sh` (debug-ядро KASAN/UBSAN/lockdep + матрица 8×3 WAL-reset),
`vm/orchestrate-vfs.sh`, `vm/vm-rw-orchestrate.sh`, `vm/vm-qmem-orchestrate.sh`.
Нагрузочный полигон: `polygon/` (генераторы NFS/SMB/iSCSI, матрица 512×3×4).
*Kernel contour: disposable QEMU VM harnesses under vm/; load polygon under polygon/.*

## Дерево / Layout

| Путь | Назначение / Purpose |
|---|---|
| `docs/` | ADR (архитектурные решения), спецификация формата, отчёты инкрементов, релизные артефакты `release-1.0.x/` |
| `src/`, `include/` | ядро userland-реализации (C++17) |
| `kmod/` | модули ядра: qnex, squfs_vfs_ro/rw, qnex_qmem |
| `nasm/` | CRC32C на ассемблере x86-64 (SSE4.2) |
| `idl/` | gRPC-контракт (proto3) |
| `tests/` | тестовые наборы и изолированные прогоны |
| `vm/` | воспроизводимые QEMU-контуры ядра |
| `polygon/` | нагрузочные генераторы и скрипты полигона |

## Релизы / Releases

| Версия | Содержание |
|---|---|
| 1.0.0 | базовый релиз формата SQUFS01, WAL, verify/probe, kernel data path, VFS, frontends (см. `docs/release-1.0.0/`) |
| 1.0.1 | документация data floor `squfs write` (D1-докфикс) |
| 1.0.2 | D2-фикс: data-экстенты WAL видны аллокатору снапшотов (регрессионный тест) |
| 1.0.3 | порт kmod на API ядра 6.18; host-side populator |
| 1.0.4 | **реструктуризация репозитория в самодостаточное дерево продукта; нейтрализация документации и комментариев к ОС-независимому техническому языку; функциональных изменений нет** (см. `docs/release-1.0.4/`) |

## Лицензия / License

GPL-3.0 (SPDX-идентификаторы в заголовках исходников). См. `LICENSE`.
*GPL-3.0; see LICENSE.*
