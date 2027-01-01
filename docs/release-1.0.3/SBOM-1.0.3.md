# SBOM SQUFS 1.0.3

- **Формат:** SPDX-lite (инвентаризация компонентов + манифест хэшей `SBOM-1.0.3.sha256`)
- **Дата:** 2027-01-01 · **Волна:** REL-1.0.3-2027-01-01 (группа разработки; нагрузка ai.lan, прямой SSH)

## Продукт

| Параметр | Значение |
|---|---|
| Название | SQUFS (Squash-QNEX Fault-tolerant Storage) |
| Версия | 1.0.3 (тег squfs-1.0.3; база — squfs-1.0.2, тег squfs-1.0.2 -> 111b519) |
| Лицензия | GPL-3.0 (SPDX-идентификаторы в заголовках исходников) |
| Языки | C++17, C11, NASM (x86-64), protobuf/proto3 |
| Строк кода | src+include+nasm+kmod (охват манифеста = SBOM-1.0.2 + src/squfs_populator.cpp) |

## Дельта 1.0.3 относительно 1.0.2

| Компонент | Путь | Изменение |
|---|---|---|
| kmod qnex | kmod/qnex.c | Порт на API ядра 6.18: bdev_file_open_by_dev/blk_mode_t, miscdevice "qnex1" (встроенный CONFIG_QNEX_UAPI misc "qnex" сохранён) |
| kmod VFS rw/ro | kmod/squfs_vfs_rw.c, kmod/squfs_vfs_ro.c | Порт на API 6.18: folio, mnt_idmap, inode_*_to_ts/sec, init_fs_context/get_tree_bdev, bdev_nr_bytes |
| squfs-populator | src/squfs_populator.cpp (новый), Makefile | Перенос host-side утилиты из integration (ADR-2026-12-18-004); фикс n_skip; fallback versioned libgcrypt.so.20 |
| kmod-сборка | kmod/*.ko, *.o, .*.cmd, Module.symvers, modules.order | Пересборка под 6.18.67-qnex+ (vermagic 6.18.67-qnex+ SMP preempt_rt mod_unload; ранее 6.1.0-59-amd64) |

Формат на диске не менялся; userland-core без изменений (бинарь гейта идентичен 1.0.2,
sha256 28a58475...9b0e). Функциональных изменений вне kmod-порта и populator нет.
Открытый вопрос ADR-116 (rollback не откатывает данные квантов) в релиз не входит —
решение за АРХИТЕКТОРОМ, поведение не изменено.

## Компоненты first-party (без изменений относительно 1.0.2)

| Компонент | Путь | Назначение |
|---|---|---|
| squfs-core (WAL, geometry, bitmap, inode, meta, dir, namespace) | src/, include/ | ФС-ядро user-space |
| QNEXQMEM user-core | src/squfs_qmem.cpp | GF(2)-спаривание 512×9 (ADR-110) |
| kmod qnex/qnex_skel/qnex_qmem | kmod/qnex_skel.c, kmod/qnex_qmem.c, kmod/qnex_skel_logic.h | kernel mapping, НХ-022 lifecycle (ADR-118) — исходники без изменений |
| squfs-populator | src/squfs_populator.cpp | host-side import дерева в SQUFS01-том (ADR-2026-12-18-004) — НОВЫЙ в 1.0.3 |
| NFS/SMB/iSCSI таргеты | src/squfs_{nfsd,smbd,scsi,target_*} | фронтенды экспорта |
| CSI плагин-контур | src/squfs_csi.cpp | kubelet-интеграция |
| gRPC SqufsManager | src/squfs_grpc_server.cpp, src/gen/ | управление (ADR-123) |
| REST/метрики | src/squfs_rest.cpp, src/squfs_metrics.cpp | D4 API, Prometheus |
| NASM-ускорители | nasm/ | crc32c/copy/gf2 (IAccel-диспетчер, ADR-122) |
| CLI | src/squfs_cli.cpp | mkimg/write/read/verify/snapshot/... |
| Тесты | tests/ (57 бинарных гейтов, TSan-контур 10) | гейты |

## Зависимости третьих сторон (сборка/линковка)

| Зависимость | Версия | Лицензия | Область |
|---|---|---|---|
| g++ (Debian 12) | 12.2.0 | GPL-3.0+/GCC-RLE | сборка |
| libgcrypt20-dev | 20.x (Debian 12; на хосте ai.lan — runtime + fallback versioned .so) | LGPL-2.1+/GPL-2.0+ | крипто (streebog/CRC-ядро) |
| protobuf | 3.21.12 | BSD-3-Clause | codegen gRPC |
| gRPC (grpc++) | 1.51.1 | Apache-2.0 | gRPC-рантайм |
| nasm | 2.16.x | BSD-2-Clause | сборка ускорителей |
| Linux kernel headers | 6.18.67-qnex+ (kernel-src целевая ОС, сборка kmod на хосте); 6.1.176 (Debian, контейнер гейтов) | GPL-2.0 | сборка kmod |
| busybox-static | 1.35.0 | GPL-2.0 | только initramfs тестовой ВМ |
| podman/crun | host | Apache-2.0/GPL | изоляция гейтов |

## Контур воспроизводимости

- Builder-образ: `localhost/squfs-r1r2-builder:debian12` (Containerfile в tests/).
- Команда гейта: `tests/run-isolated.sh` (clean build + kmod build + 57 гейтов + TSan-стадия), --network=none; волна 1.0.3 гонялась с RUN_TSAN=0 (прецедент 1.0.1/1.0.2, TSan вне приказа).
- Разбирательство R1 (1.0.3): in-container kmod-стадия run-isolated.sh собирает под headers 6.1.0-59 — после порта исходников на API 6.18 она неприменима; kmod-гейт 1.0.3 исполняется на хосте: `make -C kmod KDIR=/mnt/array/qnex/os-build/kernel-src` (ядро 6.18.67-qnex+, CONFIG_LOCALVERSION="-qnex", CONFIG_PREEMPT_RT=y), модinfo-гейт vermagic на 5/5 .ko.
- kmod-гейт (qmem lifecycle, KASAN/UBSAN/lockdep ядро 6.1.176-qnex-debug): vm/vm-qmem-*.sh — контур 6.1, в 1.0.3 не перегонялся (ядро debug под 6.18 отсутствует; гостевая проба новых .ko на ядре #58 — в ISO-гейтах, см. отчёт release-iso-1.0.3-2027-01-01.md).
