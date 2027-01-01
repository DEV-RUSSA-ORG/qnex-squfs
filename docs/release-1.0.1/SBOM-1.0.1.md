# SBOM SQUFS 1.0.1

- **Формат:** SPDX-lite (инвентаризация компонентов + манифест хэшей `SBOM-1.0.1.sha256`)
- **Дата:** 2026-12-31 · **Волна:** REL-1.0.1-2026-12-31 (оркестрация devpc000)

## Продукт

| Параметр | Значение |
|---|---|
| Название | SQUFS (Squash-QNEX Fault-tolerant Storage) |
| Версия | 1.0.1 (тег squfs-1.0.1; база — squfs-1.0.0, тег squfs-1.0.0 -> ca15ba1e) |
| Лицензия | GPL-3.0 (SPDX-идентификаторы в заголовках исходников) |
| Языки | C++17, C11, NASM (x86-64), protobuf/proto3 |
| Строк кода | src+include+nasm+kmod (охват манифеста — идентичен SBOM-1.0.0) |

## Дельта 1.0.1 относительно 1.0.0

| Компонент | Путь | Изменение |
|---|---|---|
| CLI (usage `squfs write`) | src/squfs_cli.cpp | D1-докфикс: документирован data floor offset >= 1 MiB (SQUFS_DATA_OFFSET) и требования выравнивания; причина EINVAL. Дельта манифеста — ровно этот файл. |

Функциональных изменений нет; поведение ФС не менялось. D2 в релиз не входит (АРХИТЕКТОР).

## Компоненты first-party (без изменений относительно 1.0.0)

| Компонент | Путь | Назначение |
|---|---|---|
| squfs-core (WAL, geometry, bitmap, inode, meta, dir, namespace) | src/, include/ | ФС-ядро user-space |
| QNEXQMEM user-core | src/squfs_qmem.cpp | GF(2)-спаривание 512×9 (ADR-110) |
| kmod qnex/qnex_skel/qnex_qmem | kmod/ | kernel mapping, НХ-022 lifecycle (ADR-118) |
| NFS/SMB/iSCSI таргеты | src/squfs_{nfsd,smbd,scsi,target_*} | фронтенды экспорта |
| CSI плагин-контур | src/squfs_csi.cpp | kubelet-интеграция |
| gRPC SqufsManager | src/squfs_grpc_server.cpp, src/gen/ | управление (ADR-123) |
| REST/метрики | src/squfs_rest.cpp, src/squfs_metrics.cpp | D4 API, Prometheus |
| NASM-ускорители | nasm/ | crc32c/copy/gf2 (IAccel-диспетчер, ADR-122) |
| CLI | src/squfs_cli.cpp | mkimg/write/read/verify/snapshot/... |
| Тесты | tests/ (56 бинарных гейтов, TSan-контур 10) | гейты |

## Зависимости третьих сторон (сборка/линковка) — без изменений

| Зависимость | Версия | Лицензия | Область |
|---|---|---|---|
| g++ (Debian 12) | 12.2.0 | GPL-3.0+/GCC-RLE | сборка |
| libgcrypt20-dev | 20.x (Debian 12) | LGPL-2.1+/GPL-2.0+ | крипто (streebog/CRC-ядро) |
| protobuf | 3.21.12 | BSD-3-Clause | codegen gRPC |
| gRPC (grpc++) | 1.51.1 | Apache-2.0 | gRPC-рантайм |
| nasm | 2.16.x | BSD-2-Clause | сборка ускорителей |
| Linux kernel headers | 6.1.176 (Debian linux-source) | GPL-2.0 | сборка kmod |
| busybox-static | 1.35.0 | GPL-2.0 | только initramfs тестовой ВМ |
| podman/crun | host | Apache-2.0/GPL | изоляция гейтов |

## Контур воспроизводимости

- Builder-образ: `localhost/squfs-r1r2-builder:debian12` (Containerfile в tests/).
- Команда гейта: `tests/run-isolated.sh` (clean build + kmod build + 56 гейтов + TSan), --network=none.
- kmod-гейт: vm/vm-qmem-*.sh, KASAN/UBSAN/lockdep ядро 6.1.176-qnex-debug (kernel-debug.config).
