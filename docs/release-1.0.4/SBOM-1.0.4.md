# SBOM SQUFS 1.0.4

- **Формат:** SPDX-lite (инвентаризация компонентов + манифест хэшей `SBOM-1.0.4.sha256`)
- **Дата:** 2027-01-01 · **Волна:** REL-1.0.4-2027-01-01 (оркестрация devpc000; нагрузка ai.lan, прямой SSH)

## Продукт

| Параметр | Значение |
|---|---|
| Название | SQUFS (Squash-QNEX Fault-tolerant Storage) |
| Версия | 1.0.4 (тег squfs-1.0.4; база — squfs-1.0.3, тег squfs-1.0.3 -> 58fe6a9) |
| Лицензия | GPL-3.0 (SPDX-идентификаторы в заголовках исходников; текст — `LICENSE`) |
| Языки | C++17, C11, NASM (x86-64), protobuf/proto3, shell |
| Строк кода | src+include+nasm+kmod (охват манифеста — исходники дерева; артефакты сборки в git не входят) |
| Ветка | `main` (самодостаточное дерево продукта; исторические ветки <= 1.0.3 сохранены) |

## Дельта 1.0.4 относительно 1.0.3

| Компонент | Путь | Изменение |
|---|---|---|
| корень репозитория | `/` | дерево продукта перенесено из `projects/qnexstore/squfs/r1-r2/` в корень; служебные данные окружения исключены |
| документация | `docs/`, `README.md` | нейтрализация до ОС-независимого технического языка; пути приведены к компоновке корня |
| комментарии кода | `src/`, `include/`, `Makefile` | только комментарии и тестовые строковые литералы идентификаторов |
| полигон | `polygon/scripts/` | `node-s-*.sh` (переименование скриптов контура; поведение прежнее) |
| релизные артефакты | `docs/release-1.0.4/` | CHANGELOG, SBOM, sha256-манифест; манифесты 1.0.0–1.0.3 пересобраны под корень |
| лицензия | `LICENSE` | GPL-3.0 (соответствует SPDX-заголовкам исходников) |
| релиз-процесс | `Makefile`, `tests/run-tsan.sh`, `tests/run-isolated.sh` | постоянный TSan-гейт: `test_snap_data_extent` в обязательном контуре (10 -> 11 таргетов); kmod вне TSan-гейта (kernel-контур, host-сборка) |

Формат на диске, ABI, kernel-модули и userland-core — без изменений.

## Компоненты (инвентаризация)

| Компонент | Путь | Назначение | Статус |
|---|---|---|---|
| squfs CLI | src/squfs_*.cpp, src/squfs_main* | mkimg/write/read/sync/verify/probe, WAL, метаданные rev1, namespace, CAS, snapshots, rep, tier, backends, failmodel | собирается; гейт unit-тестов |
| kernel ABI | kmod/qnex.c, include/qnex_uapi_v1.h | /dev/qnex: эпохи владения, synthetic-only attach | порт на API 6.1/6.18 |
| VFS ro/rw | kmod/squfs_vfs_ro.c, kmod/squfs_vfs_rw.c | mount-контур формата в ядре | порт на API 6.1/6.18 |
| qmem | src/squfs_qmem.cpp, kmod/qnex_qmem.c | экспорт памяти/квантовых буферов | собирается |
| frontends | src/squfs_nfsd*, squfs_smbd*, squfs_target_iscsi*, squfs_net | NFSv3, SMB2.1, iSCSI userspace-шлюзы | собираются |
| API-слой | src/squfs_rest*, squfs_grpc*, idl/squfs.proto, squfs_metrics, squfs_csi | REST/gRPC/метрики/CSI | собираются |
| crypto | src/squfs_crypto*, nasm/squfs_crc32c.asm | CRC32C (SSE4.2+NASM), SECDED, Стрибог-256 через libgcrypt | собирается |
| PQC | src/squfs_pqc.cpp, squfs_mtele.cpp | PQC-канал ретрансляции, teleport-метрики | собирается |
| полигон | polygon/ | генераторы nfs/smb/iscsi нагрузки, матрица 512×3×4 | исполняемый набор |
| ВМ-контур | vm/ | воспроизводимые QEMU-прогоны (KASAN/UBSAN/lockdep) | исполняемый набор |

## Зависимости сборки/исполнения

| Зависимость | Версия | Лицензия | Назначение |
|---|---|---|---|
| g++ / gcc | C++17 (SSE4.2), C11 | GPL-3.0+ | сборка |
| libgcrypt20-dev | 20.x (Debian 12) | LGPL-2.1+/GPL-2.0+ | крипто (streebog/CRC-ядро) |
| linux-headers | 6.1.x (Debian), 6.18.x | GPL-2.0 | сборка kmod |
| nasm | 2.x | BSD-2-Clause | CRC32C x86-64 |
| podman (опц.) | any | Apache-2.0 | изолированные прогоны |

## Toolchain верификации (ai.lan, 2027-01-01)

- Контейнерная сборка дерева: `make -j all` в builder-образе debian12 (`--network=none`) — PASS.
- Проверка целостности дерева: `sha256sum -c SBOM-1.0.4.sha256` — PASS.
