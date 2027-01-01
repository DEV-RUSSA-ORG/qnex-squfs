# SQUFS R1–R2 · Инкремент 02 · Матрица трассируемости «канон → ADR → код → тест»

Пути указаны относительно `projects/qnexstore/squfs/r1-r2/`. Полные сырые доказательства — в `docs/SQUFS-R1-R2-increment-02-test-output.log` и `docs/vm-logs/`.

| Пункт приказа / канона | Требование | ADR | Компонент / код | Тест / доказательство | Результат |
|---|---|---|---|---|---|
| п. 1 | Проверка `squfs-r1-r2-increment-01`, `e0a36ac`, чистого дерева, отчётов и повторный прогон 11/11 PASS до создания ветки 02 | — | Git worktree `/home/sme/squfs-wt` | Журнал `[0]` + `[7]` в `test-output.log` | PASS |
| п. 2 | Одна одноразовая ВМ на `ai.lan`: ≤2 vCPU, ≤4 ГиБ RAM, ≤20 ГиБ диска; без bridge/LAN, host-устройств, host-директорий, DKMS и загрузки в хост | ADR-107 | `vm/run-vm.sh` (`-smp 2 -m 2048`, `qcow2 64M`, `-nic none`), `vm/fetch-debs.sh` | `docs/vm-logs/run.log`, `cleanup.log` | PASS |
| п. 2 | Удаление ВМ и временного overlay/qcow2 после экспорта журналов; неизменность базового образа и хоста | ADR-107 | `vm/orchestrate.sh` (шаг 5) | `VM-AND-OVERLAY-DELETED`; `/dev/qnex` и `qnex` в хосте отсутствуют; `vos-c0..c2` нетронуты | PASS |
| п. 3.1 | Автоматизированный воспроизводимый harness (create/run/stop/delete) и фиксация версий | ADR-107 | `vm/fetch-debs.sh`, `vm/prepare-vm.sh`, `vm/run-vm.sh`, `vm/orchestrate.sh`, `vm/init.sh` | `docs/vm-logs/{versions,prepare,run,serial}.log` | PASS |
| п. 3.2 / C,1 | Безопасная загрузка/выгрузка `/dev/qnex` в ВМ; версия ABI, capabilities, коды ошибок | ADR-106, ADR-107 | `kmod/qnex.c` (`qnex_negotiate`, `misc_register`), `include/qnex_uapi_v1.h` | `test_qnex_kernel` A.1, A.2; Фаза C (10× load/unload) | PASS |
| п. 3.2 | open/close, инициализация контекста и очистка ресурсов | ADR-107 | `kmod/qnex.c` (`qnex_open`, `qnex_release`) | `test_qnex_kernel` A.5 (close auto-release) | PASS |
| п. 3.2 | Неверные ioctl, версии, размеры, выравнивание, NULL/invalid user pointers, повторный open | ADR-107 | `kmod/qnex.c` (`qnex_ioctl`, `qnex_do_io`), `src/qnex_abi.cpp` | `test_qnex_kernel` A.2, A.3, A.4 | PASS |
| п. 3.3 / A,1 | Вертикальный срез read/write/sync/verify только на синтетическом loop/ramdisk/virtio в ВМ; геометрия 8K/64K | ADR-102, ADR-107 | `kmod/qnex.c` (`qnex_is_synthetic_bdev`, `qnex_bio_rw`), `src/squfs_image.cpp` (`open_qnex_block`) | `test_qnex_kernel` на `/dev/vda`, `/dev/ram0`; Фаза B на `/dev/loop0` | PASS |
| п. 3.3 / инв. 1 | Порядок flush/sync и ACK; ошибки I/O без молчаливого успеха | ADR-104, ADR-107 | `kmod/qnex.c` (`submit_bio_wait` → `blkdev_issue_flush` → `ack_seq++`) | `test_qnex_kernel` A.6 (`WRITE_EIO`, `FLUSH_EIO` → `-EIO`, `ack_seq` неизменен) | PASS |
| п. 3.4 / инв. 2 | Базовая эпоха владения и атомарный захват через CMPXCHG; повторный захват, передача, освобождение, close, смена эпохи; запрет записи устаревшим владельцем | ADR-107 | `kmod/qnex.c` (`atomic64_cmpxchg` в `qnex_do_acquire/transfer/release`, `qnex_do_io`) | `test_qnex_kernel` A.5 + гонка 4 потоков (800 ops) | PASS |
| п. 3.5 | Прерывание операций и reset ВМ в точках записи; recovery и WAL replay совместно с инкрементом 01 | ADR-103, ADR-107 | `vm/init.sh` (Фаза D: `--crash-at 4` → `sysrq-trigger` → Boot #2 `sync`/`verify`), `src/squfs_wal.cpp` | Serial-лог строки 516–989: `committed_pending 1→0`, `applied_now 1→0`, `cmp` OK | PASS |
| п. 3.5 / ADR-105 | Read-only verify не изменяет образ | ADR-105 | `src/squfs_verify.cpp` (`open_qnex_block(..., rw=false)`), `kmod/qnex.c` (READ без владения) | Фаза B (`verify --via-qnex`), Boot #2 `verify` до/после | PASS |
| п. 3.5 | KASAN, UBSAN, lockdep и debug checks в ВМ; при недоступности — указать причину | ADR-107 | `/boot/config-6.1.0-50-amd64` (`# CONFIG_KASAN/UBSAN/PROVE_LOCKING is not set`), boot-флаги `slub_debug=FZPU page_poison=1 init_on_alloc=1 panic_on_warn=1 oops=panic` | Serial-лог строки 397–410; отчёт тестирования разд. 5 | PASS (доступные включены, недоступные зафиксированы) |
| п. 3.5 | Отсутствие новых kernel oops, BUG, WARNING, утечек и зависаний модуля | ADR-107 | `kmod/qnex.c` (баланс `alloc_pages_exact`/`free_pages_exact`, `blkdev_get/put`, `kfree`) | Полный скан `serial.log` обеих загрузок: 0 совпадений; 10× rmmod/insmod | PASS |
| п. 4 | Запреты: не трогать тома qtafs, архив seclock000, swarm000/seclock000/vOS; без mkfs/mount на хосте; без performance-заявлений; без push | — | Оркестрация только `devpc000` ↔ `ai.lan` | Журнал команд; `git status`; README разд. 7 | PASS |
| п. 6 | RU/EN документация и 5 итоговых файлов соответствуют коду | ADR-107 | `docs/ADR/ADR-107-*.{ru,en}.md`, `docs/QNEX-UAPI-ABI.{ru,en}.md`, `docs/README.{ru,en}.md`, `docs/SQUFS-R1-R2-increment-02-*` | Сверка с `include/qnex_uapi_v1.h`, `kmod/qnex.c`, `vm/` | PASS |

-[ШТУРМАН] [ЗАСЛОН]
