# SQUFS01 — инкремент R1–R2-01 (формат, WAL, verify, probe, qnex-uapi skeleton)

## 1. Область действия
Локальный MVP нового формата `SQUFS01` по `SQUFS-CANON-v1`:
1) жёсткая геометрия **8 КиБ (квант) / 64 КиБ (экстент)**;
2) primary/backup суперблоки с CRC32C + SECDED Hamming(39,32) (коррекция одиночных, детект двойных) + ГОСТ Стрибог-256 (`libgcrypt`, порядок RFC 6986);
3) WAL с агрегацией записей 8 КиБ в экстенты 64 КиБ, `fdatasync → COMMITTED → ACK` и идемпотентным replay;
4) read-only `squfs verify` (JSON `squfs-verify/1`, не изменяет образ);
5) read-only `squfs-probe` (JSON `squfs-probe/1`, capability matrix, без автоназначения в пул);
6) версионированный ABI `qnex-uapi` v1.0 и безопасный каркас `/dev/qnex_skel` (без блочного I/O).

## 2. Требования и сборка
Зависимости: `g++` (C++17, SSE4.2), `make`, `libgcrypt20-dev`, `linux-headers-amd64` (для каркаса kmod), `nasm`.
```sh
make -j"$(nproc)" all          # сборка build/squfs, build/squfs-probe, build/squfs-verify и тестов
./tests/run-tests.sh           # запуск всех unit/contract/integration/crash/corruption тестов
./tests/run-isolated.sh        # чистая сборка + kmod + все тесты в Podman debian:12-slim (--network=none)
```

## 3. Примеры CLI (только синтетические regular-file образы)
```sh
./build/squfs mkimg /tmp/vol.img --size 64MiB --label demo
./build/squfs write /tmp/vol.img --offset 655360 --file extent64k.bin --len 65536
./build/squfs write /tmp/vol.img --offset 663552 --file quantum8k.bin --len 8192
./build/squfs read  /tmp/vol.img --offset 655360 --len 65536 --out readback.bin
./build/squfs sync  /tmp/vol.img
./build/squfs verify /tmp/vol.img --json
./build/squfs-probe --image /tmp/vol.img
./build/squfs-probe --system
./build/squfs abi-check --dev /dev/qnex
```

## 4. Коды возврата
- `0` — успех (все проверки пройдены, primary SB исправен);
- `2` — degraded (primary SB повреждён, использован backup SB);
- `1` — ошибка целостности / отказ валидации / I/O;
- `64` — ошибка аргументов командной строки.

## 5. Реализовано в R1–R2-01
- Формат `SQUFS01`, `mkimg` (только новый regular-file, отказ от блочных устройств), `write`, `read`, `sync`, `verify`, `probe`, `abi-check`.
- 7 C++ тестовых наборов + 4 CLI интеграционные группы (11/11 PASS), сборка `qnex_skel.ko` под Linux 6.1.0-58.

## 6. Инкремент R1–R2-02: минимальный kernel data path `/dev/qnex` в одноразовой ВМ
1) `kmod/qnex.c` (`/dev/qnex`): ABI v1.0, эксклюзивный attach только `loop`/`ram`/`virtio`, CMPXCHG-эпоха владения (`ACQUIRE`/`TRANSFER`/`RELEASE`, авто-освобождение при `close`), синхронный read/write/sync 8K/64K с `blkdev_issue_flush` до ACK, инъекция `WRITE_EIO`/`FLUSH_EIO`, kernel Streebog-256 (`streebog_generic`).
2) CLI: `squfs kvolinit <blkdev> --size ...`, `squfs genpattern --seed N --len L --out F`, флаг `--via-qnex` для `write`/`read`/`sync`/`verify`.
3) Воспроизводимый harness ВМ на `ai.lan` (2 vCPU, 2 ГиБ RAM, 64 МиБ qcow2, `-nic none`, без host-директорий и passthrough):
```sh
./vm/orchestrate.sh   # скачивает .deb ядра 6.1.0-50, собирает initramfs+qnex.ko, гоняет тесты + SysRq reset + recovery, экспортирует логи и удаляет ВМ
```

## 7. Инкремент R1–R2-03: отладочное ядро (KASAN/UBSAN/lockdep) и матрица 8×3 сбоя WAL
1) Офлайн-сборка ядра `6.1.176-qnex-kasan` из проверенных GPG+SHA256 исходников Debian `linux-source-6.1` (`6.1.176-1`, та же база, что у `6.1.0-50-amd64`) в Podman-контейнере на `ai.lan` (`--cpus=4 --memory=8g`, `--network=none` при компиляции; `vm/kernel-debug.config`, ADR-108).
2) Изолированная загрузка `qnex.mode=selftest` (`vm/selftest/qnex_debug_selftest.c`, только с `arm=1`) доказывает срабатывание KASAN, UBSAN (shift + bounds) и lockdep; её журнал `selftest-serial.log` отделён от основного прогона.
3) Основная загрузка `qnex.mode=main`: регрессия ABI/владения, гонка захвата 4×2000 (8000 операций) и гонка 4 потоков с реальным 8-КиБ I/O (1000 транзакций), 10 циклов `rmmod/insmod`, loop-тест и матрица **8 точек сбоя WAL × 3 повтора = 24** жёстких SysRq-сброса ВМ через `/dev/qnex` (`tests/test_wal_vm.cpp`) с проверкой неизменности образа при read-only `verify` и идемпотентности replay.
4) Воспроизведение: `./vm/orchestrate.sh` (с `devpc000`; экспортирует `logs/*` в `build/vm-logs/`, затем удаляет ВМ, overlay, дерево сборки ядра и временные образы контейнеров на `ai.lan`).

## 8. Инкремент R1–R2-04: метаданные SQUFS01-rev1 и namespace-операции (ЭТАП 1.А)
1) On-disk rev1 без смены магии `SQUFS01`: bitmap свободных экстентов `QNXBM01`, таблица inode (256 Б, прямые экстенты), каталоги `QNXDIR01` (хэш-имена Стрибог-256 + хранимые имена), ревизия в `MetaLayoutV1` суперблока; layout: superblock → WAL → bitmap → inode-таблица → данные (ADR-109, `docs/SQUFS01-FORMAT.*` §1–10).
2) WAL-операции namespace `create/mkdir/link/unlink/rename/truncate`: каждая — одна META-транзакция (PREPARED→COMMITTED→APPLIED) с идемпотентным replay; матрица 6 операций × 8 фаз сбоя = 48/48 PASS.
3) CLI: `create/mkdir/link/unlink/rename/truncate/ls/stat` (exit-код = errno), `mkimg --inodes N`; namespace-команды работают с rev1-образами, kvolinit остаётся rev0 до ЭТАПА 1.B.
4) Тесты: +5 наборов (bitmap, inode, dir, namespace e2e, WAL-ns crash matrix); изолированный прогон 18/18 PASS.

## 9. Инкремент R1–R2-05 (ЭТАП 1.Б): read-only VFS-модуль ядра `squfs_ro`
1) `kmod/squfs_vfs_ro.c`: тип ФС `squfs_ro` (block-device, принудительный `SB_RDONLY`): валидация суперблока primary/backup (SECDED-32 + CRC32C + ядерный Стрибог-256, KAT RFC 6986 на каждый mount), полная проверка таблицы inode, eager-проверка корневого каталога; `lookup` по хэшу имени Стрибог-256 + хранимым байтам, `readdir` с ленивым форматированием квантов, чтение через page cache (`read_folio`) по прямым экстентам (≤512 КиБ); `getattr`/`statfs`; `-EIO` на порчу, `-EROFS` на всё изменяющее. WAL на read-only mount не читается (только полностью применённые транзакции). `qnex.c` не тронут (ADR-115).
2) Ядро испытаний `6.1.176-qnex-vfs` (`CONFIG_DEBUG_INFO=y`, без KASAN — та сборка на интеграторе); ВМ-гарнитура `vm/orchestrate-vfs.sh` (workdir `squfs-auto/work-vfs`): детерминированное дерево (10 файлов, 2 подкаталога, 300 КиБ, hardlink), mount через loop, сверка `find`+`cmp`+манифест Стрибог-256, EROFS/nlink/statfs/ENOENT/ENOTDIR, SysRq-hard-reset и повторный mount, отказ `-EIO` на порченой копии, 0 BUG/Oops/WARNING в dmesg.
3) Тест-утилиты `tests/test_vfs_{extentmap,hash,statfs}` (только сборка; прогон внутри ВМ).

## 10. НЕ реализовано (явные ограничения после R1–R2-05)
1. DMA, zero-copy SPSC/MPMC кольца, многопоточный высокопроизводительный QNEXQMEM (`QNEX_FEAT_QMEM_MAP` не заявляется).
2. Записывающий VFS (create/write через mount), root FS, снапшоты, CAS-дедупликация, торовое представление `T^N_L`, NASM-оптимизации. Read-only mount готов (ЭТАП 1.Б); read-write VFS — следующий инкремент (ЭТАП 2).
3. Кластер `2N+1`, `NM+AB`, PQC-транспорт, телепортация, тиринг LTO/NVMe, LLM-адаптация, GPU/ASIC.
4. `DEBUG_INFO_BTF` не включён; в ядре `6.1.176-qnex-vfs` сознательно нет KASAN/UBSAN/lockdep (интеграторский контур инкремента 03). KCSAN и `FAULT_INJECTION` не включались.
5. Производительность на ramdisk/loop/qcow2 не измерялась и не заявляется (только функциональная проверка). Production readiness не заявляется.
6. Ограничения rev1: прямые экстенты (файлы/каталоги ≤ 512 КиБ), нет rmdir и записи содержимого файлов через namespace; fsck с полной сверкой ссылок — не реализован (verify проверяет структуру и cross-refs).
