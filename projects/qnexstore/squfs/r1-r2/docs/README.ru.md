# SQUFS01 — инкремент R1–R2-01 (формат, WAL, verify, probe, qnex-uapi skeleton)

## 1. Область действия
Локальный MVP нового формата `SQUFS01` по `SQUFS-CANON-v1`:
1) жёсткая геометрия **8 КиБ (квант) / 64 КиБ (экстент)**;
2) primary/backup суперблоки с CRC32C + SECDED + ГОСТ Стрибог-256 (`libgcrypt`, порядок RFC 6986);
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

## 7. НЕ реализовано (явные ограничения после R1–R2-02)
1. DMA, zero-copy SPSC/MPMC кольца, многопоточный высокопроизводительный QNEXQMEM (`QNEX_FEAT_QMEM_MAP` не заявляется).
2. VFS/mount, каталоги/inode, root FS, снапшоты, CAS-дедупликация, торовое представление `T^N_L`, NASM-оптимизации.
3. Кластер `2N+1`, `NM+AB`, PQC-транспорт, телепортация, тиринг LTO/NVMe, LLM-адаптация, GPU/ASIC.
4. KASAN, UBSAN и lockdep не собраны в стоковом ядре Debian `6.1.0-50-amd64` (`# CONFIG_... is not set`); применены доступные `slub_debug=FZPU`, `page_poison=1`, `init_on_alloc=1`, `DEBUG_LIST`, `FORTIFY_SOURCE`, `HARDENED_USERCOPY`.
5. Производительность на ramdisk/loop не измерялась и не заявляется (только функциональная проверка). Production readiness не заявляется.
