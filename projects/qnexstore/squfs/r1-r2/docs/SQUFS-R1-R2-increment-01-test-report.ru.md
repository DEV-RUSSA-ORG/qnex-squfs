# SQUFS R1–R2 · Инкремент 01 · Протокол тестирования и сырые результаты

- **Дата:** 2026-12-16 · **Узел:** `devpc000` · **Ветка:** `squfs-r1-r2-increment-01`
- **Итог:** **11 / 11 групп PASS, 0 FAIL** · Сборка `qnex_skel.ko` — **PASS** (без загрузки в ядро хоста)

## 1. Окружение
| Параметр | Значение |
|---|---|
| Хост | `devpc000` (Fedora 44, kernel `7.3.3-200.fc44.x86_64`), rootless Podman `5.8.9` |
| Изоляция | `podman run --rm --network=none -v …/r1-r2:/work:Z -w /work localhost/squfs-r1r2-builder:debian12` |
| Базовый образ | `docker.io/library/debian:12-slim` (`b1cc73e64d14`) |
| ОС контейнера | Debian GNU/Linux 12 (bookworm) |
| Компилятор | `g++ (Debian 12.2.0-14+deb12u1) 12.2.0`, флаги `-O2 -g -std=c++17 -Wall -Wextra -Werror -msse4.2` |
| Криптобиблиотека | `libgcrypt20-dev 1.10.1-3+deb12u1` |
| Заголовки ядра | `linux-headers-amd64 6.1.194-1` (`linux-headers-6.1.0-58-amd64`) |
| Ассемблер | `nasm 2.16.01-1` |

## 2. Команды воспроизведения
```sh
cd /home/sme/squfs-wt/projects/qnexstore/squfs/r1-r2
./tests/run-isolated.sh        # чистая сборка + kmod + тесты в Podman
# либо локально в подготовленном окружении:
make clean && make -j"$(nproc)" all
./tests/run-tests.sh
```

## 3. Перечень тестов и покрываемые сценарии
| № | Тест / группа | Сценарии | Результат |
|---|---|---|---|
| 1 | `test_streebog` | RFC 6986 M1 (63 Б) и M2 (72 Б) для Streebog-256/512; CRC32C `0xE3069283`; SECDED/паритет на 1 и 2 битовых ошибках | PASS |
| 2 | `test_geometry` | 8K/64K принимается; 15 неверных пар (512…1M) отклонены; размеры образа; `/dev/null`, каталог, существующий файл; подмена геометрии в SB с валидными CRC/Стрибогом | PASS |
| 3 | `test_superblock` | Primary+backup OK; RO-запрет записи; битый primary → backup (`rc=2`); оба битых → отказ; версия `2` → `BadVersion`; усечённый образ → отказ | PASS |
| 4 | `test_wal_crash` | `fork()`+`_exit(1)` на всех 8 точках `FaultPoint`; проверка данных после 1-го и 2-го `replay()` (идемпотентность по Стрибог-512); запись после recovery; кольцо 20 txn / 7 слотов; частичная `valid_mask` | PASS |
| 5 | `test_corruption` | Усечённый/рваный WAL-заголовок; заголовок `COMMITTED` с битым CRC; битый байт в подтверждённой полезной нагрузке WAL (`-EIO`); битый `extent_streebog`; неизменность файла при `verify`+`probe`+`open_ro` | PASS |
| 6 | `test_probe` | Обнаружение SQUFS01; unknown/unsupported для чужого файла; fake-sysfs + mountinfo (NVMe, SATA, LTO, NFS, CIFS, Gluster, Ceph; unknown LBA) | PASS |
| 7 | `test_abi_negotiation` | Размер 80 Б без padding; пересечение масок; `-EPROTONOSUPPORT` для v2; `-EINVAL` для magic/size; отсутствие user-space подмены kernel path; `-ENOENT` для `/dev/qnex`; fail-open `UsageMeterStub` | PASS |
| 8 | `cli_mkimg_write_read_verify` | E2E CLI: `mkimg 2MiB` → `write 64K` → `read` + `cmp` → `verify --json` | PASS |
| 9 | `cli_reject_bad_len` | Отказ `write --len 4096` (rc=64) | PASS |
| 10 | `cli_crash_and_recover` | CLI `--crash-at 4` → `verify` (`committed_pending=1`) → `sync` (`applied_now=1`) → `read` + `cmp` → `verify` | PASS |
| 11 | `cli_probe_and_abi` | Симлинки `squfs-probe`/`squfs-verify`; `abi-check` на отсутствующем устройстве | PASS |
| — | `kmod/qnex_skel.ko` | Сборка модуля ядра через Kbuild против `6.1.0-58-amd64` | PASS |

## 4. Сырой вывод исполнения (из `build/test-output.log`)

```text
=== ENVIRONMENT ===
PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
g++ (Debian 12.2.0-14+deb12u1) 12.2.0
libgcrypt20-dev	1.10.1-3+deb12u1
linux-headers-amd64	6.1.194-1
nasm	2.16.01-1
=== KERNEL MODULE BUILD (no host load) ===
  CC [M]  /work/kmod/qnex_skel.o
  MODPOST /work/kmod/Module.symvers
  CC [M]  /work/kmod/qnex_skel.mod.o
  LD [M]  /work/kmod/qnex_skel.ko
=== RUN test_streebog ===
ok: RFC 6986 M1 (63 bytes) Streebog-256/512 match
ok: RFC 6986 M2 (72 bytes, GOST R 34.11-2012) Streebog-256/512 match
ok: CRC32C Castagnoli check vector 0xE3069283
ok: SECDED/parity guard detects single- and double-bit flips
=== PASS test_streebog ===
=== RUN test_geometry ===
ok: strict 8 KiB / 64 KiB geometry (15 invalid combinations rejected)
note: no block-device node visible in isolated container; non-regular refusal (/dev/null, dir, existing file) PASS
ok: tampered geometry in superblocks rejected even with valid CRC/Streebog
=== PASS test_geometry ===
=== RUN test_superblock ===
ok: primary+backup superblock open read-only (write refused)
ok: corrupted primary superblock falls back to backup (degraded=2)
ok: both superblocks corrupted -> open and verify refuse
ok: unsupported SQUFS version rejected
ok: truncated image rejected
=== PASS test_superblock ===
=== RUN test_wal_crash ===
ok: crash at FaultPoint 1 -> replay consistent, second replay idempotent, payload_errors=0
ok: crash at FaultPoint 2 -> replay consistent, second replay idempotent, payload_errors=0
ok: crash at FaultPoint 3 -> replay consistent, second replay idempotent, payload_errors=0
ok: crash at FaultPoint 4 -> replay consistent, second replay idempotent, payload_errors=0
ok: crash at FaultPoint 5 -> replay consistent, second replay idempotent, payload_errors=0
ok: crash at FaultPoint 6 -> replay consistent, second replay idempotent, payload_errors=0
ok: crash at FaultPoint 7 -> replay consistent, second replay idempotent, payload_errors=0
ok: crash at FaultPoint 8 -> replay consistent, second replay idempotent, payload_errors=0
ok: WAL ring wrap-around (20 txns across 7 slots) preserves latest quanta
ok: partial valid_mask extent update merges only selected 8 KiB quanta
=== PASS test_wal_crash ===
=== RUN test_corruption ===
ok: truncated/torn uncommitted WAL header ignored safely
ok: header claiming COMMITTED with invalid CRC rejected without losing valid data
ok: committed WAL payload corruption detected loudly (-EIO), never silently applied
ok: extent Streebog mismatch in committed WAL rejected
ok: read-only verify + probe + open_ro leave image byte-identical (Streebog-512 match)
=== PASS test_corruption ===
=== RUN test_probe ===
ok: probe detects SQUFS01 image with 8K/64K geometry and no auto-assignment
ok: non-SQUFS file marked unknown/unsupported
ok: capability matrix classifies NVMe/SATA/LTO/NFS/CIFS/Gluster/Ceph, unknown LBA marked unknown
=== PASS test_probe ===
=== RUN test_abi_negotiation ===
ok: ABI v1.0 feature negotiation intersects supported mask -> kernel data path
ok: major ABI mismatch rejected with -EPROTONOSUPPORT (no silent fallback)
ok: invalid magic/struct_size rejected with -EINVAL
ok: without QNEX_FEAT_QMEM_MAP mounted data path stays NONE (user-space recovery never substitutes kernel path)
ok: absent /dev/qnex returns -ENOENT cleanly
ok: usage-metering stub is fail-open (Canon G,2)
=== PASS test_abi_negotiation ===
=== RUN cli_mkimg_write_read_verify ===
=== PASS cli_mkimg_write_read_verify ===
=== RUN cli_reject_bad_len ===
=== PASS cli_reject_bad_len ===
=== RUN cli_crash_and_recover ===
sync ok: applied_now=1 prepared_ignored=0 invalid_headers=0
=== PASS cli_crash_and_recover ===
=== RUN cli_probe_and_abi ===
=== PASS cli_probe_and_abi ===
SUMMARY: PASS=11 FAIL=0
```

## 5. Устранённые дефекты в ходе инкремента
1. Размер `WalTxnHeaderV1` (8185 → 8192 Б) — добавлено явное `reserved_pad[7]`.
2. Расхождение диапазонов контрольных сумм `seal_sb`/`validate_sb` — вынесены в единую функцию `sb_checksums`.
3. `open_ro` использовал `O_RDWR` — переведён на прямой `O_RDONLY`.
4. Инвертированная проверка `gcry_md_test_algo` — исправлена на `!= 0`.
5. Обратный порядок байт Стрибога в `libgcrypt` — нормализован к RFC 6986 §10 (сверено с `adegtyarev/streebog` `examples/M2`).
6. Смещение позиционных аргументов CLI после `++argv` — исправлено (`argv[1]`).
7. Неверное имя SSE4.2-билтина — заменено на `_mm_crc32_u8/u32/u64` (`<nmmintrin.h>`).
8. Типы `<linux/types.h>` для сборки kmod (`qnex_u32/u64`) — добавлен двойной режим заголовка.

## 6. Ограничения испытаний
- В контейнере отсутствуют блочные узлы `/dev/*`; создание блочного узла через `mknod` запрещено ядром в user namespace. Ветка `S_ISBLK → -EPERM` проверяется автоматически при наличии узла; в изолированном прогоне подтверждены отказы для `/dev/null`, каталога и существующего regular-файла.
- Модуль `qnex_skel.ko` собран, но не загружался в ядро хоста `devpc000` (по требованиям безопасности инкремента 01).
- BTF для `qnex_skel.ko` пропущен Kbuild (`vmlinux` в контейнере отсутствует — штатно для `linux-headers`).

-[ЗАСЛОН] [КУЗНЕЦ]
