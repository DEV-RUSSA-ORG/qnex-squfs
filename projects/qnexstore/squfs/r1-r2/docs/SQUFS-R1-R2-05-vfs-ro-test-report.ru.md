# SQUFS R1–R2 · Инкремент 05 (ЭТАП 1.Б) · Протокол тестирования и сырые результаты

- **Дата:** 2026-12-17 · **Оркестратор:** `devpc000` · **Исполнитель сборки и прогонов:** `ai.lan`
- **Команда прогона ВМ:** `bash vm/orchestrate-vfs.sh` (workdir `/mnt/array/qnex/squfs-auto/work-vfs`;
  ядро `6.1.176-qnex-vfs`: `CONFIG_DEBUG_INFO=y`, без KASAN/UBSAN/lockdep)
- **Итог:** `ORCHESTRATE-VFS-OK`, `RUN-VFS-VM-OK`, `QNEX_VFS_VM_TESTS_PASS` — **PASS**;
  аудит dmesg обеих загрузок: **0 BUG/Oops/WARNING/panic**; изолированная регрессия user-space: **18/18 PASS**.

## 1. Окружение и зафиксированные версии

| Компонент | Значение |
|---|---|
| Хост исполнителя | `ai.lan`, Podman-контейнеры `localhost/squfs-r1r2-vfs-{kernel-builder,vm-builder}:debian12`, `--network=none` на компиляции/прогоне |
| Ядро ВМ | `6.1.176-qnex-vfs` (Debian `linux-source-6.1` 6.1.176-1, GPG+SHA256-проверенные исходники; базовый конфиг `6.1.0-50-amd64` + `vm/kernel-vfs.config`) |
| Модуль | `kmod/squfs_vfs_ro.c` → `squfs_vfs_ro.ko` (vermagic ядра ВМ; `streebog_generic` из того же дерева) |
| QEMU | из `logs/qemu-version.txt`; 2 vCPU, 2 GiB RAM, 64 MiB qcow2 (virtio), `-nic none`, `panic_on_warn=1 panic=-1 oops=panic` |
| Сырые логи | `docs/vm-logs/vfs-ro/` (serial.log — обе загрузки, kernel-config-6.1.176-qnex-vfs, versions.txt, qemu-version.txt, kernel-artifacts.sha256) |

## 2. Состав ВМ-прогона (vm/init-vfs.sh; assert'ы — vm/run-vfs-vm.sh)

### PHASE 1 (первая загрузка): построение образа и полная сверка
| № | Кейс | Механика | Маркер в serial.log | Результат |
|---|---|---|---|---|
| 1 | mkimg + namespace + содержимое | `mkimg 32MiB`, mkdir/create/truncate/link (CLI), запись 8K-квантов по экстентам (`test_vfs_extentmap`), `squfs sync`, user-space verify | `ok: image built and verified by user-space tools` | PASS |
| 2 | mount ro через loop | `mount -t squfs_ro -o ro /dev/loop0 /mnt`; `/proc/mounts` содержит `ro` | (без fail-маркера; fail = «mount is not read-only») | PASS |
| 3 | find/ls сверка | `find . \| sort` на смонтированном дереве vs дерево источника | `ok: PHASE1 find listing identical (14 entries)` | PASS |
| 4 | read: побайтовая сверка всех файлов | `cmp` 10 файлов (8 КиБ…300 КиБ, пустой) vs детерминированный источник (`squfs genpattern`) | `ok: PHASE1 all files byte-identical to the source tree` | PASS |
| 5 | sha256squfs: манифест Стрибог-256 | `test_vfs_hash` по дереву источника и по смонтированному дереву, `cmp` манифестов | `ok: PHASE1 streebog256 manifest identical (11 files)` | PASS |
| 6 | stat через VFS | размеры: `big300k.bin`=307200, `file_r5`=0 | `ok: PHASE1 file sizes via VFS (300 KiB big file, empty file)` | PASS |
| 7 | hardlink nlink | `ls -l` поле 2: файл с hardlink=2; корень с 2 подкаталогами=3 | `ok: PHASE1 nlink: hardlink=2, root dir=3` | PASS |
| 8 | statfs | `test_vfs_statfs`: type=0x53465153, blocks=500 (32 MiB-образ), files=128, bavail=0, namelen=255 | `ok: PHASE1 statfs` | PASS |
| 9 | EROFS | `echo >` в существующий файл; `mkdir`; create через редирект — все три отклонены | `ok: PHASE1 writes refused with EROFS (file overwrite, mkdir, create)` | PASS |
| 10 | ENOENT/ENOTDIR | `[ -e несуществующее ]`, `ls файл/child` | `ok: PHASE1 ENOENT/ENOTDIR behaviour` | PASS |
| 11 | umount | `umount` + `losetup -d` чисто | (без fail-маркера) | PASS |

### SysRq hard reset
Образ (32 MiB) персистится на `/dev/vda` (seek=8 MiB), маркер `SQUFSVFSPHASE2` @0, `sync`, `echo b > /proc/sysrq-trigger`.
Контроль: `VM-BOOT-COUNT=2` в serial.log.

### PHASE 2 (вторая загрузка): живучесть и отказ на порчу
| № | Кейс | Механика | Маркер в serial.log | Результат |
|---|---|---|---|---|
| 12 | user-space verify после reset | `squfs verify --json` на образе, восстановленном с `/dev/vda` | `ok: user-space verify of the post-reset image` | PASS |
| 13 | повторный mount и полная сверка | регенерация дерева (те же seed), кейсы 3–11 повторены на `squfs2.img` | `ok: PHASE2 find listing identical …`, `ok: PHASE2 all files byte-identical …`, `ok: PHASE2 streebog256 manifest identical …`, `ok: PHASE2 writes refused with EROFS …`, `ok: PHASE2 ENOENT/ENOTDIR behaviour`, `ok: PHASE2 nlink: hardlink=2, root dir=3`, `ok: PHASE2 statfs`, `ok: PHASE2 file sizes via VFS …` | PASS |
| 14 | EIO на порчу каталога | копия образа; бит в корневом кванте каталога (смещение data_offset+200) инвертирован через `squfs read`/byte-patch/`squfs write`; mount ожидаемо падает | `ok: corrupted directory quantum rejected at mount (-EIO)` | PASS |
| 15 | dmesg-аудит | grep по обеим загрузкам: BUG/Oops/WARNING/Call Trace/panic | `QNEX_DMESG_CLEAN` | PASS |

Финал: `QNEX_VFS_VM_TESTS_PASS`, `QEMU-EXIT-RC=0`, `RUN-VFS-VM-OK`, `FULL-SERIAL-LOG-CLEAN`.

## 3. Изолированная регрессия user-space (ai.lan, контейнер debian:12-slim, --network=none)

Чистая сборка `make -j all` + сборка `kmod` против stock-заголовков Debian 6.1 (без загрузки на хост) + `./tests/run-tests.sh`:
`SUMMARY: PASS=18 FAIL=0` — наборы инкремента 04 без изменений; новые утилиты `test_vfs_extentmap/hash/statfs` собираются паттерном `test_%`.

## 4. Найдено и исправлено в ходе прогонов (итерации 1–5)
1. **Порядок байт Стрибога (главная находка).** Ядерный `streebog256` выдаёт канонический RFC 6986, а on-disk формат хранит развёрнутый дайджест (`squfs::streebog256`; векторы M1/M2 в `tests/test_streebog.cpp` — M1 = `00557b…` против канонических `9d15…`). WAL-путь 02–03 это маскировал (сверка ядра только с самим собой); первый транс-реализационный контакт (mount) дал `-EIO` «no valid superblock» при 100% корректном дампе суперблока. Гранулярные коды (11..15) локализовали отказ ровно на сравнении Стрибог-хэша (secded и CRC проходили). Исправление: `squfs_hash` разворачивает ядерный дайджест, KAT проверяет необёрнутый вывод против канонического вектора пустого сообщения.
2. `CONFIG_DEBUG_INFO_BTF=y` из базового конфига Debian + `DEBUG_INFO=y` потребовал pahole (в builder-контейнере отсутствует) → линковка vmlinux падала; BTF отключён во фрагменте (`# CONFIG_DEBUG_INFO_BTF is not set`).
3. API-несоответствие первой редакции модуля (`a_ops->readpage`, `getattr(struct mnt_idmap *)`, `shash_desc::flags`) — поймано компиляцией, переведено на API 6.1 (`read_folio`, `user_namespace`, без flags); модуль собирается и против заголовков ВМ-дерева (6.1.176), и против stock-заголовков контейнера (6.1.0-58).
4. `kunmap(page)`; fail-path утечка sbi/tfm в `fill_super`; 8 КиБ стековая копия кванта → потоковый shash; контракт раннего выхода walk-помощника (позиция readdir).
5. В `vm/build-kernel.sh` — параметризация фрагмента конфигурации (`KCFG`/`KJOBS`), чтобы не дублировать скрипт для vfs-сборки; поведение по умолчанию (инкремент 03) не изменилось.

## 5. Ограничения прогона
- Функциональная проверка; нагрузочные замеры не входили в задание.
- KASAN/UBSAN/lockdep-покрытие squfs_vfs_ro не выполнялось (сборка без санитайзеров — постановка ЭТАПА 1.Б; санитайзерный контур — у интеграторской волны 03).
- Отрицательный кейс «порча backup-суперблока», «порча inode-таблицы», «порча данных файла» не выделены отдельными кейсами: путь кода тот же (checksum-валидация), корневой каталог покрыт кейсом 14.

-[ШТУРМАН] [ЗАСЛОН]
