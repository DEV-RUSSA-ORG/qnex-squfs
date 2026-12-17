# ADR-115 — Read-only VFS-модуль ядра `squfs_ro` (ЭТАП 1.Б) и испытания в одноразовой ВМ

- **Дата:** 2026-12-17 · **Статус:** ACCEPTED
- **Нормативная база:** `SQUFS-CANON-v1.ru.md` (A,1; A,2; инвариант 1); next-gate инкремента 04 (п. 1.2 — передача роли kernel/VFS, ЭТАП 1.Б); ADR-109 (on-disk контракт rev1); FORMAT §1–10

## 1. Контекст
Инкремент 04 стабилизировал on-disk метаданные SQUFS01-rev1 (bitmap `QNXBM01`, таблица inode, каталоги `QNXDIR01`, WAL META-операции), но единственным потребителем оставался user-space менеджер `Fs`. Дальнейшая программа (read-write VFS, qnex-интеграция) требует доказательства, что ядро умеет монтировать том читателем с теми же гарантиями целостности: проверка суперблока (включая backup-fallback), структурная валидация метаданных на mount, корректные коды ошибок (EIO на порчу, ENOENT/ENOTDIR, EROFS на всё изменяющее) и побайтовая точность чтения файлов.

## 2. Решение
1. **Отдельный модуль `kmod/squfs_vfs_ro.c`.** Модуль `qnex` (эпохи владения, `/dev/qnex`) не тронут. Тип ФС `squfs_ro` (`mount_bdev`, `FS_REQUIRES_DEV`), принудительный `SB_RDONLY`: все изменяющие пути отклоняются VFS с `-EROFS`, write-методов нет вовсе.
2. **Валидация на mount зеркалит user-space open/mount** (`src/squfs_image.cpp`, `src/squfs_fs.cpp`): primary superblock @0, fallback на backup @64 КиБ при любом несовпадении (геометрия rev1 из `MetaLayoutV1`, SECDED-32 + CRC32C + Стрибог-256 по `[0..160)`); KAT Стрибога-256 (пустое сообщение, RFC 6986 §10) до доверия любому on-disk checksum; полная проверка таблицы inode (каждая запись 256 Б, свободная = нули); eager-валидация всех квантов корневого каталога. WAL-область не читается: read-only mount допускает только полностью применённые транзакции (инвариант, зафиксированный матрицами 03/04).
3. **Стрибог-256 — из ядра, не своя криптография.** `crypto_alloc_shash("streebog256")` (модуль `streebog_generic`); вывод ядра совпадает с каноническим порядком RFC 6986, к которому нормализован `squfs::streebog256` (FORMAT §9) — это подтверждено KAT на каждом mount. CRC32C и SECDED-32 реализованы в модуле программно, бит-в-бит совпадают с `squfs::crc32c`/`secded32_encode`.
4. **Операции.** `lookup`: хэш имени Стрибог-256 → посевное сравнение `name_hash` → сверка хранимых байтов имени; жёсткий отказ `-EIO` при любой порче кванта; `..`/`.` виртуальные (`dir_emit_dots`), хардлинки через `d_splice_alias`. `readdir`: линейный обход квантов `QNXDIR01` с позиционной кодировкой `2 + q·8064 + off`, all-zero кванты (ленивое форматирование) читаются как пустые. `read`: стандартный путь `generic_file_read_iter` → `read_folio` → `sb_bread` по прямым экстентам (файлы ≤ 512 КиБ, rev1); EOF и необработанные области — нули. `getattr`/`statfs`: атрибуты из записи inode; `f_type=0x53465153 ("SQFS")`, `f_blocks=extent_count`, `f_files/f_ffree` из таблицы, `f_namelen=255`.
5. **Ядро испытаний — Debian 12, 6.1.176-1, `CONFIG_DEBUG_INFO=y`, без KASAN** (KASAN-сборка инкремента 03 принадлежит интеграторскому контуру). Тот же harness (fetch-debs / fetch-kernel-src / build-kernel / prepare / run), расширенный режимом VFS: отдельный фрагмент `vm/kernel-vfs.config`, отдельные `prepare-vm-vfs.sh`/`run-vfs-vm.sh`/`orchestrate-vfs.sh`, workdir `/mnt/array/qnex/squfs-auto/work-vfs`, уникальные теги контейнеров.
6. **Испытания в одноразовой ВМ** (network=none, 2 vCPU, 2 GiB, panic_on_warn): детерминированное дерево (10 файлов, 2 подкаталога, 300 КиБ-файл, hardlink, пустой файл) строится user-space CLI; mount через loop; сверка `find` + побайтовый `cmp` + манифест Стрибог-256 (утилита `test_vfs_hash`); EROFS на запись/mkdir/create; nlink; statfs; ENOENT/ENOTDIR; SysRq-hard-reset → повторный mount с образа, пережившего reset; попытка mount порченой копии → `-EIO`; финальный аудит dmesg (0 BUG/Oops/WARNING). Модули загружаются только внутри ВМ; после прогона ВМ и workspace удаляются.
7. **Тест-утилиты** (tests/, линкуются с существующим user-space ядром): `test_vfs_extentmap` (печатает `data_offset`/размер/экстенты inode — init-скрипт кладёт содержимое файлов), `test_vfs_hash` (манифест Стрибог-256, формат `sha256sum`), `test_vfs_statfs` (проба statfs). User-space `src/` не изменён.

## 3. Последствия
- Появился второй независимый потребитель on-disk контракта rev1: user-space (`Fs`) и ядро (`squfs_ro`) валидируют одни и те же checksum; расхождение семантики будет видно тестами обеих сторон.
- API поверхности модуля намеренно минимальны: любая будущая запись (ЭТАП 2) потребует нового ADR и, вероятнее всего, интеграции с qnex-epoch ownership из `qnex.c`, а не расширения `squfs_ro`.
- `kmod/Makefile` собирает `squfs_vfs_ro.ko` вместе с `qnex.ko`/`qnex_skel.ko`; цель `kmod` корневого Makefile не изменилась по интерфейсу.

## 4. Откат
Модуль самодостаточен: откат = выгрузка `squfs_vfs_ro` и удаление объектника из `kmod/Makefile`. On-disk формат, WAL-протокол, ABI, `qnex.c` и user-space код не затронуты — откат не влияет на инкременты 01–04.

---
[КУЗНЕЦ] · [ЗАСЛОН]
