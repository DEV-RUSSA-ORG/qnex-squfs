# SQUFS R1–R2 · Инкремент 05 (ЭТАП 1.Б) · Отчёт о выполнении — read-only VFS-модуль ядра `squfs_ro`

- **Дата:** 2026-12-17 · **Ветка:** `squfs-autonomous-vfs` (worktree `/home/sme/squfs-wt-vfs`) · **Базовый commit:** `0795d60` («increment 04», 18/18 PASS)
- **Исполнение:** постановка и код — с `devpc000`; сборка и испытания — на `ai.lan` (`/mnt/array/qnex/squfs-auto/work-vfs`), Podman-контейнеры с уникальными тегами `localhost/squfs-r1r2-vfs-*:debian12`
- **Итог:** **PASS** — read-only VFS-модуль ядра поверх контракта SQUFS01-rev1, испытанный в одноразовой ВМ (2 загрузки с SysRq-hard-reset между ними); регрессия инкремента 04 сохранена (**18/18 PASS**); аудит dmesg — **0 BUG/Oops/WARNING/panic**.

## 1. Выполненные изменения

### 1.1. Модуль ядра (п. 1 задания, ADR-115)
1. **`kmod/squfs_vfs_ro.c` (~1150 строк):** тип ФС `squfs_ro` (`mount_bdev`, `FS_REQUIRES_DEV`), принудительный `SB_RDONLY` — write-методов нет, все мутации отклоняются VFS с `-EROFS`.
2. **Mount-валидация зеркалит user-space open/mount:** primary/backup суперблоки с fallback (как `Image::open_common`), геометрия rev1 из `MetaLayoutV1`, SECDED-32 + CRC32C + Стрибог-256 по `[0..160)`; KAT Стрибога (пустое сообщение, RFC 6986) до доверия checksum; полная проверка таблицы inode; eager-проверка квантов корневого каталога. WAL не читается (read-only mount ⇒ только полностью применённые транзакции).
3. **Операции:** `lookup` (хэш Стрибог-256 имени → `name_hash` → хранимые байты; `-ENOENT`/`-ENOTDIR`; хардлинки через `d_splice_alias`), `readdir` (позиционная кодировка `2 + q·8064 + off`, лениво отформатированные нулевые кванты = пустые), `read` (`generic_file_read_iter` → `read_folio` → `sb_bread`, прямые экстенты, EOF/дырки = нули), `getattr`, `statfs` (`f_type="SQFS" 0x53465153`, `f_blocks=extent_count`, `f_files/f_ffree`, `f_namelen=255`). Порча любой структуры → `-EIO`.
4. **Крипто:** Стрибог-256 — только ядерный (`crypto_alloc_shash("streebog256")`, модуль `streebog_generic`); CRC32C и SECDED-32 — программно в модуле, бит-в-бит эквивалентны user-space (`src/squfs_crypto.cpp`).
5. **`qnex.c` не тронут**; `kmod/Makefile` добавляет `squfs_vfs_ro.o` (существующие цели не изменились).

### 1.2. ВМ-гарнитура (п. 2–3 задания)
1. `vm/kernel-vfs.config`: тот же базовый конфиг Debian `6.1.0-50-amd64` + фрагмент (`CONFIG_DEBUG_INFO=y`, `LOCALVERSION="-qnex-vfs"`, без KASAN — интеграторская сборка 03 не трогается); `vm/build-kernel.sh` параметризован `KCFG`/`KJOBS` (поведение по умолчанию — прежнее).
2. `vm/prepare-vm-vfs.sh` / `vm/run-vfs-vm.sh` / `vm/orchestrate-vfs.sh`: клоны harness-03 с VFS-спецификой (workdir `squfs-auto/work-vfs`, уникальные теги контейнеров, свой init, 1 qcow2, timeout 420 с, аудит двух загрузок).
3. `vm/init-vfs.sh`: детерминированное дерево (10 файлов: 8 КиБ…300 КиБ + пустой; 2 подкаталога; hardlink), mkimg + namespace CLI + постранквантовая запись содержимого через WAL-путь CLI (`squfs sync` в конце), mount через loop; **PHASE 1**: сверка `find`, побайтовый `cmp`, манифест Стрибог-256 (`test_vfs_hash`), размеры, nlink (hardlink=2, root=3), statfs, EROFS (write/mkdir/create), ENOENT/ENOTDIR; образ персистится на `/dev/vda`, SysRq-рестарт. **PHASE 2**: user-space verify пережившего reset образа, регенерация дерева, повтор всех сверок, попытка mount порченой копии (байт в корневом кванте) → требуется `-EIO`; финальный аудит dmesg.
4. Требование «тесты ВМ» реализовано расширением vm/orchestrate (`run-vfs-vm.sh` содержит все assert'ы маркеров) — отдельный `tests/test_vfs_ro_vm.sh` не плодил.

### 1.3. Тест-утилиты (п. 4 задания)
`tests/test_vfs_extentmap.cpp` (data_offset/размер/экстенты inode для init-скрипта), `tests/test_vfs_hash.cpp` (манифест Стрибог-256 в формате `sha256sum`), `tests/test_vfs_statfs.cpp` (проба statfs). Включены в `Makefile` (паттерн `test_%`); user-space `src/` не изменён.

### 1.4. Документы (п. 5 задания)
`docs/ADR/ADR-115-vfs-ro.{ru,en}.md`; настоящий отчёт; `docs/SQUFS-R1-R2-05-vfs-ro-{test-report,traceability}.ru.md`; `docs/vm-logs/vfs-ro/` (serial.log, qemu-version.txt, kernel-config, versions.txt и пр.); README.ru/en дополнены разделом инкремента 05.

## 2. Дефекты, найденные и исправленные в ходе работы
1. **Порядок байт Стрибога — расхождение канона и кода (главная находка инкремента).** Ядерный crypto API выдаёт канонический RFC 6986, а весь существующий on-disk массив записан в представлении `squfs::streebog256` — байтовом развороте канонического (доказательство: M1 в `tests/test_streebog.cpp` = `00557b…` против канонических `9d15…`; родной вывод libgcrypt 1.10 каноничен, обёртка его разворачивает). WAL-путь инкрементов 02–03 сравнивал ядерный Стрибог только с самим собой, поэтому расхождение всплыло только здесь — при первой транс-реализационной сверке (mount): `-EIO` «no valid superblock» при полностью корректном дампе суперблока. Локализовано гранулярными кодами подпроверок (отказ ровно на Стрибог-сравнении; SECDED и CRC32C проходили). Исправление в модуле: `squfs_hash` разворачивает ядерный дайджест под on-disk представление; KAT проверяет необходёрнутый вывод против канонического вектора пустого сообщения. FORMAT §9 описывает желаемый порядок, а не фактический — зафиксировано в ADR-115, правка канона отложена за интеграторской волной.
2. `CONFIG_DEBUG_INFO_BTF=y` базового конфига Debian в связке с `DEBUG_INFO=y` потребовал pahole (отсутствует в builder-контейнере) — линковка vmlinux падала; BTF отключён во фрагменте `vm/kernel-vfs.config`.
3. Первая версия модуля использовала API не той ветки: `a_ops->readpage` (в 6.1 удалён — только `read_folio`), `getattr(struct mnt_idmap *)` (в 6.1 — `struct user_namespace *`), `shash_desc::flags` (в 6.1 отсутствует). Поймано компиляцией против обоих деревьев (Debian 6.1.0-58 headers и апстрим v6.1.176) — исправлено на API 6.1.
4. `kunmap(page)` вместо `kunmap(kaddr)`; утечка sbi/tfm на пути «нет валидного суперблока» (fill_super fail-path вызывает put_super только после присвоения `s_op`).
5. 8 КиБ копия кванта каталога на стеке для checksum (warning `frame-larger-than=2048`) — переведено на потоковый shash (init/update×3/final) без копии.
6. Контракт walk-помощника каталога: ранний выход (нашли имя / заполнен буфер dir_emit) возвращает 1 и оставляет `pos` на текущей записи — иначе readdir при нехватке буфера терял позицию и дублировал записи.

## 3. Регрессии и границы
- Изолированный прогон `tests/run-isolated.sh`-эквивалента на `ai.lan`: **18/18 PASS** (те же наборы, что в инкременте 04), сборка `kmod` (включая новый `squfs_vfs_ro.ko`) против stock-заголовков 6.1 — чистая.
- Не тронуты: крипто-ядро, WAL-протокол, ABI, `kmod/qnex.c`, геометрия, user-space `src/` (только чтение), ветка `squfs-autonomous-r2-r6` и прочие ветки.
- Модули на хост `ai.lan` не загружались (проверка cleanup: `/dev/qnex` и `qnex` в lsmod отсутствуют); ВМ одноразовая, workspace удалён.
- Ограничения: функциональная проверка без нагрузочных замеров; KASAN-покрытие squfs_vfs_ro — за интеграторским контуром (ЭТАП 1.Б сознательно без KASAN-сборки).

## 4. Передача следующей роли
1. Read-write VFS (ЭТАП 2): mount rw + namespace-операции через VFS потребуют интеграции с epoch-ownership `qnex.c` (данные пути уже проверены на запись через /dev/qnex) и нового ADR.
2. Кандидаты на meta_rev2 (см. ADR-109): косвенные экстенты, rmdir, xattr, файлы >512 КиБ.
3. Матрица hard-reset расширяема на namespace-операции (harness 03 + init-vfs.sh готовы к переиспользованию).

-[ШТУРМАН] [КУЗНЕЦ] [ЗАСЛОН]
