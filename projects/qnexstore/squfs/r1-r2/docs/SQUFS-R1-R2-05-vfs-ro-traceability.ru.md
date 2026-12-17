# SQUFS R1–R2 · Инкремент 05 (ЭТАП 1.Б) · Матрица трассируемости «канон → ADR → код → тест»

Пути указаны относительно `projects/qnexstore/squfs/r1-r2/`. Сырые доказательства ВМ-прогона —
в `docs/vm-logs/vfs-ro/` (serial.log с обеими загрузками, kernel-config, versions.txt, qemu-version.txt);
изолированный прогон user-space — как в инкременте 04 (`docs/SQUFS-R1-R2-increment-04-test-output.log`,
наборы не менялись, 18/18 PASS повторён на этом дереве).

| Пункт задания / канона | Требование | ADR | Компонент / код | Тест / доказательство | Результат |
|---|---|---|---|---|---|
| п. 1 | `mount -t squfs_ro -o ro <dev> <mnt>` поверх блочного устройства (loop в ВМ) | ADR-115 п. 2.1 | `kmod/squfs_vfs_ro.c` (`squfs_fs_type` "squfs_ro", `mount_bdev`, `FS_REQUIRES_DEV`) | ВМ PHASE 1/2: `mount -t squfs_ro -o ro /dev/loop0 /mnt`, `grep " /mnt squfs_ro ro" /proc/mounts` в `vm/init-vfs.sh` (fail-маркер «mount is not read-only» не появился) | PASS |
| п. 1 | Суперблок SQUFS01-rev1: magic/geometry/Стрибог-256 (+CRC32C+SECDED), fallback на backup | ADR-115 п. 2.2 | `squfs_validate_sb`, `squfs_load_sb_block`, `squfs_fill_super` (primary@0 → backup@64K) | ВМ: `squfs_ro: mounted label="vfs-vm05" … primary superblock` в serial.log; user-space `verify --json` mirror | PASS |
| п. 1 | inode ops: lookup (QNXDIR01 хэши Стрибог-256 → хранимые имена), getattr, read (прямые экстенты, 8K-кванты через bio/pagecache — стандартный readpath) | ADR-115 п. 2.4 | `squfs_lookup`/`squfs_dir_lookup`, `squfs_getattr`, `squfs_read_folio` (`generic_file_read_iter`, `sb_bread`) | ВМ: `ok: … all files byte-identical …` (10 файлов, cmp), `ok: … streebog256 manifest identical` (11 файлов с hardlink), `ok: … file sizes via VFS` | PASS |
| п. 1 | dir ops: readdir по квантам, ленивое форматирование учтено | ADR-115 п. 2.4 | `squfs_readdir` (позиция `2+q·8064+off`), `squfs_read_dir_quantum` (all-zero квант = пустой) | ВМ: `find . | sort` идентичен дереву источника (`ok: … find listing identical`), включая 2 подкаталога и hardlink-алиас | PASS |
| п. 1 | dops/iops: statfs; EROFS на всё изменяющее | ADR-115 п. 2.1, 2.4 | `squfs_statfs` (`f_type 0x53465153`, `f_blocks=extent_count`, `f_files/f_ffree`, `f_namelen=255`), принудительный `SB_RDONLY` | ВМ: `ok: … statfs` (blocks=500, files=128, bavail=0, namelen=255); `ok: … writes refused with EROFS (file overwrite, mkdir, create)` | PASS |
| п. 1 | Ошибки: EIO на порчу; ENOENT/ENOTDIR; файлы ≤512 КиБ (rev1) | ADR-115 п. 2.2, 2.4 | коды возврата `-EIO`/`-ENOENT`/`-ENOTDIR`/`-ENAMETOOLONG`; `s_maxbytes = 8·64K` | ВМ: `ok: … ENOENT/ENOTDIR behaviour`; `ok: corrupted directory quantum rejected at mount (-EIO)`; 300 КиБ-файл (граница 512 КиБ) прочитан побайтово | PASS |
| п. 1 | Ядро 6.1.x, без KASAN, с CONFIG_DEBUG_INFO | ADR-115 п. 2.5 | `vm/kernel-vfs.config` (`LOCALVERSION="-qnex-vfs"`, `CONFIG_DEBUG_INFO=y`), `vm/build-kernel.sh` (`KCFG`/`KJOBS`) | `docs/vm-logs/vfs-ro/kernel-config-6.1.176-qnex-vfs`: DEBUG_INFO=y, KASAN/UBSAN/lockdep отсутствуют; `uname -r` = `6.1.176-qnex-vfs` в serial.log | PASS |
| п. 2 | ВМ-гарнитура: mkimg с тестовым деревом (10 файлов, 2 подкаталога, файл 300 КиБ, детерминированно), mount, сверка find+sha256squfs (Стрибог) до/после, umount | ADR-115 п. 2.6 | `vm/init-vfs.sh` (`gen_src_tree` через `squfs genpattern --seed`, `put_file` через `squfs write` 8K-квантами, `test_vfs_extentmap`) | ВМ PHASE 1 и PHASE 2 (после регенерации дерева): manifest-файлы `cmp` равны; `umount` чистый | PASS |
| п. 3 | mount → ls/find/stat/read: содержимое всех файлов побайтово равно исходному | — | `vm/init-vfs.sh` (`verify_mounted`) | `ok: PHASE1/PHASE2 all files byte-identical to the source tree` | PASS |
| п. 3 | write-попытка → EROFS | — | `vm/init-vfs.sh` | `ok: … writes refused with EROFS` (3 попытки: `>` в существующий, mkdir, create) | PASS |
| п. 3 | hardlink: nlink из inode | — | `squfs_iget` (`set_nlink` из `InodeV1`), `d_splice_alias` | `ok: … nlink: hardlink=2, root dir=3` | PASS |
| п. 3 | перезагрузка ВМ → повторный mount → данные целы | ADR-115 п. 2.6 | SysRq-hard-reset между фазами, образ на `/dev/vda` | `VM-BOOT-COUNT=2`; `ok: user-space verify of the post-reset image`; `ok: PHASE2 mount after hard reset — all data intact` | PASS |
| п. 3 | 0 BUG/Oops/WARNING в dmesg | — | `vm/run-vfs-vm.sh` (audit обеих загрузок), `panic_on_warn=1` | `QNEX_DMESG_CLEAN`; `FULL-SERIAL-LOG-CLEAN`; `QEMU-EXIT-RC=0` | PASS |
| п. 4 | Документы: ADR-115, отчёт инкремента, test-report, traceability | — | `docs/ADR/ADR-115-vfs-ro.{ru,en}.md`, `docs/SQUFS-R1-R2-05-vfs-ro-{report,test-report,traceability}.ru.md` | настоящая матрица, RU/EN пара ADR | PASS |
| п. 5 | Makefile: kmod-цель squfs_vfs_ro.ko, не ломая существующие | — | `kmod/Makefile` (`obj-m += squfs_vfs_ro.o`), корневой `Makefile` (TESTS += 3 утилиты) | изолированная сборка: `LD [M] squfs_vfs_ro.ko` чисто; qnex.ko/qnex_skel.ko без изменений | PASS |
| границы | Не трогать крипто-ядро/WAL/ABI/qnex.c/геометрию/user-space src; модули только в ВМ; ВМ удалена | канон A,1; A,2 | `git diff 0795d60..HEAD --stat`; cleanup-orchestrator | host-check: `/dev/qnex` отсутствует, `lsmod | grep ^qnex` пусто; `work-vfs` удалён | PASS |

-[ШТУРМАН] [ЗАСЛОН]
