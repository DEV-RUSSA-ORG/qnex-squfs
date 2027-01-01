# SQUFS R1–R2 · Инкремент 02 · Отчёт о выполненных изменениях, архитектуре, diff и ограничениях

- **Дата:** 2026-12-16 · **Исполнитель ВМ:** `ai.lan` (одна одноразовая QEMU-ВМ) · **Оркестратор:** `devpc000`
- **Ветка:** `squfs-r1-r2-increment-02` · **Базовый commit:** `e0a36ac2739446b5e8853130e5242180b09e7718`
- **Каталог в ветке:** `projects/qnexstore/squfs/r1-r2/`
- **Статус:** инкремент R1–R2-02 завершён; все тесты в ВМ и регрессия инкремента 01 PASS; ВМ и overlay удалены; выполнен СТОП.

---

## 1. Проверка исходного состояния (пункт 1 приказа)

До создания ветки инкремента 02 подтверждено:
1) ветка `squfs-r1-r2-increment-01` указывает на `e0a36ac2739446b5e8853130e5242180b09e7718`;
2) рабочее дерево `/home/sme/squfs-wt` чистое (`git status --short --untracked-files=all` пуст до и после прогона);
3) все 4 отчёта, матрица трассируемости и полный `test-output.log` присутствуют в ветке, `/swarm/projects/qnexstore/squfs/r1-r2/docs/` и `/home/sme/Downloads/OLD DATA/SQUFS/`;
4) повторный изолированный прогон инкремента 01 дал **11/11 PASS, 0 FAIL**;
5) после проверки создана ветка `squfs-r1-r2-increment-02` от `e0a36ac`. Расхождений со сводкой не выявлено.

---

## 2. Изоляция одноразовой QEMU-ВМ (пункт 2 приказа)

1. **Ресурсы ВМ:** 2 vCPU (`-smp 2`), 2048 МиБ RAM (`-m 2048`, лимит 4 ГиБ), свежесозданный qcow2 `data.qcow2` на **64 МиБ** (лимит 20 ГиБ).
2. **Сеть:** полностью отключена (`-nic none`); мостов и доступа к LAN нет.
3. **Отсутствие связи с хостом:**
   - хостовые блочные устройства, разделы, LVM, multipath, `/dev` nodes, PCI/USB passthrough и host-директории (9p/virtiofs) **не подключались**;
   - DKMS не устанавливался, конфигурация ядра и `/boot` хоста `ai.lan` не изменялись, модуль в ядро хоста не загружался;
   - ядро ВМ `6.1.0-50-amd64` (`vmlinuz` + `config` + 9 модулей `.ko`) и `busybox` извлекались из официальных `.deb` Debian 12 в пользовательский каталог `/mnt/array/qnex/squfs-r1r2-02/` без `sudo` и установки пакетов в систему;
   - исходный код передавался по SSH (`tar` поверх SSH), а не через общие папки с ВМ.
4. **Существующие ВМ и узлы:** работавшие на `ai.lan` ВМ `vos-c0..c2` другого окна не затрагивались; `swarm000`, `seclock000`, гости QNEX vOS и архив `/home/sme/Downloads/qtafs-backup-seclock000/` не использовались.
5. **Удаление:** после экспорта журналов модуль выгружен (`poweroff`), ВМ завершена, каталог `/mnt/array/qnex/squfs-r1r2-02` вместе с qcow2, initramfs, rootfs и распакованными `.deb` **полностью удалён** (`VM-AND-OVERLAY-DELETED`). Пост-проверка на `ai.lan`: каталог отсутствует, процесса ВМ нет, `/dev/qnex` и модуля `qnex` в хосте нет, ядро хоста `6.8.0-155-generic` неизменно.

---

## 3. Выполненные изменения (пункт 3 приказа)

### 3.1. Воспроизводимый VM test harness (`vm/`)
1) `vm/fetch-debs.sh` — загружает и распаковывает точные версии `.deb` (`linux-image/headers-6.1.0-50-amd64 = 6.1.176-1`, `linux-kbuild-6.1`, `linux-compiler-gcc-12-x86`, `busybox-static`) в выделенный каталог.
2) `vm/prepare-vm.sh` — собирает user-space и `qnex.ko` в контейнере `debian:12-slim` (`g++ 12.2.0`) против заголовков `6.1.0-50-amd64`, формирует минимальный initramfs (~3 МБ) и свежий qcow2.
3) `vm/run-vm.sh` — запускает QEMU с таймаутом 180 с, логированием serial и проверкой обязательных маркеров `QNEX_ALL_VM_TESTS_PASS`, `QNEX_DMESG_CLEAN`, `QEMU-EXIT-RC=0`.
4) `vm/orchestrate.sh` — единая команда с `devpc000`: staging → подготовка → исполнение ВМ → экспорт журналов в `docs/vm-logs/` → проверка завершения процесса → удаление ВМ на `ai.lan`.

### 3.2. Минимальный `/dev/qnex` и ABI v1.0 (`include/qnex_uapi_v1.h`, `kmod/qnex.c`)
1) Сохранена обратная совместимость `qnex_abi_hello` (80 Б) и `QNEX_IOC_GET_ABI` / `QNEX_IOC_NEGOTIATE`; добавлены `QNEX_FEAT_KERNEL_BLOCK_IO` (бит 5) и `QNEX_FEAT_EPOCH_OWNERSHIP` (бит 6).
2) Реализованы `open`/`release` с независимым контекстом `struct qnex_file` на дескриптор и автоматической очисткой владения при закрытии (включая `_exit(1)`).
3) Добавлены ioctl `0x10..0x1a`: `ATTACH`, `DETACH`, `ACQUIRE`, `TRANSFER`, `RELEASE`, `WRITE`, `READ`, `SYNC`, `SET_FAULT`, `HASH_STREEBOG`, `GET_STATS`.
4) Проверены негативные сценарии: неверный `magic`, `struct_size`, `flags`, мажорная версия (`-EPROTONOSUPPORT`), неизвестный ioctl (`-ENOTTY`), `NULL` (`-EFAULT`), указатель `(void*)1` (`-EFAULT`), повторный `open` и повторный `ATTACH` (`-EBUSY`), attach regular-файла и `/dev/null` (`-EINVAL`).
5) Жёсткий фильтр устройств в ядре: только `brd` (major 1), `loop` (major 7) и `virtio` (по шине родительского устройства). Физические SCSI/SATA/NVMe/dm/md/iSCSI/FC/USB отклоняются (`-EOPNOTSUPP`).

### 3.3. Минимальный kernel data path
1) Строгая геометрия: длины `8192` или `65536` Б, смещение кратно 8 КиБ, полный экстент — 64 КиБ; нарушения границ и выравнивания отклоняются (`-EINVAL`).
2) Буферы в ядре — физически непрерывные `alloc_pages_exact(65536)`; частичная запись 8 КиБ выполняет read-modify-write экстента 64 КиБ через `submit_bio_wait`.
3) **Порядок ACK:** `submit_bio_wait(WRITE)` → `blkdev_issue_flush(bdev)` → **ACK** (`ack_seq`). При инъекции `WRITE_EIO` или `FLUSH_EIO` возвращается `-EIO`, `ack_seq` не увеличивается.
4) CLI: `squfs kvolinit <blkdev>`, `squfs genpattern`, флаг `--via-qnex` для `write`/`read`/`sync`/`verify`. Фабрика `Image::open_qnex_block` позволяет неизменённому `WalEngine` инкремента 01 работать поверх `/dev/qnex`.

### 3.4. Минимальная семантика владения (CMPXCHG)
1) `atomic64_t owner_epoch` = `(epoch << 32) | owner_id`; захват, передача и освобождение выполняются через `atomic64_cmpxchg` (`LOCK CMPXCHG`).
2) Каждый переход увеличивает `epoch`; после `TRANSFER` новый владелец привязывает известный ему токен к своему fd, а старый владелец и посторонние дескрипторы получают `-EACCES` при попытке записи или освобождения.
3) Закрытие fd владельца автоматически освобождает владение с инкрементом эпохи; устаревший fd не может сбросить нового владельца.
4) Проверена многопоточная гонка 4 потоков (800 операций acquire/release) без двойного владения.

### 3.5. Аварийные и негативные испытания
1) **10 циклов** `rmmod qnex` / `insmod qnex.ko` с проверкой ABI после каждого цикла.
2) **Прерывание операции и жёсткий reset ВМ:** запись 8 КиБ в WAL на `/dev/vda` через `/dev/qnex` с `--crash-at 4` (`AfterCommitFlush`) завершила процесс (`rc=1`, авто-освобождение владения в ядре), после чего `/init` выполнил `echo b > /proc/sysrq-trigger` (мгновенный аппаратный reset ВМ без sync).
3. **Восстановление после перезагрузки (Boot #2):** read-only `verify` до replay показал `committed_pending=1, ok=true, payload_errors=0`; `sync` через `/dev/qnex` применил WAL (`applied_now=1`); повторный `verify` — `committed_pending=0, ok=true`; повторный `sync` — `applied_now=0` (идемпотентность); прочитанный квант побайтно совпал с подтверждённым (`cmp`).
4. **Отладочные проверки:** в ВМ включены `slub_debug=FZPU`, `page_poison=1`, `init_on_alloc=1`, `panic_on_warn=1`, `oops=panic`, `CONFIG_DEBUG_LIST`, `CONFIG_FORTIFY_SOURCE`, `CONFIG_HARDENED_USERCOPY`, `LOCKUP_DETECTOR`, `DETECT_HUNG_TASK`. **KASAN, UBSAN и lockdep отсутствуют в стоковом ядре Debian `6.1.0-50-amd64`** (`# CONFIG_KASAN is not set`, `# CONFIG_UBSAN is not set`, `# CONFIG_PROVE_LOCKING is not set` — зафиксировано в serial-журнале).
5. **Чистота журналов:** полный serial-лог обеих загрузок не содержит ни одного `BUG:`, `Oops`, `WARNING:`, `Call Trace`, `general protection`, `use-after-free`, `bad page state`, `hung task` или lockup.

---

## 4. Архитектура вертикального среза R1–R2-02

```
┌────────────────────────────── Disposable QEMU VM (ai.lan, -nic none) ───────────────────────────┐
│  /init (BusyBox)                                                                                │
│   ├─ test_qnex_kernel: ABI, negative ioctl, CMPXCHG epoch/race, geometry, EIO faults, Streebog   │
│   └─ squfs CLI (kvolinit / write / read / sync / verify --via-qnex)                              │
│            │                                                                                    │
│   ┌────────▼─────────┐   WAL (PREPARED→COMMITTED→ACK→64K→APPLIED)                                │
│   │  WalEngine (01)  │◄──────────────────────────────────────────┐                              │
│   └────────┬─────────┘                                           │                              │
│   ┌────────▼─────────────────────────────────────────────────────▼───────┐                      │
│   │              Image::open_qnex_block (user-space ABI wrapper)         │                      │
│   └────────────────────────────────┬─────────────────────────────────────┘                      │
│                                    │ ioctl (/dev/qnex, 0600)                                    │
│   ┌────────────────────────────────▼─────────────────────────────────────┐                      │
│   │  qnex.ko: qnex_abi_hello v1.0 · atomic64_cmpxchg owner_epoch         │                      │
│   │  synthetic-only filter (loop/ram/virtio) · alloc_pages_exact(64K)    │                      │
│   │  submit_bio_wait → blkdev_issue_flush → ACK · streebog_generic       │                      │
│   └────────────────────────────────┬─────────────────────────────────────┘                      │
│                                    │ bio + flush                                                │
│                  /dev/vda (virtio-blk → fresh 64M qcow2) · /dev/ram0 (brd) · /dev/loop0         │
└────────────────────────────────────┼────────────────────────────────────────────────────────────┘
                                     │ SysRq hard reset → reboot → WAL replay via /dev/qnex → PASS
```

---

## 5. Итоговый diff и коммиты

Ветка `squfs-r1-r2-increment-02` создана от `e0a36ac`. Изменения относительно инкремента 01:
- **Новые файлы:** `kmod/qnex.c`, `tests/test_qnex_kernel.cpp`, `vm/{fetch-debs,prepare-vm,run-vm,orchestrate}.sh`, `vm/init.sh`, `docs/ADR/ADR-107-kernel-data-path-epoch.{ru,en}.md`, 4 отчёта R1–R2-02, `SQUFS-R1-R2-increment-02-test-output.log`, сырые журналы `docs/vm-logs/`.
- **Изменённые файлы:** `include/qnex_uapi_v1.h`, `include/qnex_abi.h`, `src/qnex_abi.cpp`, `include/squfs_image.h`, `src/squfs_image.cpp`, `include/squfs_verify.h`, `src/squfs_verify.cpp`, `src/squfs_cli.cpp`, `kmod/Makefile`, `Makefile`, `docs/QNEX-UAPI-ABI.{ru,en}.md`, `docs/README.{ru,en}.md`.

Точная статистика `git diff --stat e0a36ac..HEAD` и хэш итогового коммита приведены в финальном сообщении Повелителю Роя. `git push` и публикация не выполнялись.

---

## 6. Оставшиеся ограничения

1. **Нет DMA, VFS/mount, каталогов/inode, root FS, снапшотов, CAS-дедупликации, торового представления `T^N_L` и NASM-оптимизаций.**
2. **QNEXQMEM не заявляется:** флаг `QNEX_FEAT_QMEM_MAP` в модуле не выставляется; реализован минимальный тестовый контекст владения с CMPXCHG-эпохой, без SPSC/MPMC-колец и zero-copy production path.
3. **KASAN, UBSAN и lockdep не активированы**, поскольку не собраны в стоковом ядре Debian `6.1.0-50-amd64`; использованы все доступные runtime-проверки этого ядра.
4. **Модель сброса питания:** SysRq-reset эмулирует мгновенную перезагрузку ВМ; QEMU `cache=writeback` на хосте сбрасывается через `blkdev_issue_flush`, однако физический отказ питания хоста/NVMe в данном инкременте не моделировался.
5. **Без заявлений о производительности:** тесты на ramdisk/loop/virtio носят исключительно функциональный характер; production readiness не заявляется.

-[ШТУРМАН] [КУЗНЕЦ] [ЗАСЛОН]
