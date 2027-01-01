# CHANGELOG SQUFS 1.0.3

- **Дата релиза:** 2027-01-01
- **База:** squfs-1.0.2 (тег squfs-1.0.2 -> 111b519) — релизная пара: тег SQUFS (kmod-порт
  под 6.18.67-qnex+ + populator) + ISO qnex-os-1.0.3 с релизными kmod
- **Волна:** REL-1.0.3-2027-01-01 (группа разработки; нагрузка ai.lan, прямой SSH)
- **Состав 1.0.3:**
  - **kmod: порт VFS rw/ro + qnex на API ядра 6.18** (major, KNOWHOW-IMPORT §2.1).
    Релизные kmod из r1-r2/kmod пересобраны под релизное ядро целевая ОС 6.18.67-qnex+ #58:
    прежние .ko имели vermagic 6.1.0-59-amd64 и в ISO ядра #58 не грузились (наследие
    1.0.0–1.0.2, в тех релизах в ISO лежали integration-kmod). Порт механический, по
    образцу integration-дерева (proven в гейтах 1.0.x):
    - blkdev_get_by_dev/blkdev_put/FMODE_EXCL -> bdev_file_open_by_dev/blk_mode_t
      BLK_OPEN_*, bdev хранится как struct file (qnex.c);
    - miscdevice "qnex1" — обязательно: в ядре #58 встроен CONFIG_QNEX_UAPI с misc
      "qnex" (legacy ABI, self-test I-20), клон qnex.ko регистрирует UAPI v1 отдельной
      нодой (в госте сосуществуют /dev/qnex 10:256 и /dev/qnex1 10:259);
    - page->folio (writepages/writeback_iter, kmap_local_folio), user_namespace ->
      mnt_idmap, inode_set_{a,m,c}time_to_ts / inode_get_*_sec, mount_bdev ->
      init_fs_context/get_tree_bdev, i_size_read(bd_inode) -> bdev_nr_bytes.
    Функциональных изменений нет (диф против integration kmod пуст, кроме rename
    qnex->qnex1). Vermagic всех 5 .ko: 6.18.67-qnex+ SMP preempt_rt mod_unload.
    Дельта кода: kmod/qnex.c, kmod/squfs_vfs_ro.c, kmod/squfs_vfs_rw.c.
  - **populator: перенос host-side утилиты из integration** (KNOWHOW-IMPORT §2.2):
    squfs-populator (ADR-2026-12-18-004, host-side import дерева в SQUFS01-том через
    user-space Fs/WAL; для блочных устройств — полный rev1-формат пустого тома через
    /dev/qnex1, kvolinit обязателен). В ISO 1.0.x бинарь брался из integration —
    теперь источник в релизном клоне. Фикс латентного бага: необъявленный n_skip
    (integration-бинарь собран из более старой ревизии). Makefile: target
    build/squfs-populator + fallback линковки с versioned libgcrypt.so.20 для хостов
    без libgcrypt-dev (ai.lan). Проверено: populate дерева (2 файла/2 каталога) ->
    fs.check=0, squfs verify ok=yes (хост).
    Дельта кода: src/squfs_populator.cpp (новый), Makefile.
  - **Core SQUFS (userland): без изменений** — бинарь гейта 1.0.3 идентичен гейт-бинарю
    1.0.2 (sha256 28a58475...9b0e); unit-линия 57/57 без изменений, NASM-DIFF vectors=23034.
  - **Известное ограничение (без изменений, ADR-116):** rollback НЕ откатывает данные
    квантов — read после отката возвращает последнюю запись. By design или дефект —
    открытый вопрос за АРХИТЕКТОРОМ; поведение в 1.0.3 намеренно не менялось.
  - **Гейты релиза** (лог /tmp/squfs-rel103-gate.log, taskset NUMA1 8-15,24-31,
    RUN_TSAN=0): чистая сборка (-Werror), unit 57/57, NASM-DIFF 23034 PASS,
    kmod 5/5 .ko vermagic 6.18.67-qnex+ SMP preempt_rt mod_unload, populator host-проверка,
    crash/failnode регрессии (wal_ns_crash 48 кейсов, FAILMODEL-OK, REP-OK,
    SPLIT-BRAIN-OK — в составе 57/57), bench PASS — см. отчёт
    внутренний отчёт релизной волны 1.0.3.
  - **SBOM:** SBOM-1.0.3.md + SBOM-1.0.3.sha256 (охват = манифест 1.0.2 +
    src/squfs_populator.cpp; дельта хэшей — kmod-исходники, kmod-сборочные артефакты
    (.ko/.o/.cmd/Module.symvers — пересобраны под 6.18.67-qnex+), src/squfs_populator.cpp;
    корневой Makefile вне манифеста, как и в 1.0.2 — в манифест не входил).
  - **Наследие открытых пунктов (без изменений):** переизмерение нормы 46 МБ/с на
    выделенном контуре; флак test_bench; TSan-контур на дельте не гонялся
    (RUN_TSAN=0, прецедент 1.0.1/1.0.2); GitHub push — токен у координатора релиза (devpc000).
