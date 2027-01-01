# CHANGELOG SQUFS 1.0.2

- **Дата релиза:** 2027-01-01
- **База:** squfs-1.0.1 (тег squfs-1.0.1 -> 80a2ed6) — патч-релиз по карточке EVO-TASK-D2-ROOTCAUSE
- **Волна:** REL-1.0.2-2027-01-01 (КУЗНЕЦ, devpc000; нагрузка ai.lan)
- **Состав 1.0.2:**
  - **D2-фикс (EVO-TASK-D2-ROOTCAUSE, major, regression):** `squfs write` журналирует
    data-кванты через WalEngine напрямую и не отмечает data-экстенты в битмапе Fs.
    `Fs::snapshot_create` искал contiguous run под payload снапшота только по bm_
    и размещал манифест (QNXSNP01) на живом data-экстенте с пользовательскими
    данными; вторая эпоха write+sync перезаписывала манифест, и после remount
    ВСЕ snapshot-операции (включая list) падали с -EIO. Воспроизведение
    детерминировано: 5/5 на эталонном бинаре 1.0.1 (2adf3074...).
    - Фикс (формат на диске НЕ меняется): сканер WAL в `WalEngine::replay`
      фиксирует множество экстентов с WAL_TYPE_DATA-записями в любом состоянии
      (PREPARED/COMMITTED/APPLIED, консервативно); `Fs::mount` после `load_meta()`
      помечает их `bm_.set()` (replay идёт до load_meta, bm_ доступен после него —
      маркировка строго после обоих шагов). Run search снапшота больше никогда не
      выбирает живой data-экстент. Маркировка сессионная (`Bitmap::set` без dirty):
      инвариант восстанавливается replay на каждом mount, освобождённые snapshot
      payload-run-ы остаются реклаймибельными.
    - Дельта кода: include/squfs_wal.h, src/squfs_wal.cpp, src/squfs_fs.cpp,
      include/squfs_bitmap.h, src/squfs_bitmap.cpp (+ регрессионный тест
      tests/test_snap_data_extent.cpp, Makefile, tests/run-tests.sh — вне манифеста SBOM).
    - Регрессия закрыта: CLI-цепочка воспроизведения 5/5 (-EIO) -> 0/5 (бинарь
      1.0.2 28a58475...); unit-линия 57/57 (включая новый test_snap_data_extent).
- **Известное ограничение (без изменений, ADR-116):** rollback НЕ откатывает данные
  квантов — read после отката возвращает последнюю запись. By design или дефект —
  открытый вопрос за АРХИТЕКТОРОМ; поведение в 1.0.2 намеренно не менялось.
- **Гейты патч-релиза:** чистая сборка, unit 57/57, NASM-DIFF, регрессия 5/5 -> 0/5,
  идемпотентность rollback, qmem/pqc selftest, crash/failnode регрессии, bench —
  см. отчёт /swarm/queue/reports/release-1.0.2-2027-01-01.md (лог /tmp/squfs-rel102-gate.log).
- **SBOM:** SBOM-1.0.2.md + SBOM-1.0.2.sha256 (тот же охват исходников, что 1.0.1;
  версия продукта 1.0.2, тег squfs-1.0.2).
- **Наследие открытых пунктов (без изменений):** переизмерение нормы 46 МБ/с
  на выделенном контуре; флак test_bench; kmod-версия в ISO (integration vs
  релизные kmod squfs-rel); TSan-контур на дельте не гонялся (RUN_TSAN=0, прецедент
  1.0.1); GitHub push — токен у ШТУРМАНА (devpc000).
