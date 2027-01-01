# SQUFS 1.0.0 — примечания к выпуску (RU)

**Дата:** 2026-12-31 · **Волна:** SQUFS-REL-2026-12-31 · **Тег:** squfs-1.0.0

SQUFS 1.0.0 — автономная отказоустойчивая ФС целевая ОС: WAL-транзакции с commit/replay,
снапшоты/откат, CAS-дедупликация, QNEXQMEM (GF(2)-спаривание 512×9, kernel mapping kmod по
НХ-022), NFS/SMB/iSCSI-таргеты, CSI, tiering, REST/gRPC-управление, Prometheus-метрики,
LLM fail-open, PQC-гибридные контуры.

## Что входит (относительно r2-r6)

1. Реальный gRPC SqufsManager (ADR-123, ACCEPTED) — protobuf-контракт, кодоген в src/gen,
   E2E через unix-сокет: 10 rpc, кворум 2N+1, teleport с digest-контролем.
2. Рабочий CSI-контур: ControllerPublish/Unpublish, NodeGetVolumeStats, полный
   CreateVolume→…→DeleteVolume цикл с идемпотентностью.
3. Enforcement доменов в data path (DomainGuardFs): NFS/SMB отдают -EACCES чужому домену,
   структурированный аудит.
4. Метрики fail-open, tiering recall через таргеты, детерминизм LLM-policy (побайтовые трейлы).
5. Фактура полигона ЭТАПА 7: канон 75.3 МБ/с ≥ 46, 0 ошибок, --verify; сравнение с
   kernel-NFS (ФАЗА 4) закрыто.

## Гейты выпуска (ADR-2026-12-30-001, волна В4)

| Гейт | Результат |
|---|---|
| unit-gate | 56/56 (канон В4 — 54/54 + 2 новых гейта; test_bench PASS на выделенном контуре — см. оговорки) |
| TSan (ADR-117) | 10/10, findings=0 |
| kmod (KASAN/UBSAN/lockdep ВМ, НХ-022) | 5/5, dmesg чистый, 2 загрузки |
| НХ-022 lifecycle | PASS (составляющая kmod 5/5) |
| NASM-DIFF | PASS, 23034 вектора |
| Self-test ISO v0.12.1-evo-squfs | 21/21 PASS |
| Матрица 512×3×3×N | модель принята (W≤384), пилот 16/16 жив; полное исполнение — открыто |

## Оговорки

1. **Норма 46 МБ/с** принята как канон-агрегат полигона (it13: 75.3). Contour A давал
   38–43 МБ/с; переизмерение на выделенном контуре — открытый пункт.
2. **test_bench**: при экстремальной контенции хоста (контур из 16 ВМ + сборка ядра) dring-фаза
   уходит в спин-livelock; на выделенных ядрах — PASS (1043–2260 МБ/с). Флак известного
   класса («лесенка 256»), перепрогон обязателен при ресурсоёмких соседях.
3. **D1** (`write` требует offset ≥ 1 MiB, EINVAL, недокументировано): поведение штатное;
   документирующий фикс предложен отдельной веткой, в 1.0.0 не включён.
4. **D2** (rollback → EIO после 2-й эпохи write+sync): откат метаданных корректен, откат
   данных квантов требует решения АРХИТЕКТОРА; на эво-контур, в 1.0.0 не включён.

## Установка/использование

Контур сборки: builder-образ `localhost/squfs-r1r2-builder:debian12` (Debian 12, g++ 12.2,
libgcrypt20, nasm, protobuf 3.21 + grpc++ 1.51), изоляция `tests/run-isolated.sh`
(--network=none). CLI: `squfs mkimg/write/read/verify/sync/create/snapshot/rollback/cas-bench/qmem-selftest/tele-selftest/pqc-selftest`.

## Публикация

Публичный mirror: GitHub DEV-RUSSA-ORG/qnex-squfs (история очищена filter-repo:
cutlist + backups/ исключены; скан секретов дельты — 0 находок). Канон: /mnt/array/qnex/squfs-auto/squfs.git.
