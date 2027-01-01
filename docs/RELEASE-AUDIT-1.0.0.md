# RELEASE-AUDIT-1.0.0 — сводка аудита полноты релиза SQUFS

- **Дата:** 2026-12-18 · **Волна:** `squfs-autonomous-release-audit` (worktree `/home/sme/squfs-wt-rel`, база — интегрированный HEAD 98fc073, r2-r6)
- **Вердикт архитектурного комитета (2026-12-18):** codegen-СТАП gRPC (ADR-121 §c), CSI-контракт и policy-only домены не засчитываются как полная реализация обязательных функций 1.0.0.
- **Дисциплина волны:** push не выполнялся; основное рабочее дерево не тронуто; прогоны — изолированно на ai.lan (`/home/sarm/work-rel/squfs-r1r2`), чужие каталоги не затрагивались.

## 1. Таблица пунктов аудита

| # | Пункт | Статус | Evidence |
|---|-------|--------|----------|
| 1 | gRPC — реальность контракта | **CLOSED кодом** (решение по build-образу — в канон-запросе) | commit `4c4fd7c`; `src/squfs_grpc_server.{h,cpp}`, `src/squfs_grpc_main.cpp`, `src/gen/` (protoc 3.21.12 + grpc_cpp_plugin 1.51.1); `tests/test_grpc_e2e.cpp` (все 10 rpc через unix-сокет, rep-кворум 2N+1, teleport с digest-контролем, fan-in 5×, cross-check стаб↔protobuf побайтово); ADR-123 (PROPOSED); `docs/RELEASE-CANON-GAP-grpc.md` |
| 2 | CSI — рабочий плагин-контур | **CLOSED кодом** | commit п.2 (см. §3); `squfs_csi.{h,cpp}`: рабочие ControllerPublish/Unpublish (буккипинг attachment), `NodeGetVolumeStats` (usage из verify: capacity/used/available); `test_csi.cpp`: полный kubelet-цикл CreateVolume→ControllerPublish→NodeStage→NodePublish→byte-exact через таргет→Stats→NodeUnpublish→NodeUnstage→ControllerUnpublish→DeleteVolume, идемпотентность каждого шага; k8s-sidecar — следующий этап, релиз не блокирует |
| 3 | Домены — enforcement в data path | **CLOSED кодом** | commit п.3; `squfs_domguard.{h,cpp}` (DomainGuardFs поверх IExportFs; маппинг Read/Write/Manage; -EACCES; структурированный аудит графа + текстовый лог отказов); инъекция `export_fs` в `NfsdOptions`/`SmbdOptions`; `test_domguard.cpp` + E2E-фазы в `test_nfsd.cpp` (MNT3ERR_ACCES чужому домену; мост D1→D0 Read: READ byte-exact, WRITE PERM_MISSING) и `test_smbd.cpp` (STATUS_ACCESS_DENIED; аналогичный мост); заодно исправлен дефект стадии 5: `DomainId::name()` возвращал ведущий NUL |
| 4a | fail-open → метрики `squfs_failopen_*` | **CLOSED кодом** | commit п.4; `metrics_from_emergency()` в squfs_metrics; refresh на каждом `/metrics` при `attach_failopen`; E2E в `test_metrics.cpp` (up/emergency/degraded_services=2/rep_degraded) |
| 4b | Тиринг recall через таргеты | **CLOSED кодом** | commit п.4; TierExportFs (test-local IExportFs над TierPool) в `test_nfsd.cpp`/`test_smbd.cpp`: stubbed-экстент читается ошибкой через NFS/SMB, после `recall()` — byte-exact CRC-verified; базовый recall-контур `test_tier.cpp` — без изменений (был покрыт) |
| 4c | LLM-policy hooks детерминированные | **CLOSED кодом** | commit п.4; фаза в `test_llm.cpp`: три плоскости (no_engine / llm отвечает / llm down) × два прогона — аудит-трейлы побайтово идентичны; seq монотонны |
| 5 | Сводка аудита | **CLOSED** | этот документ |

## 2. Регрессионные факты гейта (run-isolated на ai.lan)

| Прогон | Состав изменений | Результат |
|--------|------------------|-----------|
| gate-1 | п.1 gRPC (реальный сервер, образ += protobuf/grpc) | **55/55 + TSan runs=10 findings=0** |
| gate-2 | п.2–п.4 (CSI, домены, fail-open-метрики, tier-recall, LLM-детерминизм) | 55/55 + 1 FAIL (test_csi: тест писал в metadata-регион по ошибочному константному offset; код продукта не затронут) → исправлено |
| gate-3 | финальный (после фикса test_csi) | **56/56 + TSan runs=10 findings=0** (финальная строка — в git-коммите и §3) |

База волны на старте: 54/54 + TSan runs=10. Итог волны: 56/56 + TSan runs=10 findings=0 (+2 новых бинарных гейта: test_grpc_e2e, test_domguard). Новые TSan-цели не добавлялись: `test_grpc_e2e` исключён осознанно (сторонний рантайм gRPC не инструментирован; та же логика, что у VM-контура ядра в ADR-117), тестовые фазы nfsd/smbd идут в существующие TSan-цели test_smbd (concurrency-фаза) — domguard/tier-фазы однопоточны по своему сценарию.

## 3. Коммиты волны (ветка squfs-autonomous-release-audit, push не выполнялся)

| Пункт | Коммит | Содержание |
|-------|--------|------------|
| п.1 | `4c4fd7c` | реальный gRPC SqufsManager + squfs-grpcd + test_grpc_e2e + src/gen + образ сборки; gate 55/55 |
| п.2 | `20b9410` | CSI publish/unpublish + NodeGetVolumeStats + E2E-цикл |
| п.3 | `20b9410` | DomainGuardFs + export_fs-инъекция + test_domguard + nfsd/smbd E2E-фазы + фикс DomainId::name() |
| п.4 | `20b9410` | squfs_failopen_* метрики + tier recall через таргеты + LLM-детерминизм |
| п.5 | `20b9410` (+документная правка хэшей) | ADR-123 + RELEASE-CANON-GAP-grpc + сводка |

## 4. Открытые вопросы к архитектурному комитету
1. **Канон-запрос gRPC** (`docs/RELEASE-CANON-GAP-grpc.md`): вариант A — ратифицировать protobuf/grpc в build-образе канона (рекомендация аналитической группы); вариант B — принять codegen-стаб как достаточный для 1.0.0 (дельта образа откатывается неразрушительно).
2. Слияние волны в r2-r6 — после полигона, вместе с stage7 (по приказу; в этой волне не выполнялось).
