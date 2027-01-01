# SQUFS — ЭТАП 5 (экосистема): отчёт волны squfs-autonomous-stage5

- **Дата:** 2026-12-18 · **Ветка:** `squfs-autonomous-stage5` (база b46be6f, r2-r6)
- **Задача:** доменный граф D0–D7; REST API; gRPC-контракт; Prometheus-метрики; CSI-адаптер; LLM-политики; fail-open recovery.
- **ADR:** `docs/ADR/ADR-121-stage5-ecosystem.{ru,en}.md`
- **Test-report:** `docs/SQUFS-R1-R2-stage5-test-report.ru.md`

## Состав волны (коммиты, база b46be6f → HEAD)

| Коммит | Содержание |
|---|---|
| f6b66fb | a: squfs_domains — домены D0–D7: владелец суверенен, ACL томов и экстент-диапазонов, явные односторонние немаршрутизуемые мосты, аудит отказов; test_domains |
| a063e2e | b: squfs_rest — HTTP/JSON поверх CLI-семантики, /v1/{volumes,snapshots,probe,teleport,rep}, встроенный многопоточный мини-сервер (sockets + ручной HTTP/JSON), демон squfs-rest; test_rest E2E + TSan |
| 38bb585 | c: gRPC-контракт — idl/squfs.proto (squfs.v1/SqufsManager, 10 rpc) + codegen-стаб с proto3-совместимым wire-кодеком (protobuf в контейнере нет); test_grpc_stub |
| be05af7 | d: squfs_metrics — плоский Prometheus-реестр, /metrics на шлюзе, фиды CAS/tier; test_metrics (byte-exact scrape) + TSan |
| 7d979f1 | e: squfs_csi — CSI v1-контракт руками (Identity/Controller/Node) поверх squfs-образов через файловые таргеты; test_csi |
| 7cca3e8 | f: squfs_llm — PolicyRouter (classify/tier/anomaly) с fail-open деградацией, EmergencyMode (llm/kms/gpu), offline-key KMS-линия, маркеры degraded в /v1/probe; test_llm; TSan-контур 7→9 целей |
| HEAD | ADR-121 (ru/en) + отчёты волны (этот файл + test-report) |

## Результаты (ai.lan, work/squfs-wt-stage5, run-isolated.sh)

| Гейт | Коммит | Регрессия | TSan |
|---|---|---|---|
| база | b46be6f | PASS=44 FAIL=0 | runs=7 findings=0 |
| (a) | f6b66fb | PASS=45 FAIL=0 | runs=7 findings=0 |
| (b) | a063e2e | PASS=46 FAIL=0 | runs=7 findings=0 |
| (c+d) | be05af7 | PASS=48 FAIL=0 | runs=7 findings=0 |
| (e+f) | 7cca3e8 | PASS=50 FAIL=0 | runs=9 findings=0 |
| финал | HEAD 37cdfd7 | PASS=50 FAIL=0 | runs=9 findings=0 |

Волна добавила 6 бинарных гейтов (test_domains/rest/grpc_stub/metrics/csi/llm); базовый контур r2-r6 не пострадал; TSan-контур расширен до 9 целей (test_rest, test_metrics — фактически многопоточные).

## Что построено
1. **Домены D0–D7**: изоляция владельца, явные ACL/мосты (односторонние, минимально-привилегированные, немаршрутизуемые), extent-range уточнение, аудит каждого отказа с reason-кодом.
2. **REST**: полный CLI-контур через HTTP (mkimg→publish→snapshot→probe→teleport→rep), errno→HTTP маппинг, E2E byte-exact, TSan чист.
3. **gRPC**: IDL + стаб, wire-совместим с proto3-подмножеством, контракт зашпилен тестом (форма, golden-вектор, round-trip).
4. **Метрики**: детерминированный scrape (побайтовая сверка), /metrics E2E, CAS dedup ratio/GC и tier-распределение.
5. **CSI**: полный lifecycle, файловый таргет отдаёт живой SQUFS01-magic, CSI-идемпотентность и канонические коды.
6. **LLM + fail-open**: статический fallback с маркерами degraded, emergency-маркеры в probe, KMS offline-key восстановление; при полном отказе llm/kms/gpu данные читаются byte-exact.

## Зоны и границы
- `kmod/` не тронут; горячие пути CAS/WAL не тронуты; Makefile/run-*.sh — только добавления; основная линия и ветка r2-r6 не тронуты; push не выполнялся.

## Замечания для интеграции
- gRPC-стаб заменяется protoc-генерацией по IDL без смены контракта; транспортный шов — `GrpcTransport`.
- CSI готов к обёртке в real sidecar (gRPC-контракт существует); файловые таргеты — база для loop/nbd.
- Доменный граф — policy-only; enforcement в data path — этап 6.
- Следующая итерация: экспорт `squfs_failopen_*` в squfs_metrics для внешнего наблюдателя.
- ai.lan: рабочий каталог `~/work/squfs-wt-stage5` оставлен для проверки; `~/work/s5dev` — быстрый контур итераций; зачистка — вне критичного.
