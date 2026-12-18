# ADR-121 — Экосистема ЭТАПА 5: домены D0–D7, REST, gRPC-контракт, метрики, CSI, LLM-политики, fail-open

- **Дата:** 2026-12-18 · **Статус:** ACCEPTED
- **Нормативная база:** канон доменов Роя D0–D7 (`/swarm/const/domains-hosts.md`, в рамках squfs — доменный граф доступа к данным), ADR-117 (TSan-контур), ADR-116 (снапшоты), ADR-120 (rep/эпохи), ADR-113 (CAS), ADR-119 (SMB-Front-End как образец in-tree сервера)

## 1. Контекст
ЭТАП 5 программы автономной разработки SQUFS: экосистема вокруг ядра хранения. База — интегрированный HEAD b46be6f (r2-r6, регрессия 44/44 + TSan runs=7 findings=0). Зона: новые файлы `src/squfs_{domains,rest,grpc_stub,metrics,csi,llm}.cpp` + `include/` + `tests/`; `kmod/` и горячие пути CAS/WAL не тронуты; Makefile — только добавление целей. Семь подзадач одной волной: (a) доменный граф D0–D7; (b) REST API; (c) gRPC-интерфейс; (d) Prometheus-метрики; (e) CSI/Cinder-адаптер; (f) LLM-адаптация; (f2) fail-open recovery.

Инфраструктурное ограничение, определившее форму (c) и (e): контейнер сборки `localhost/squfs-r1r2-builder:debian12` (Debian 12, g++ 12, libgcrypt 1.10) не содержит protobuf/grpc/CSI-зависимостей и не имеет сети для их установки (`--network=none`). Поэтому для gRPC фиксируется IDL + codegen-стаб, для CSI — IDL-структуры руками; оба — заменяемые без изменения контракта.

## 2. Решения

### 2.1 squfs_domains — доменный граф D0–D7 (a)
- Ровно восемь доменов `D0..D7`; том имеет ровно одного владельца; владелец суверенен (Read/Write/Manage без записей ACL).
- Иностранный доступ — только по явному пути: прямая volume-ACL (на домен, маска прав) **или** явный мост `from→to` с маской прав. Мост односторонний, однохоповый, немаршрутизуемый (транзитивность запрещена: A→B и B→C не дают A→C), минимально-привилегированный (мост не расширяет права; нет записи и нет моста → `-NO_BRIDGE`).
- ACL экстент-диапазонов уточняет уже предоставленный доступ: при наличии хоть одной extent-записи для (том, домен) весь доступ гостя ограничен покрытием диапазонов (`-RANGE_MISMATCH`); запись на владельца не действует (суверенность).
- Каждый отказ аудируется: `{actor, volume, extent, count, perm, reason, seq}` с монотонным ординалом; причины `NO_DOMAIN/NO_VOLUME/NO_BRIDGE/PERM_MISSING/RANGE_MISMATCH`. `to_json()` — детерминированный дамп для ревью политики. Граф — policy-only, байты образов не трогает (шов enforcement — этап 6).

### 2.2 squfs_rest — REST gateway (b)
- HTTP/JSON поверх CLI-семантики `squfs` (mkimg/namespace/write/read/verify/probe/snapshot/teleport/rep). Ресурсы: `/v1/volumes` (+`/{name}` verify, `/namespace` create/mkdir/link/unlink/rename/truncate/ls/stat/map, `/raw` write/read 8/64 КиБ), `/v1/snapshots` (list/create/rm/rollback), `/v1/probe`, `/v1/teleport` (export/import), `/v1/rep` (configure/join/leave/validate/epoch_*).
- Встроенный мини-сервер без внешних зависимостей: POSIX-сокеты, ручной HTTP/1.1 (request line, заголовки, Content-Length, лимиты 64 КиБ/16 МиБ, `Connection: close`), минимальный JSON-парсер; thread-per-connection с пер-volume мьютексами; `RestServer::handle()` — единая точка диспетчеризации (тестируемо без сокетов).
- Семантика снапшотов — ADR-116 (метаданные; raw-write вне журнала и не откатывается). Телепортация — SQMTEL01 поверх CAS с self-contained bundle (манифест + не-stub CAS-пейлоады base64; импорт пересобирает CAS и сверяет дайджесты). Ошибки errno→HTTP: EINVAL 400, ENOENT 404, EEXIST/EADDRINUSE/ESTALE/EBUSY 409, EPERM/EROFS 403, ENOSPC 507.
- Демон `squfs-rest` (`--root --port`). TSan-цель (фактически многопоточный): найдена и исправлена гонка `running_`/listen-fd (атомарный флаг, закрытие сокета после join accept-потока).

### 2.3 gRPC-контракт — IDL + codegen-стаб (c)
- `idl/squfs.proto` (proto3, `squfs.v1/SqufsManager`, 10 rpc: MkVolume/VerifyVolume/ListSnapshots/CreateSnapshot/DeleteSnapshot/RollbackSnapshot/Probe/TeleportExport/TeleportImport/RepStatus) — канонический кросс-процессный контракт.
- protobuf/grpc в контейнере отсутствуют → checked-in codegen-стаб (`squfs_grpc_stub`): message-структуры 1:1, `SqufsManagerService` (дефолт UNIMPLEMENTED), `SqufsManagerClient` (транспортный шов), wire-кодек — proto3-совместимое подмножество (varint, length-delimited, embedded messages), поэтому байты стаба совместимы с protobuf для этих типов. Замена на protoc-генерацию — без изменения IDL; тест шпилит форму контракта (10 rpc/16 сообщений), golden wire-вектор, round-trip, dispatch.
- Клиент без транспорта деградирует в UNIMPLEMENTED (контракт gRPC для отсутствующего rpc).

### 2.4 squfs_metrics — Prometheus-метрики (d)
- Плоский (label-free, канонические имена) реестр counters/gauges/fixed-bucket histograms; `scrape()` байт-детерминирован (имена по алфавиту, фиксированные границы 1..1000 мс) — тест сверяет exposition побайтово.
- REST-интеграция: `GET /metrics` ( exposition `text/plain; version=0.0.4`) при `attach_metrics`; каждый запрос пишет `squfs_rest_ops_total`, per-route `squfs_rest_ops_<route>_total`, `squfs_rest_errors_total`, latency-histogram. Гейджи: `squfs_volumes_total`, `squfs_snapshots_<vol>_total`, rep members/quorum/membership_epoch/term/counter.
- Фиды: `metrics_from_cas_store` (dedup ratio %, stored bytes, entries, zero-elided, gc phase; gc cycles — дельта с прошлого отчёта), `metrics_from_tier_pool` (hot/warm/cold/stub extents). Реестр — mutex-guarded, test_metrics — TSan-цель.

### 2.5 squfs_csi — CSI-адаптер (e)
- CSI v1-формы контракт, IDL-структуры руками (без внешних CSI-библиотек): Identity {GetPluginInfo, GetPluginCapabilities, Probe}, Controller {CreateVolume, DeleteVolume, CreateSnapshot, DeleteSnapshot, ListVolumes, ValidateVolumeCapabilities, ControllerGetCapabilities}, Node {NodeStageVolume, NodeUnstageVolume, NodePublishVolume, NodeUnpublishVolume, NodeGetInfo, NodeGetCapabilities}. ControllerPublish/Unpublish — явные UNIMPLEMENTED-стабы (файловые таргеты паблишатся на ноде).
- Тома — SQUFS01-образы под root адаптера; capacity кратна 1 МиБ, минимум 2 МиБ; CSI-идемпотентность (create с тем же capacity → тот же том; delete отсутствующего → OK); канонические коды (InvalidArgument/NotFound/AlreadyExists/OutOfRange/FailedPrecondition/Unavailable/Unimplemented/Internal).
- Файловый таргет: publish = symlink `<target_path> → <image>` после обязательного stage; через опубликованный таргет читается живой SQUFS01-magic (тест сверяет); unpublish/unstage — точные обратные операции; delete со staged/published → FailedPrecondition.

### 2.6 squfs_llm — LLM-политики + fail-open (f, f2)
- `PolicyRouter` с плигаемым `LlmEngine` (classify/decide_tier/detect_anomaly). Fail-open контракт: нет движка, ошибка (-EIO), таймаут (-ETIMEDOUT) или сервис llm down → детерминированный `StaticPolicy` + `degraded=true` с причиной (`no_engine|llm_error|llm_timeout|llm_down`); аудит решений с монотонным seq. Доступ к данным LLM-ом не блокируется никогда.
- `EmergencyMode`: доска сервисов llm/kms/gpu (mutex-guarded), `probe_json()` — фрагмент `squfs-failopen/1` с per-service состояниями, списком `degraded`, флагами подсистем (`cas/decompression/policy/rep`) и маркером разрешения (`kms|offline-key-cache|fail-closed`). REST `/v1/probe` компонует фрагмент через `attach_failopen`.
- KMS-линия: `seal_xor`/unseal-демо; KMS down → offline key cache (degraded-восстановление, данные доступны); без кэша → `-EKEYREJECTED` (fail-closed для запечатанных данных — явно и честно). GPU down → маркер `decompression: degraded` (CPU-fallback, реконструкция доступна). Rep-lane — вызывающим флагом (кворум-вью этапа 4 компонуется сюда).
- E2E-доказательство: при llm/kms/gpu всех down REST отдаёт byte-exact чтение данных, а /v1/probe несёт `emergency_mode: true` и маркеры.

## 3. Золотые векторы и детерминизм
- gRPC-стаб: golden wire-вектор `MkVolumeRequest{a,300}` = `0A 01 61 10 AC 02`; дефолтные поля не сериализуются (proto3); негативы декодера (field 0, обрыв length-delimited).
- Метрики: побайтовая сверка scrape за фиксированную последовательность операций (counter/gauge/histogram с фиксированными границами).
- Домены/CSI/LLM: детерминированные reason/status строки; audit-seq монотонны; сортировки map-порядком. Регрессия: 34 базовых бинарных + 11 CLI + 6 новых бинарных гейтов (dom/rest/grpc/metrics/csi/llm) = 51; TSan runs=9 (добавлены test_rest, test_metrics).

## 4. Последствия
- Экосистемный контур (домены/API/метрики/CSI/политики) воспроизводим в user-space без ядра; enforcement доменного графа в горячих путях — этап 6.
- gRPC: появление protoc-генератора — замена стаба по IDL без правки контракта; транспортный шов (`GrpcTransport`) — точка подключения unix-socket/TCP-канала.
- CSI: плагин готов к оборачиванию в real CSI sidecar (grpc-контракт уже есть); файловые таргеты — основа для loop/nbd в полевом контуре.
- Fail-open: emergency-маркеры должны попадать во внешний наблюдатель (Prometheus/алертинг) — следующая итерация: экспорт `squfs_failopen_*` gauge в squfs_metrics.
