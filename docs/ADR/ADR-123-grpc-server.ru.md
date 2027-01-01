# ADR-123 — Реальный gRPC-сервер SqufsManager (замена codegen-стаба; изменение образа сборки)

- **Дата:** 2026-12-18 · **Статус:** ACCEPTED (архитектурный комитет, 19.12.2026 — gRPC A/B=Да; интеграция в stage7: merge 1c2b1c5; unit-gate 44/44; см. `docs/RELEASE-CANON-GAP-grpc.md`)
- **Нормативная база:** ADR-121 (§2.3 gRPC-контракт, §4 последствия), idl/squfs.proto (канон, не меняется), ADR-117 (TSan-контур)

## 1. Контекст
ADR-121 зафиксировал gRPC-контракт как IDL + checked-in codegen-стаб, поскольку образ сборки `localhost/squfs-r1r2-builder:debian12` не содержал protobuf/grpc и собирался с `--network=none`. Вердикт архитектурного комитета (2026-12-18) по аудиту релиза 1.0.0: codegen-СТАБ не засчитывается как полная реализация обязательной функции — нужен либо рабочий сервер с E2E-тестами, либо зафиксированный канон-запрос.

Проверка фактуры на ai.lan: репозиторий Debian 12 (bookworm) содержит `protobuf-compiler 3.21.12`, `libprotobuf-dev`, `libgrpc++-dev 1.51.1`, `protobuf-compiler-grpc` (grpc_cpp_plugin); контейнер сборки с сетью устанавливает их штатно. Прототип генерации по `idl/squfs.proto` выполнен успешно (GEN-OK).

## 2. Решение
1. **Реальный сервер.** Новый модуль `squfs_grpc_server.{h,cpp}`: сервис `squfs::v1::SqufsManager` (кодоген protoc/grpc_cpp из неизменённого IDL), обработчики всех 10 rpc поверх реальных операций (Image::create, verify_image_ro, Fs/Wal-снапшоты, probe_json, mtele export/import с CAS-бандлом, RepGroup). Демон `squfs-grpcd` (`--root`, `--listen unix:<path>|host:port`, `--rep-n N`). Транспорт — unix-сокет или TCP, HTTP/2 и HPACK — внутри gRPC runtime.
2. **Кодоген зафиксирован в дереве** (`src/gen/squfs.{pb,grpc.pb}.{h,cc}`), протокол воспроизводим: `make grpcgen` в образе с тулчейном. Гейт собирается с `--network=none` из checked-in кодогена, protoc на гейте не нужен.
3. **Стаб сохранён** как контрактный штифт (форма IDL, wire-кодек, golden-векторы). Новый тест `test_grpc_e2e` дополнительно связывает стаб и реальный protobuf побайтово: golden `MkVolumeRequest{a,300}` = `0A 01 61 10 AC 02` сверен с `SerializeToString`, round-trip обеими сторонами.
4. **E2E через сокет** (`test_grpc_e2e`): все 10 rpc (MkVolume/Verify/Probe/снапшоты/Teleport export→import с контролем digest/отказом от подмены/RepStatus с кворумом 2N+1, fan-in 5 потоков.
5. **Образ сборки канона** (`tests/Containerfile`): добавлены `protobuf-compiler libprotobuf-dev libgrpc++-dev protobuf-compiler-grpc pkg-config`. Это единственное изменение инфраструктурного ограничения ADR-121 — предмет ратификации (RELEASE-CANON-GAP-grpc.md).

## 3. Последствия
- gRPC-функция обязательного набора закрыта кодом с E2E-доказательством; при ратификации образа ADR-121 §2.3 дополняется ссылкой на ADR-123; при отклонении — возврат к стабу + wire-golden (тесты стаба сохраняются и зелёны в обоих вариантах).
- gRPC-цели не входят в TSan-контур: рантайм gRPC сторонний и не инструментирован (та же логика, что у VM-контура ядра в ADR-117).
- Факт гейта на момент волны: 56/56 + TSan runs=10 findings=0 (см. RELEASE-AUDIT-1.0.0.md).
