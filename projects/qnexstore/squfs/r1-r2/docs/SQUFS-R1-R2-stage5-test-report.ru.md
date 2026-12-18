# SQUFS — ЭТАП 5 (экосистема): отчёт о тестировании волны squfs-autonomous-stage5

- **Дата:** 2026-12-18 · **Контур:** ai.lan, `~/work/squfs-wt-stage5`, `tests/run-isolated.sh` (чистая сборка в `localhost/squfs-r1r2-builder:debian12`, `--network=none`, kmod-сборка без загрузки, полная регрессия + TSan)
- **Сводка:** 51/51 PASS (34 базовых бинарных + 11 CLI + 6 новых бинарных), TSan runs=9 findings=0.

## Гейты волны (новые)

| Тест | Покрытие | Результат |
|---|---|---|
| test_domains | изоляция владельца/чужих доменов, ACL read-only refine, односторонность и немаршрутизируемость мостов, extent-range покрытие и per-permission уточнение, revoke, аудит (монотонные seq), детерминированный to_json | PASS |
| test_rest | E2E: mkimg 201/409/400 → publish (create/truncate/raw-write, read-back byte-exact) → snapshot create/dup/list/rollback/rm (метаданные, ADR-116) → probe image/system → teleport export/import (digest match, byte-exact) → rep configure/join×5/validate/epochs (t0:c1→t0:c2→t1:c0, adopt, -ESTALE) → fan-in 8×25 конкурентных запросов | PASS |
| test_grpc_stub | контракт vs IDL (10 rpc/16 сообщений), wire round-trip всех типов, canonical re-encode, golden-вектор `0A 01 61 10 AC 02`, негативы декодера, dispatch (UNIMPLEMENTED/unknown/bad wire), клиент через loopback-транспорт, null-транспорт → UNIMPLEMENTED | PASS |
| test_metrics | побайтовая сверка scrape (counter/gauge/histogram, фиксированные бакеты 1..1000), валидация имён и type clash, CAS dedup 50%/zero-elide/GC-cycle, tier hot=1/warm=2/stub=1, /metrics E2E (ops/errors/per-route/latency count после 8 запросов), scrape сам метерится, fan-in 4×25 | PASS |
| test_csi | Identity (info/caps/probe, bad root Unavailable), CreateVolume (round/idempotent/AlreadyExists/Invalid/OutOfRange), ListVolumes + max_entries, ValidateVolumeCapabilities, publish-стаб UNIMPLEMENTED, Stage→Publish (magic SQUFS01 через файл-таргет), idempotency/occupied/readonly, Unpublish/Unstage, DeleteVolume guards, snapshots, NodeGetInfo/Caps | PASS |
| test_llm | StaticPolicy правила, fail-open (no_engine/llm_error/llm_timeout/llm_down) с аудитом, heal восстанавливает LLM, EmergencyMode маркеры/тогг/rep-lane, KMS offline-key (degraded-recovery) и fail-closed (-EKEYREJECTED), gpu/llm подсистемные маркеры, REST: при llm+kms+gpu down данные читаются byte-exact, /v1/probe несёт emergency_mode+degraded | PASS |

## TSan-контур (ADR-117), runs=9 findings=0

test_cas_hardening · test_iscsi_target · test_snap_gc · test_smbd · test_rep_fencing · test_pqc · test_split_brain · **test_rest** (новый, гонка running_/listen-fd найдена и исправлена) · **test_metrics** (новый).

## Регрессионные ворота

- Базовый контур r2-r6: 44/44 не пострадал (базовый гейт @ b46be6f подтверждён перед волной: PASS=44 FAIL=0, TSan runs=7 findings=0).
- Волна: PASS=45 (a) → 46 (b) → 48 (c+d) → 50 (e+f).

## Детерминизм

- gRPC: golden wire-вектор и отсутствие сериализации дефолтных полей (proto3).
- Метрики: scrape байт-в-байт за фиксированную последовательность операций; latency sum/buckets присутствуют, count — точный.
- Домены/CSI/LLM: reason/status строки канонические; audit/seq монотонны; JSON-ключи в map-порядке.
