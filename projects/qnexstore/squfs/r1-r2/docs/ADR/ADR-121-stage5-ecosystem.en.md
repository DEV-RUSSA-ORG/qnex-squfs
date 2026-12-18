# ADR-121 — Stage 5 Ecosystem: Domains D0–D7, REST, gRPC Contract, Metrics, CSI, LLM Policies, Fail-Open

- **Date:** 2026-12-18 · **Status:** ACCEPTED
- **Normative base:** Roy domain canon D0–D7 (`/swarm/const/domains-hosts.md`; within squfs — the data-access domain graph), ADR-117 (TSan contour), ADR-116 (snapshots), ADR-120 (rep/epochs), ADR-113 (CAS), ADR-119 (SMB Front-End as the in-tree server template)

## 1. Context
Stage 5 of the SQUFS autonomous development program: the ecosystem around the storage core. Base — integrated HEAD b46be6f (r2-r6, regression 44/44 + TSan runs=7 findings=0). Zone: new files `src/squfs_{domains,rest,grpc_stub,metrics,csi,llm}.cpp` + `include/` + `tests/`; `kmod/` and the hot CAS/WAL paths untouched; Makefile gains targets only. Seven subtasks in one wave: (a) D0–D7 domain graph; (b) REST API; (c) gRPC interface; (d) Prometheus metrics; (e) CSI/Cinder adapter; (f) LLM adaptation; (f2) fail-open recovery.

Infrastructure constraint that shaped (c) and (e): the build container `localhost/squfs-r1r2-builder:debian12` (Debian 12, g++ 12, libgcrypt 1.10) carries no protobuf/grpc/CSI dependencies and has no network to add them (`--network=none`). Hence an IDL + codegen stub for gRPC and hand-rolled IDL structures for CSI; both are replaceable without changing the contract.

## 2. Decisions

### 2.1 squfs_domains — D0–D7 domain graph (a)
- Exactly eight domains `D0..D7`; a volume has exactly one owner; the owner is sovereign (Read/Write/Manage without ACL records).
- Foreign access only via an explicit path: a direct volume ACL (per-domain permission mask) **or** an explicit `from→to` bridge carrying a mask. Bridges are one-way, one-hop, non-transitive (A→B and B→C grant no A→C) and least-privilege (a bridge never widens permissions; no record and no bridge → `-NO_BRIDGE`).
- Extent-range ACLs refine already-granted access: with any extent record for (volume, domain) the guest's access is range-bound (`-RANGE_MISMATCH`); records do not bind the owner.
- Every denial is audited: `{actor, volume, extent, count, perm, reason, seq}` with a monotonic ordinal; reasons `NO_DOMAIN/NO_VOLUME/NO_BRIDGE/PERM_MISSING/RANGE_MISMATCH`. `to_json()` is a deterministic dump for policy review. The graph is policy-only (bytes untouched; enforcement seam is stage 6).

### 2.2 squfs_rest — REST gateway (b)
- HTTP/JSON over `squfs` CLI semantics (mkimg/namespace/write/read/verify/probe/snapshot/teleport/rep). Resources: `/v1/volumes` (+`/{name}` verify, `/namespace` create/mkdir/link/unlink/rename/truncate/ls/stat/map, `/raw` 8/64-Ki-B write/read), `/v1/snapshots` (list/create/rm/rollback), `/v1/probe`, `/v1/teleport` (export/import), `/v1/rep` (configure/join/leave/validate/epoch_*).
- Embedded mini-server, no external dependencies: POSIX sockets, hand-rolled HTTP/1.1 (request line, headers, Content-Length, 64-KiB/16-Mi-B limits, `Connection: close`), minimal JSON parser; thread-per-connection with per-volume mutexes; `RestServer::handle()` is the single dispatch entry (testable without sockets).
- Snapshot semantics follow ADR-116 (metadata points; raw writes are out-of-band and never roll back). Teleportation is SQMTEL01 over CAS with a self-contained bundle (manifest + non-stub CAS payloads base64; import rebuilds CAS and verifies digests). errno→HTTP mapping: EINVAL 400, ENOENT 404, EEXIST/EADDRINUSE/ESTALE/EBUSY 409, EPERM/EROFS 403, ENOSPC 507.
- `squfs-rest` daemon (`--root --port`). TSan target (factually multithreaded): a `running_`/listen-fd race was found and fixed (atomic flag; socket closed only after the accept thread joins).

### 2.3 gRPC contract — IDL + codegen stub (c)
- `idl/squfs.proto` (proto3, `squfs.v1/SqufsManager`, 10 rpcs: MkVolume/VerifyVolume/ListSnapshots/CreateSnapshot/DeleteSnapshot/RollbackSnapshot/Probe/TeleportExport/TeleportImport/RepStatus) is the canonical cross-process contract.
- No protobuf/grpc in the container → checked-in codegen stub (`squfs_grpc_stub`): message structs 1:1, `SqufsManagerService` (UNIMPLEMENTED by default), `SqufsManagerClient` (transport seam), and a proto3-compatible wire codec (varint, length-delimited, embedded messages), so stub bytes are protobuf-compatible for these types. protoc-generated code replaces the stub without IDL changes; tests pin the contract shape (10 rpcs/16 messages), a golden wire vector, round-trips and dispatch.
- A client without a transport degrades to UNIMPLEMENTED (the gRPC contract for a missing rpc).

### 2.4 squfs_metrics — Prometheus metrics (d)
- Flat (label-free, canonical names) registry of counters/gauges/fixed-bucket histograms; `scrape()` is byte-deterministic (alphabetical names, fixed 1..1000 ms buckets) — the test compares the exposition byte-for-byte.
- REST integration: `GET /metrics` (`text/plain; version=0.0.4`) when `attach_metrics` is set; every request records `squfs_rest_ops_total`, per-route `squfs_rest_ops_<route>_total`, `squfs_rest_errors_total`, and the latency histogram. Gauges: `squfs_volumes_total`, `squfs_snapshots_<vol>_total`, rep members/quorum/membership_epoch/term/counter.
- Feeds: `metrics_from_cas_store` (dedup ratio %, stored bytes, entries, zero-elided, gc phase; gc cycles reported as a delta), `metrics_from_tier_pool` (hot/warm/cold/stub extents). The registry is mutex-guarded; test_metrics is a TSan target.

### 2.5 squfs_csi — CSI adapter (e)
- A CSI v1-shaped contract with hand-rolled IDL structures (no external CSI libraries): Identity {GetPluginInfo, GetPluginCapabilities, Probe}, Controller {CreateVolume, DeleteVolume, CreateSnapshot, DeleteSnapshot, ListVolumes, ValidateVolumeCapabilities, ControllerGetCapabilities}, Node {NodeStageVolume, NodeUnstageVolume, NodePublishVolume, NodeUnpublishVolume, NodeGetInfo, NodeGetCapabilities}. ControllerPublish/Unpublish remain explicit UNIMPLEMENTED stubs (file targets publish on the node).
- Volumes are SQUFS01 images under the adapter root; capacity is 1-Mi-B aligned with a 2-Mi-B floor; CSI idempotency (same-capacity create returns the same volume; deleting a missing volume is OK); canonical codes (InvalidArgument/NotFound/AlreadyExists/OutOfRange/FailedPrecondition/Unavailable/Unimplemented/Internal).
- File target: publish = symlink `<target_path> → <image>` after a mandatory stage; the published target exposes the live SQUFS01 magic (asserted in tests); unpublish/unstage are exact inverses; delete with staged/published paths → FailedPrecondition.

### 2.6 squfs_llm — LLM policies + fail-open (f, f2)
- `PolicyRouter` with a pluggable `LlmEngine` (classify/decide_tier/detect_anomaly). Fail-open contract: no engine, engine error (-EIO), timeout (-ETIMEDOUT) or the llm service down → deterministic `StaticPolicy` + `degraded=true` with a reason (`no_engine|llm_error|llm_timeout|llm_down`); decisions are audited with a monotonic seq. Data access is never gated on the LLM.
- `EmergencyMode`: the llm/kms/gpu service board (mutex-guarded); `probe_json()` emits a `squfs-failopen/1` fragment with per-service states, the `degraded` list, subsystem flags (`cas/decompression/policy/rep`) and the resolution marker (`kms|offline-key-cache|fail-closed`). REST `/v1/probe` composes the fragment via `attach_failopen`.
- KMS lane: `seal_xor`/unseal demo; with the KMS down the offline key cache recovers the payload (degraded marker, data available); without the cache → `-EKEYREJECTED` (fail-closed for sealed data — explicit and honest). GPU down → `decompression: degraded` marker (CPU fallback; reconstruction stays available). The rep lane is a caller-driven flag (the stage-4 quorum view composes here).
- E2E proof: with llm/kms/gpu all down the REST layer still serves byte-exact data reads while /v1/probe carries `emergency_mode: true` and the markers.

## 3. Golden vectors and determinism
- gRPC stub: golden wire vector `MkVolumeRequest{a,300}` = `0A 01 61 10 AC 02`; default fields are not serialized (proto3); decoder negatives (field 0, truncated length-delimited).
- Metrics: byte-exact scrape comparison over a fixed operation sequence (counter/gauge/histogram with fixed boundaries).
- Domains/CSI/LLM: deterministic reason/status strings; audit seqs monotonic; map-order sorting. Regression: 34 base binary + 11 CLI + 6 new binary gates (domains/rest/grpc/metrics/csi/llm) = 51; TSan runs=9 (test_rest and test_metrics added).

## 4. Consequences
- The ecosystem contour (domains/API/metrics/CSI/policies) reproduces in user-space without the kernel; domain-graph enforcement in the hot paths is stage 6.
- gRPC: a protoc generator replaces the stub against the IDL without contract changes; the transport seam (`GrpcTransport`) is the attach point for a unix-socket/TCP channel.
- CSI: the plugin is ready to wrap into a real CSI sidecar (the gRPC contract already exists); file targets are the base for loop/nbd in the field contour.
- Fail-open: emergency markers should reach the external observer (Prometheus/alerting) — next iteration: export `squfs_failopen_*` gauges into squfs_metrics.
