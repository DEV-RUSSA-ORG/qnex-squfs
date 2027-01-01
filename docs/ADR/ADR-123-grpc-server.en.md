# ADR-123 — Real gRPC SqufsManager server (codegen-stab replacement; build-image change)

- **Date:** 2026-12-18 · **Status:** ACCEPTED (architecture committee, 2026-12-19 - gRPC A/B=Yes; merged into stage7: 1c2b1c5; unit gate 44/44; ratified; see `docs/RELEASE-CANON-GAP-grpc.md`)
- **Basis:** ADR-121 (§2.3 gRPC contract, §4 consequences), idl/squfs.proto (canon, unchanged), ADR-117 (TSan contour)

## 1. Context
ADR-121 fixed the gRPC contract as IDL + checked-in codegen stub because the `localhost/squfs-r1r2-builder:debian12` build image shipped no protobuf/grpc and the gate builds with `--network=none`. The architecture committee's verdict (2026-12-18) on the 1.0.0 release audit: a codegen STAB does not count as a full implementation of a mandatory function — deliver a working server with E2E tests or record a canon request.

Fact check on ai.lan: the Debian 12 (bookworm) repository carries `protobuf-compiler 3.21.12`, `libprotobuf-dev`, `libgrpc++-dev 1.51.1`, `protobuf-compiler-grpc` (grpc_cpp_plugin); the build container installs them normally with network. A generation prototype against `idl/squfs.proto` succeeded (GEN-OK).

## 2. Decision
1. **Real server.** New module `squfs_grpc_server.{h,cpp}`: the `squfs::v1::SqufsManager` service (protoc/grpc_cpp codegen from the unchanged IDL) with all 10 rpc handlers over real operations (Image::create, verify_image_ro, Fs/Wal snapshots, probe_json, mtele export/import with CAS bundle, RepGroup). Daemon `squfs-grpcd` (`--root`, `--listen unix:<path>|host:port`, `--rep-n N`). Transport: unix socket or TCP; HTTP/2 and HPACK live inside the gRPC runtime.
2. **Codegen checked in** (`src/gen/squfs.{pb,grpc.pb}.{h,cc}`), reproducible via `make grpcgen` in the tooled image. The `--network=none` gate builds from the checked-in codegen; protoc is not needed on the gate.
3. **The stub is kept** as the contract pin (IDL shape, wire codec, golden vectors). The new `test_grpc_e2e` additionally ties stub and real protobuf together byte-for-byte: the golden `MkVolumeRequest{a,300}` = `0A 01 61 10 AC 02` is verified against `SerializeToString`, with round-trips both ways.
4. **Socket-level E2E** (`test_grpc_e2e`): all 10 rpc (MkVolume/Verify/Probe/snapshots/Teleport export→import with digest control, tamper refusal, RepStatus with a 2N+1 quorum, 5-thread fan-in).
5. **Canon build image** (`tests/Containerfile`): adds `protobuf-compiler libprotobuf-dev libgrpc++-dev protobuf-compiler-grpc pkg-config`. This is the only change to the ADR-121 infrastructure constraint — subject to ratification (RELEASE-CANON-GAP-grpc.md).

## 3. Consequences
- The gRPC mandatory function is closed in code with E2E proof; upon ratification ADR-121 §2.3 is superseded-by-reference to ADR-123; upon rejection the tree reverts to the stub + wire-goldens (stub tests stay green either way).
- gRPC targets stay out of the TSan contour: the gRPC runtime is third-party and uninstrumented (same rationale as the kernel VM contour in ADR-117).
- Gate fact at wave time: 56/56 + TSan runs=10 findings=0 (see RELEASE-AUDIT-1.0.0.md).
