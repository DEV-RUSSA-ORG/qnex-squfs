// SPDX-License-Identifier: GPL-3.0
// SQUFS gRPC contract codegen stub (Stage 5, task c; ADR-121 sec. gRPC).
// The toolchain container ships no protobuf/grpc dependency, so this stub is
// the checked-in stand-in for protoc output: message structs, a service
// interface and a client stub mirroring idl/squfs.proto (package squfs.v1)
// 1:1. The wire codec implements the proto3 subset the contract uses
// (varint, length-delimited bytes/string, embedded messages), so stub-encoded
// bytes are protobuf-compatible for these types. When a protoc toolchain
// becomes available, generated code replaces this file WITHOUT changing the
// IDL; tests pin the contract shape so a drift either way fails the gate.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace squfs {
namespace grpc {

// ------------------------------------------------------------- status ---

enum class GrpcStatusCode : uint32_t {
    Ok = 0,
    Cancelled = 1,
    Unknown = 2,
    InvalidArgument = 3,
    DeadlineExceeded = 4,
    NotFound = 5,
    AlreadyExists = 6,
    PermissionDenied = 7,
    ResourceExhausted = 8,
    FailedPrecondition = 9,
    Aborted = 10,
    Unimplemented = 12,
    Internal = 13,
    Unavailable = 14,
};

struct GrpcStatus {
    GrpcStatusCode code = GrpcStatusCode::Ok;
    std::string message;

    static GrpcStatus ok() { return {}; }
    static GrpcStatus unimplemented(const std::string& what) {
        return {GrpcStatusCode::Unimplemented, what};
    }
    bool is_ok() const { return code == GrpcStatusCode::Ok; }
};

// ----------------------------------------------------------- messages ---
// Field order and types mirror idl/squfs.proto exactly.

struct MkVolumeRequest {
    std::string name;
    uint64_t size_bytes = 0;
    std::string label;
};
struct MkVolumeResponse {
    bool ok = false;
    uint32_t quantum_bytes = 0;
    uint32_t extent_bytes = 0;
    std::string error;
};
struct VerifyVolumeRequest {
    std::string name;
};
struct VerifyVolumeResponse {
    bool ok = false;
    bool root_ok = false;
    uint64_t total_bytes = 0;
    uint32_t meta_errors = 0;
    std::string error;
};
struct ListSnapshotsRequest {
    std::string volume;
};
struct SnapshotRecord {
    std::string name;
    uint64_t created_unix = 0;
    uint64_t wal_epoch = 0;
};
struct ListSnapshotsResponse {
    bool ok = false;
    std::vector<SnapshotRecord> snapshots;
    std::string error;
};
struct SnapshotRequest {
    std::string volume;
    std::string name;
};
struct SnapshotResponse {
    bool ok = false;
    std::string error;
};
struct ProbeRequest {
    std::string volume;
    bool system = false;
};
struct ProbeResponse {
    bool ok = false;
    std::string probe_json;
    std::string error;
};
struct TeleportRequest {
    std::string volume;
    std::string manifest_b64;
    std::string cas_b64;
};
struct TeleportResponse {
    bool ok = false;
    std::string manifest_b64;
    std::string cas_b64;
    std::string digest_hex;
    uint64_t files = 0;
    std::string error;
};
struct RepStatusRequest {};
struct RepNodeMsg {
    uint32_t id = 0;
    std::string plane;
    std::string addr;
};
struct RepStatusResponse {
    bool ok = false;
    bool configured = false;
    uint32_t size = 0;
    uint32_t quorum = 0;
    uint64_t membership_epoch = 0;
    std::vector<RepNodeMsg> members;
    std::string error;
};

// -------------------------------------------------------- wire codec ----
// proto3-compatible subset: varint fields, length-delimited strings/bytes
// and embedded messages. encode returns false on malformed input only;
// decode returns false and fills err on any wire violation.

bool grpc_wire_encode(const MkVolumeRequest& m, std::vector<uint8_t>& out);
bool grpc_wire_encode(const MkVolumeResponse& m, std::vector<uint8_t>& out);
bool grpc_wire_encode(const VerifyVolumeRequest& m, std::vector<uint8_t>& out);
bool grpc_wire_encode(const VerifyVolumeResponse& m, std::vector<uint8_t>& out);
bool grpc_wire_encode(const ListSnapshotsRequest& m, std::vector<uint8_t>& out);
bool grpc_wire_encode(const ListSnapshotsResponse& m, std::vector<uint8_t>& out);
bool grpc_wire_encode(const SnapshotRequest& m, std::vector<uint8_t>& out);
bool grpc_wire_encode(const SnapshotResponse& m, std::vector<uint8_t>& out);
bool grpc_wire_encode(const ProbeRequest& m, std::vector<uint8_t>& out);
bool grpc_wire_encode(const ProbeResponse& m, std::vector<uint8_t>& out);
bool grpc_wire_encode(const TeleportRequest& m, std::vector<uint8_t>& out);
bool grpc_wire_encode(const TeleportResponse& m, std::vector<uint8_t>& out);
bool grpc_wire_encode(const RepStatusRequest& m, std::vector<uint8_t>& out);
bool grpc_wire_encode(const RepStatusResponse& m, std::vector<uint8_t>& out);

bool grpc_wire_decode(MkVolumeRequest& m, const uint8_t* buf, size_t len, std::string& err);
bool grpc_wire_decode(MkVolumeResponse& m, const uint8_t* buf, size_t len, std::string& err);
bool grpc_wire_decode(VerifyVolumeRequest& m, const uint8_t* buf, size_t len, std::string& err);
bool grpc_wire_decode(VerifyVolumeResponse& m, const uint8_t* buf, size_t len, std::string& err);
bool grpc_wire_decode(ListSnapshotsRequest& m, const uint8_t* buf, size_t len, std::string& err);
bool grpc_wire_decode(ListSnapshotsResponse& m, const uint8_t* buf, size_t len, std::string& err);
bool grpc_wire_decode(SnapshotRequest& m, const uint8_t* buf, size_t len, std::string& err);
bool grpc_wire_decode(SnapshotResponse& m, const uint8_t* buf, size_t len, std::string& err);
bool grpc_wire_decode(ProbeRequest& m, const uint8_t* buf, size_t len, std::string& err);
bool grpc_wire_decode(ProbeResponse& m, const uint8_t* buf, size_t len, std::string& err);
bool grpc_wire_decode(TeleportRequest& m, const uint8_t* buf, size_t len, std::string& err);
bool grpc_wire_decode(TeleportResponse& m, const uint8_t* buf, size_t len, std::string& err);
bool grpc_wire_decode(RepStatusRequest& m, const uint8_t* buf, size_t len, std::string& err);
bool grpc_wire_decode(RepStatusResponse& m, const uint8_t* buf, size_t len, std::string& err);

// --------------------------------------------------------- contract -----

// Stable contract identity: package/service@idl. Bumped only together with
// the IDL version (proto file), never by implementation changes.
const char* squfs_grpc_contract_id();
// The 10 rpc names of SqufsManager, in IDL declaration order.
const std::vector<const char*>& squfs_grpc_method_names();

// --------------------------------------------------------- transport ----

// The seam a real gRPC channel plugs into (unix-socket or TCP loopback
// client in future increments). The stub ships no transport.
class GrpcTransport {
public:
    virtual ~GrpcTransport() = default;
    virtual GrpcStatus call(const std::string& method, const std::vector<uint8_t>& request,
                            std::vector<uint8_t>& response) = 0;
};

// ----------------------------------------------------- server interface ---

class SqufsManagerService {
public:
    virtual ~SqufsManagerService() = default;

    virtual GrpcStatus mk_volume(const MkVolumeRequest&, MkVolumeResponse&) {
        return GrpcStatus::unimplemented("mk_volume");
    }
    virtual GrpcStatus verify_volume(const VerifyVolumeRequest&, VerifyVolumeResponse&) {
        return GrpcStatus::unimplemented("verify_volume");
    }
    virtual GrpcStatus list_snapshots(const ListSnapshotsRequest&, ListSnapshotsResponse&) {
        return GrpcStatus::unimplemented("list_snapshots");
    }
    virtual GrpcStatus create_snapshot(const SnapshotRequest&, SnapshotResponse&) {
        return GrpcStatus::unimplemented("create_snapshot");
    }
    virtual GrpcStatus delete_snapshot(const SnapshotRequest&, SnapshotResponse&) {
        return GrpcStatus::unimplemented("delete_snapshot");
    }
    virtual GrpcStatus rollback_snapshot(const SnapshotRequest&, SnapshotResponse&) {
        return GrpcStatus::unimplemented("rollback_snapshot");
    }
    virtual GrpcStatus probe(const ProbeRequest&, ProbeResponse&) {
        return GrpcStatus::unimplemented("probe");
    }
    virtual GrpcStatus teleport_export(const TeleportRequest&, TeleportResponse&) {
        return GrpcStatus::unimplemented("teleport_export");
    }
    virtual GrpcStatus teleport_import(const TeleportRequest&, TeleportResponse&) {
        return GrpcStatus::unimplemented("teleport_import");
    }
    virtual GrpcStatus rep_status(const RepStatusRequest&, RepStatusResponse&) {
        return GrpcStatus::unimplemented("rep_status");
    }

    // decode -> dispatch -> encode by method name; Unimplemented for unknown
    // methods (the gRPC contract for a server that lacks an rpc).
    GrpcStatus dispatch(const std::string& method, const uint8_t* request, size_t request_len,
                        std::vector<uint8_t>& response);
};

// --------------------------------------------------------- client stub ----

class SqufsManagerClient {
public:
    explicit SqufsManagerClient(GrpcTransport* transport) : transport_(transport) {}

    GrpcStatus mk_volume(const MkVolumeRequest&, MkVolumeResponse&) const;
    GrpcStatus verify_volume(const VerifyVolumeRequest&, VerifyVolumeResponse&) const;
    GrpcStatus list_snapshots(const ListSnapshotsRequest&, ListSnapshotsResponse&) const;
    GrpcStatus create_snapshot(const SnapshotRequest&, SnapshotResponse&) const;
    GrpcStatus delete_snapshot(const SnapshotRequest&, SnapshotResponse&) const;
    GrpcStatus rollback_snapshot(const SnapshotRequest&, SnapshotResponse&) const;
    GrpcStatus probe(const ProbeRequest&, ProbeResponse&) const;
    GrpcStatus teleport_export(const TeleportRequest&, TeleportResponse&) const;
    GrpcStatus teleport_import(const TeleportRequest&, TeleportResponse&) const;
    GrpcStatus rep_status(const RepStatusRequest&, RepStatusResponse&) const;

private:
    using WireEncodeFn = bool (*)(const void* msg, std::vector<uint8_t>& out);
    using WireDecodeFn = bool (*)(void* msg, const uint8_t* buf, size_t len, std::string& err);
    GrpcStatus call(const char* method, WireEncodeFn enc_req, const void* req,
                    WireDecodeFn dec_resp, void* resp) const;
    GrpcTransport* transport_;
};

} // namespace grpc
} // namespace squfs
