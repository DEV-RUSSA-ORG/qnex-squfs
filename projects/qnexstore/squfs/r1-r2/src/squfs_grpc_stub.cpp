// SPDX-License-Identifier: GPL-3.0
#include "squfs_grpc_stub.h"

#include <cstring>
#include <functional>

namespace squfs {
namespace grpc {

namespace {

// ---------------------------------------------------------- wire core ---

void put_varint(std::vector<uint8_t>& out, uint64_t v) {
    while (v >= 0x80) {
        out.push_back(static_cast<uint8_t>(v | 0x80));
        v >>= 7;
    }
    out.push_back(static_cast<uint8_t>(v));
}

void put_tag(std::vector<uint8_t>& out, uint32_t field, uint32_t wire) {
    put_varint(out, (uint64_t(field) << 3) | wire);
}

void put_len(std::vector<uint8_t>& out, const void* data, size_t len) {
    put_varint(out, len);
    const uint8_t* p = static_cast<const uint8_t*>(data);
    out.insert(out.end(), p, p + len);
}

void put_str(std::vector<uint8_t>& out, uint32_t field, const std::string& s) {
    put_tag(out, field, 2);
    put_len(out, s.data(), s.size());
}

void put_u64(std::vector<uint8_t>& out, uint32_t field, uint64_t v) {
    put_tag(out, field, 0);
    put_varint(out, v);
}

void put_bool(std::vector<uint8_t>& out, uint32_t field, bool b) {
    put_u64(out, field, b ? 1 : 0);
}

void put_msg(std::vector<uint8_t>& out, uint32_t field, const std::vector<uint8_t>& sub) {
    put_tag(out, field, 2);
    put_len(out, sub.data(), sub.size());
}

struct Reader {
    const uint8_t* p;
    const uint8_t* end;

    bool varint(uint64_t& v) {
        v = 0;
        int shift = 0;
        while (p < end) {
            uint8_t b = *p++;
            v |= uint64_t(b & 0x7F) << shift;
            if (!(b & 0x80)) return true;
            shift += 7;
            if (shift > 63) return false;
        }
        return false;
    }
    bool varint(uint32_t& v) {
        uint64_t t = 0;
        if (!varint(t)) return false;
        v = static_cast<uint32_t>(t);
        return true;
    }
    bool tag(uint32_t& field, uint32_t& wire) {
        uint64_t t;
        if (!varint(t)) return false;
        field = static_cast<uint32_t>(t >> 3);
        wire = static_cast<uint32_t>(t & 7);
        return field != 0;
    }
    bool skip(uint32_t wire) {
        switch (wire) {
            case 0: {
                uint64_t v;
                return varint(v);
            }
            case 1:
                if (end - p < 8) return false;
                p += 8;
                return true;
            case 2: {
                uint64_t len;
                if (!varint(len)) return false;
                if (static_cast<uint64_t>(end - p) < len) return false;
                p += len;
                return true;
            }
            case 5:
                if (end - p < 4) return false;
                p += 4;
                return true;
        }
        return false;
    }
    bool str(std::string& out) {
        uint64_t len;
        if (!varint(len)) return false;
        if (static_cast<uint64_t>(end - p) < len) return false;
        out.assign(reinterpret_cast<const char*>(p), static_cast<size_t>(len));
        p += len;
        return true;
    }
    bool sub(const uint8_t*& bp, size_t& bl) {
        uint64_t len;
        if (!varint(len)) return false;
        if (static_cast<uint64_t>(end - p) < len) return false;
        bp = p;
        bl = static_cast<size_t>(len);
        p += len;
        return true;
    }
};

bool decode_fields(const uint8_t* buf, size_t len, std::string& err,
                   const std::function<bool(uint32_t, uint32_t, Reader&)>& on_field) {
    Reader r{buf, buf + len};
    while (r.p < r.end) {
        uint32_t field = 0, wire = 0;
        if (!r.tag(field, wire)) {
            err = "bad tag";
            return false;
        }
        if (!on_field(field, wire, r)) {
            if (err.empty()) err = "bad field";
            return false;
        }
    }
    return true;
}

} // namespace

// ------------------------------------------------------------- encodes ---

bool grpc_wire_encode(const MkVolumeRequest& m, std::vector<uint8_t>& o) {
    o.clear();
    if (!m.name.empty()) put_str(o, 1, m.name);
    if (m.size_bytes) put_u64(o, 2, m.size_bytes);
    if (!m.label.empty()) put_str(o, 3, m.label);
    return true;
}
bool grpc_wire_encode(const MkVolumeResponse& m, std::vector<uint8_t>& o) {
    o.clear();
    if (m.ok) put_bool(o, 1, m.ok);
    if (m.quantum_bytes) put_u64(o, 2, m.quantum_bytes);
    if (m.extent_bytes) put_u64(o, 3, m.extent_bytes);
    if (!m.error.empty()) put_str(o, 4, m.error);
    return true;
}
bool grpc_wire_encode(const VerifyVolumeRequest& m, std::vector<uint8_t>& o) {
    o.clear();
    if (!m.name.empty()) put_str(o, 1, m.name);
    return true;
}
bool grpc_wire_encode(const VerifyVolumeResponse& m, std::vector<uint8_t>& o) {
    o.clear();
    if (m.ok) put_bool(o, 1, m.ok);
    if (m.root_ok) put_bool(o, 2, m.root_ok);
    if (m.total_bytes) put_u64(o, 3, m.total_bytes);
    if (m.meta_errors) put_u64(o, 4, m.meta_errors);
    if (!m.error.empty()) put_str(o, 5, m.error);
    return true;
}
bool grpc_wire_encode(const ListSnapshotsRequest& m, std::vector<uint8_t>& o) {
    o.clear();
    if (!m.volume.empty()) put_str(o, 1, m.volume);
    return true;
}
bool grpc_wire_encode(const SnapshotRecord& m, std::vector<uint8_t>& o) {
    o.clear();
    if (!m.name.empty()) put_str(o, 1, m.name);
    if (m.created_unix) put_u64(o, 2, m.created_unix);
    if (m.wal_epoch) put_u64(o, 3, m.wal_epoch);
    return true;
}
bool grpc_wire_encode(const ListSnapshotsResponse& m, std::vector<uint8_t>& o) {
    o.clear();
    if (m.ok) put_bool(o, 1, m.ok);
    for (const auto& s : m.snapshots) {
        std::vector<uint8_t> sub;
        grpc_wire_encode(s, sub);
        put_msg(o, 2, sub);
    }
    if (!m.error.empty()) put_str(o, 3, m.error);
    return true;
}
bool grpc_wire_encode(const SnapshotRequest& m, std::vector<uint8_t>& o) {
    o.clear();
    if (!m.volume.empty()) put_str(o, 1, m.volume);
    if (!m.name.empty()) put_str(o, 2, m.name);
    return true;
}
bool grpc_wire_encode(const SnapshotResponse& m, std::vector<uint8_t>& o) {
    o.clear();
    if (m.ok) put_bool(o, 1, m.ok);
    if (!m.error.empty()) put_str(o, 2, m.error);
    return true;
}
bool grpc_wire_encode(const ProbeRequest& m, std::vector<uint8_t>& o) {
    o.clear();
    if (!m.volume.empty()) put_str(o, 1, m.volume);
    if (m.system) put_bool(o, 2, m.system);
    return true;
}
bool grpc_wire_encode(const ProbeResponse& m, std::vector<uint8_t>& o) {
    o.clear();
    if (m.ok) put_bool(o, 1, m.ok);
    if (!m.probe_json.empty()) put_str(o, 2, m.probe_json);
    if (!m.error.empty()) put_str(o, 3, m.error);
    return true;
}
bool grpc_wire_encode(const TeleportRequest& m, std::vector<uint8_t>& o) {
    o.clear();
    if (!m.volume.empty()) put_str(o, 1, m.volume);
    if (!m.manifest_b64.empty()) put_str(o, 2, m.manifest_b64);
    if (!m.cas_b64.empty()) put_str(o, 3, m.cas_b64);
    return true;
}
bool grpc_wire_encode(const TeleportResponse& m, std::vector<uint8_t>& o) {
    o.clear();
    if (m.ok) put_bool(o, 1, m.ok);
    if (!m.manifest_b64.empty()) put_str(o, 2, m.manifest_b64);
    if (!m.cas_b64.empty()) put_str(o, 3, m.cas_b64);
    if (!m.digest_hex.empty()) put_str(o, 4, m.digest_hex);
    if (m.files) put_u64(o, 5, m.files);
    if (!m.error.empty()) put_str(o, 6, m.error);
    return true;
}
bool grpc_wire_encode(const RepStatusRequest&, std::vector<uint8_t>& o) {
    o.clear();
    return true;
}
bool grpc_wire_encode(const RepNodeMsg& m, std::vector<uint8_t>& o) {
    o.clear();
    if (m.id) put_u64(o, 1, m.id);
    if (!m.plane.empty()) put_str(o, 2, m.plane);
    if (!m.addr.empty()) put_str(o, 3, m.addr);
    return true;
}
bool grpc_wire_encode(const RepStatusResponse& m, std::vector<uint8_t>& o) {
    o.clear();
    if (m.ok) put_bool(o, 1, m.ok);
    if (m.configured) put_bool(o, 2, m.configured);
    if (m.size) put_u64(o, 3, m.size);
    if (m.quorum) put_u64(o, 4, m.quorum);
    if (m.membership_epoch) put_u64(o, 5, m.membership_epoch);
    for (const auto& n : m.members) {
        std::vector<uint8_t> sub;
        grpc_wire_encode(n, sub);
        put_msg(o, 6, sub);
    }
    if (!m.error.empty()) put_str(o, 7, m.error);
    return true;
}

// ------------------------------------------------------------- decodes ---

bool grpc_wire_decode(MkVolumeRequest& m, const uint8_t* b, size_t l, std::string& err) {
    m = MkVolumeRequest{};
    return decode_fields(b, l, err, [&](uint32_t f, uint32_t w, Reader& r) {
        if (f == 1 && w == 2) return r.str(m.name);
        if (f == 2 && w == 0) return r.varint(m.size_bytes);
        if (f == 3 && w == 2) return r.str(m.label);
        return r.skip(w);
    });
}
bool grpc_wire_decode(MkVolumeResponse& m, const uint8_t* b, size_t l, std::string& err) {
    m = MkVolumeResponse{};
    return decode_fields(b, l, err, [&](uint32_t f, uint32_t w, Reader& r) {
        uint64_t v = 0;
        if (f == 1 && w == 0) { if (!r.varint(v)) return false; m.ok = v != 0; return true; }
        if (f == 2 && w == 0) return r.varint(m.quantum_bytes);
        if (f == 3 && w == 0) return r.varint(m.extent_bytes);
        if (f == 4 && w == 2) return r.str(m.error);
        return r.skip(w);
    });
}
bool grpc_wire_decode(VerifyVolumeRequest& m, const uint8_t* b, size_t l, std::string& err) {
    m = VerifyVolumeRequest{};
    return decode_fields(b, l, err, [&](uint32_t f, uint32_t w, Reader& r) {
        if (f == 1 && w == 2) return r.str(m.name);
        return r.skip(w);
    });
}
bool grpc_wire_decode(VerifyVolumeResponse& m, const uint8_t* b, size_t l, std::string& err) {
    m = VerifyVolumeResponse{};
    return decode_fields(b, l, err, [&](uint32_t f, uint32_t w, Reader& r) {
        uint64_t v = 0;
        if (f == 1 && w == 0) { if (!r.varint(v)) return false; m.ok = v != 0; return true; }
        if (f == 2 && w == 0) { if (!r.varint(v)) return false; m.root_ok = v != 0; return true; }
        if (f == 3 && w == 0) return r.varint(m.total_bytes);
        if (f == 4 && w == 0) return r.varint(m.meta_errors);
        if (f == 5 && w == 2) return r.str(m.error);
        return r.skip(w);
    });
}
bool grpc_wire_decode(ListSnapshotsRequest& m, const uint8_t* b, size_t l, std::string& err) {
    m = ListSnapshotsRequest{};
    return decode_fields(b, l, err, [&](uint32_t f, uint32_t w, Reader& r) {
        if (f == 1 && w == 2) return r.str(m.volume);
        return r.skip(w);
    });
}
bool grpc_wire_decode(SnapshotRecord& m, const uint8_t* b, size_t l, std::string& err) {
    m = SnapshotRecord{};
    return decode_fields(b, l, err, [&](uint32_t f, uint32_t w, Reader& r) {
        if (f == 1 && w == 2) return r.str(m.name);
        if (f == 2 && w == 0) return r.varint(m.created_unix);
        if (f == 3 && w == 0) return r.varint(m.wal_epoch);
        return r.skip(w);
    });
}
bool grpc_wire_decode(ListSnapshotsResponse& m, const uint8_t* b, size_t l, std::string& err) {
    m = ListSnapshotsResponse{};
    return decode_fields(b, l, err, [&](uint32_t f, uint32_t w, Reader& r) {
        uint64_t v = 0;
        if (f == 1 && w == 0) { if (!r.varint(v)) return false; m.ok = v != 0; return true; }
        if (f == 2 && w == 2) {
            const uint8_t* bp = nullptr;
            size_t bl = 0;
            if (!r.sub(bp, bl)) return false;
            SnapshotRecord rec;
            if (!grpc_wire_decode(rec, bp, bl, err)) return false;
            m.snapshots.push_back(std::move(rec));
            return true;
        }
        if (f == 3 && w == 2) return r.str(m.error);
        return r.skip(w);
    });
}
bool grpc_wire_decode(SnapshotRequest& m, const uint8_t* b, size_t l, std::string& err) {
    m = SnapshotRequest{};
    return decode_fields(b, l, err, [&](uint32_t f, uint32_t w, Reader& r) {
        if (f == 1 && w == 2) return r.str(m.volume);
        if (f == 2 && w == 2) return r.str(m.name);
        return r.skip(w);
    });
}
bool grpc_wire_decode(SnapshotResponse& m, const uint8_t* b, size_t l, std::string& err) {
    m = SnapshotResponse{};
    return decode_fields(b, l, err, [&](uint32_t f, uint32_t w, Reader& r) {
        uint64_t v = 0;
        if (f == 1 && w == 0) { if (!r.varint(v)) return false; m.ok = v != 0; return true; }
        if (f == 2 && w == 2) return r.str(m.error);
        return r.skip(w);
    });
}
bool grpc_wire_decode(ProbeRequest& m, const uint8_t* b, size_t l, std::string& err) {
    m = ProbeRequest{};
    return decode_fields(b, l, err, [&](uint32_t f, uint32_t w, Reader& r) {
        uint64_t v = 0;
        if (f == 1 && w == 2) return r.str(m.volume);
        if (f == 2 && w == 0) { if (!r.varint(v)) return false; m.system = v != 0; return true; }
        return r.skip(w);
    });
}
bool grpc_wire_decode(ProbeResponse& m, const uint8_t* b, size_t l, std::string& err) {
    m = ProbeResponse{};
    return decode_fields(b, l, err, [&](uint32_t f, uint32_t w, Reader& r) {
        uint64_t v = 0;
        if (f == 1 && w == 0) { if (!r.varint(v)) return false; m.ok = v != 0; return true; }
        if (f == 2 && w == 2) return r.str(m.probe_json);
        if (f == 3 && w == 2) return r.str(m.error);
        return r.skip(w);
    });
}
bool grpc_wire_decode(TeleportRequest& m, const uint8_t* b, size_t l, std::string& err) {
    m = TeleportRequest{};
    return decode_fields(b, l, err, [&](uint32_t f, uint32_t w, Reader& r) {
        if (f == 1 && w == 2) return r.str(m.volume);
        if (f == 2 && w == 2) return r.str(m.manifest_b64);
        if (f == 3 && w == 2) return r.str(m.cas_b64);
        return r.skip(w);
    });
}
bool grpc_wire_decode(TeleportResponse& m, const uint8_t* b, size_t l, std::string& err) {
    m = TeleportResponse{};
    return decode_fields(b, l, err, [&](uint32_t f, uint32_t w, Reader& r) {
        uint64_t v = 0;
        if (f == 1 && w == 0) { if (!r.varint(v)) return false; m.ok = v != 0; return true; }
        if (f == 2 && w == 2) return r.str(m.manifest_b64);
        if (f == 3 && w == 2) return r.str(m.cas_b64);
        if (f == 4 && w == 2) return r.str(m.digest_hex);
        if (f == 5 && w == 0) return r.varint(m.files);
        if (f == 6 && w == 2) return r.str(m.error);
        return r.skip(w);
    });
}
bool grpc_wire_decode(RepStatusRequest&, const uint8_t* b, size_t l, std::string& err) {
    return decode_fields(b, l, err, [](uint32_t, uint32_t w, Reader& r) { return r.skip(w); });
}
bool grpc_wire_decode(RepNodeMsg& m, const uint8_t* b, size_t l, std::string& err) {
    m = RepNodeMsg{};
    return decode_fields(b, l, err, [&](uint32_t f, uint32_t w, Reader& r) {
        if (f == 1 && w == 0) return r.varint(m.id);
        if (f == 2 && w == 2) return r.str(m.plane);
        if (f == 3 && w == 2) return r.str(m.addr);
        return r.skip(w);
    });
}
bool grpc_wire_decode(RepStatusResponse& m, const uint8_t* b, size_t l, std::string& err) {
    m = RepStatusResponse{};
    return decode_fields(b, l, err, [&](uint32_t f, uint32_t w, Reader& r) {
        uint64_t v = 0;
        if (f == 1 && w == 0) { if (!r.varint(v)) return false; m.ok = v != 0; return true; }
        if (f == 2 && w == 0) { if (!r.varint(v)) return false; m.configured = v != 0; return true; }
        if (f == 3 && w == 0) return r.varint(m.size);
        if (f == 4 && w == 0) return r.varint(m.quorum);
        if (f == 5 && w == 0) return r.varint(m.membership_epoch);
        if (f == 6 && w == 2) {
            const uint8_t* bp = nullptr;
            size_t bl = 0;
            if (!r.sub(bp, bl)) return false;
            RepNodeMsg nd;
            if (!grpc_wire_decode(nd, bp, bl, err)) return false;
            m.members.push_back(std::move(nd));
            return true;
        }
        if (f == 7 && w == 2) return r.str(m.error);
        return r.skip(w);
    });
}

// ------------------------------------------------------------ contract ---

const char* squfs_grpc_contract_id() { return "squfs.v1/SqufsManager@idl/squfs.proto"; }

const std::vector<const char*>& squfs_grpc_method_names() {
    static const std::vector<const char*> names = {
        "MkVolume",       "VerifyVolume",   "ListSnapshots",  "CreateSnapshot",
        "DeleteSnapshot", "RollbackSnapshot", "Probe",        "TeleportExport",
        "TeleportImport", "RepStatus",
    };
    return names;
}

// ------------------------------------------------------------ dispatch ---

GrpcStatus SqufsManagerService::dispatch(const std::string& method, const uint8_t* request,
                                         size_t request_len, std::vector<uint8_t>& response) {
    const std::string path = "/squfs.v1.SqufsManager/";
    std::string name = method.rfind(path, 0) == 0 ? method.substr(path.size()) : method;
    std::string err;
#define GRPC_DISPATCH(Rpc, ReqT, RespT, handler)                                    \
    if (name == #Rpc) {                                                             \
        ReqT req;                                                                   \
        if (!grpc_wire_decode(req, request, request_len, err))                      \
            return {GrpcStatusCode::InvalidArgument, "request decode: " + err};     \
        RespT resp;                                                                 \
        GrpcStatus st = handler(req, resp);                                         \
        if (st.is_ok() && !grpc_wire_encode(resp, response))                        \
            return {GrpcStatusCode::Internal, "response encode failed"};            \
        return st;                                                                  \
    }
    GRPC_DISPATCH(MkVolume, MkVolumeRequest, MkVolumeResponse, mk_volume)
    GRPC_DISPATCH(VerifyVolume, VerifyVolumeRequest, VerifyVolumeResponse, verify_volume)
    GRPC_DISPATCH(ListSnapshots, ListSnapshotsRequest, ListSnapshotsResponse, list_snapshots)
    GRPC_DISPATCH(CreateSnapshot, SnapshotRequest, SnapshotResponse, create_snapshot)
    GRPC_DISPATCH(DeleteSnapshot, SnapshotRequest, SnapshotResponse, delete_snapshot)
    GRPC_DISPATCH(RollbackSnapshot, SnapshotRequest, SnapshotResponse, rollback_snapshot)
    GRPC_DISPATCH(Probe, ProbeRequest, ProbeResponse, probe)
    GRPC_DISPATCH(TeleportExport, TeleportRequest, TeleportResponse, teleport_export)
    GRPC_DISPATCH(TeleportImport, TeleportRequest, TeleportResponse, teleport_import)
    GRPC_DISPATCH(RepStatus, RepStatusRequest, RepStatusResponse, rep_status)
#undef GRPC_DISPATCH
    return GrpcStatus::unimplemented("unknown method: " + name);
}

// -------------------------------------------------------------- client ---

GrpcStatus SqufsManagerClient::call(const char* method, WireEncodeFn enc_req, const void* req,
                                    WireDecodeFn dec_resp, void* resp) const {
    if (transport_ == nullptr) return GrpcStatus::unimplemented("no transport configured");
    std::vector<uint8_t> wire_req;
    if (!enc_req(req, wire_req)) return {GrpcStatusCode::Internal, "request encode failed"};
    std::vector<uint8_t> wire_resp;
    const std::string path = std::string("/squfs.v1.SqufsManager/") + method;
    GrpcStatus st = transport_->call(path, wire_req, wire_resp);
    if (!st.is_ok()) return st;
    std::string err;
    if (!dec_resp(resp, wire_resp.data(), wire_resp.size(), err))
        return {GrpcStatusCode::Internal, "response decode: " + err};
    return GrpcStatus::ok();
}

namespace {
template <typename Req>
bool enc_any(const void* m, std::vector<uint8_t>& o) {
    return grpc_wire_encode(*static_cast<const Req*>(m), o);
}
template <typename Resp>
bool dec_any(void* m, const uint8_t* b, size_t l, std::string& e) {
    return grpc_wire_decode(*static_cast<Resp*>(m), b, l, e);
}
} // namespace

GrpcStatus SqufsManagerClient::mk_volume(const MkVolumeRequest& q, MkVolumeResponse& r) const {
    return call("MkVolume", &enc_any<MkVolumeRequest>, &q, &dec_any<MkVolumeResponse>, &r);
}
GrpcStatus SqufsManagerClient::verify_volume(const VerifyVolumeRequest& q,
                                             VerifyVolumeResponse& r) const {
    return call("VerifyVolume", &enc_any<VerifyVolumeRequest>, &q, &dec_any<VerifyVolumeResponse>, &r);
}
GrpcStatus SqufsManagerClient::list_snapshots(const ListSnapshotsRequest& q,
                                              ListSnapshotsResponse& r) const {
    return call("ListSnapshots", &enc_any<ListSnapshotsRequest>, &q,
                &dec_any<ListSnapshotsResponse>, &r);
}
GrpcStatus SqufsManagerClient::create_snapshot(const SnapshotRequest& q, SnapshotResponse& r) const {
    return call("CreateSnapshot", &enc_any<SnapshotRequest>, &q, &dec_any<SnapshotResponse>, &r);
}
GrpcStatus SqufsManagerClient::delete_snapshot(const SnapshotRequest& q, SnapshotResponse& r) const {
    return call("DeleteSnapshot", &enc_any<SnapshotRequest>, &q, &dec_any<SnapshotResponse>, &r);
}
GrpcStatus SqufsManagerClient::rollback_snapshot(const SnapshotRequest& q,
                                                 SnapshotResponse& r) const {
    return call("RollbackSnapshot", &enc_any<SnapshotRequest>, &q, &dec_any<SnapshotResponse>, &r);
}
GrpcStatus SqufsManagerClient::probe(const ProbeRequest& q, ProbeResponse& r) const {
    return call("Probe", &enc_any<ProbeRequest>, &q, &dec_any<ProbeResponse>, &r);
}
GrpcStatus SqufsManagerClient::teleport_export(const TeleportRequest& q,
                                               TeleportResponse& r) const {
    return call("TeleportExport", &enc_any<TeleportRequest>, &q, &dec_any<TeleportResponse>, &r);
}
GrpcStatus SqufsManagerClient::teleport_import(const TeleportRequest& q,
                                               TeleportResponse& r) const {
    return call("TeleportImport", &enc_any<TeleportRequest>, &q, &dec_any<TeleportResponse>, &r);
}
GrpcStatus SqufsManagerClient::rep_status(const RepStatusRequest& q, RepStatusResponse& r) const {
    return call("RepStatus", &enc_any<RepStatusRequest>, &q, &dec_any<RepStatusResponse>, &r);
}

} // namespace grpc
} // namespace squfs
