// SPDX-License-Identifier: GPL-3.0
// Реализация: squfs::GrpcManagerServer — gRPC-сервер SqufsManager
// (idl/squfs.proto, package squfs.v1) поверх реальных операций SQUFS.
#include "squfs_grpc_server.h"

#include "squfs.pb.h"
#include "squfs.grpc.pb.h"

#include "squfs01.h"
#include "squfs_cas.h"
#include "squfs_crypto.h"
#include "squfs_fs.h"
#include "squfs_image.h"
#include "squfs_mtele.h"
#include "squfs_probe.h"
#include "squfs_rep.h"
#include "squfs_verify.h"
#include "squfs_wal.h"

#include <grpcpp/grpcpp.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace squfs {

namespace {

// ------------------------------------------------------------- helpers ---

std::string vol_path(const std::string& root, const std::string& name) {
    return root + "/" + name + ".img";
}

bool valid_volume_name(const std::string& name) {
    if (name.empty() || name.size() > 64) return false;
    for (char c : name) {
        const bool ok = std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '.' ||
                        c == '_';
        if (!ok) return false;
    }
    return true;
}

// base64 (RFC 4648, standard alphabet, with padding) — self-contained so the
// gRPC module does not pull the REST gateway's static helpers.
const char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string b64_encode(const uint8_t* data, size_t len) {
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        const uint32_t v = (uint32_t(data[i]) << 16) |
                           (i + 1 < len ? uint32_t(data[i + 1]) << 8 : 0) |
                           (i + 2 < len ? uint32_t(data[i + 2]) : 0);
        out += kB64[(v >> 18) & 63];
        out += kB64[(v >> 12) & 63];
        out += (i + 1 < len) ? kB64[(v >> 6) & 63] : '=';
        out += (i + 2 < len) ? kB64[v & 63] : '=';
    }
    return out;
}

int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

bool b64_decode(const std::string& s, std::vector<uint8_t>& out) {
    if (s.size() % 4 != 0) return false;
    out.clear();
    out.reserve(s.size() / 4 * 3);
    for (size_t i = 0; i < s.size(); i += 4) {
        int v[4];
        int pad = 0;
        for (int j = 0; j < 4; ++j) {
            const char c = s[i + j];
            if (c == '=') { v[j] = 0; pad++; }
            else {
                if (pad) return false;
                v[j] = b64_val(c);
                if (v[j] < 0) return false;
            }
        }
        const uint32_t x = (uint32_t(v[0]) << 18) | (uint32_t(v[1]) << 12) |
                           (uint32_t(v[2]) << 6) | uint32_t(v[3]);
        out.push_back(uint8_t(x >> 16));
        if (pad < 2) out.push_back(uint8_t(x >> 8));
        if (pad < 1) out.push_back(uint8_t(x));
    }
    return true;
}

std::string hex_encode(const uint8_t* data, size_t len) {
    static const char* h = "0123456789abcdef";
    std::string out(2 * len, '0');
    for (size_t i = 0; i < len; ++i) {
        out[2 * i] = h[data[i] >> 4];
        out[2 * i + 1] = h[data[i] & 15];
    }
    return out;
}

struct FsSession {
    std::unique_ptr<Image> img;
    std::unique_ptr<Image> raw;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
};

int open_session(const std::string& path, FsSession& s, std::string& err) {
    s.img = std::make_unique<Image>();
    if (s.img->open_rw(path, err) != 0) return -EIO;
    s.raw = std::make_unique<Image>();
    if (s.raw->open_rw(path, err) != 0) return -EIO;
    s.wal = std::make_unique<WalEngine>(*s.img);
    s.fs = std::make_unique<Fs>(*s.img, *s.wal);
    if (s.fs->mount() != 0) {
        err = "mount failed";
        return -EIO;
    }
    return 0;
}

// Minimal parser for the teleport CAS bundle: a JSON array of objects with
// string fields "addr" and "b64" (the exact form the export emits). Pulls
// only those two fields; refuses anything malformed.
bool cas_bundle_parse(const std::string& json,
                      std::vector<std::pair<std::string, std::string>>& out) {
    out.clear();
    const char* p = json.c_str();
    const char* end = p + json.size();
    auto ws = [&]() { while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) ++p; };
    auto jstr = [&](std::string& s) {
        if (p >= end || *p != '"') return false;
        ++p;
        s.clear();
        while (p < end && *p != '"') {
            if (*p == '\\') {
                ++p;
                if (p >= end) return false;
                if (*p == 'u') {
                    if (end - p < 5) return false;
                    p += 5; // ASCII-only bundles: accept and drop escapes
                    continue;
                }
            }
            s += *p++;
        }
        if (p >= end) return false;
        ++p;
        return true;
    };
    // Value: quoted string (returned) or any bare token (number/true/false/
    // null — accepted and dropped; the bundle carries numeric "len").
    auto jval = [&](std::string* s) {
        if (p < end && *p == '"') return jstr(*s);
        const char* tok = p;
        while (p < end && *p != ',' && *p != '}' && *p != ']' && *p != ' ') ++p;
        return p > tok;
    };
    ws();
    if (p >= end || *p != '[') return false;
    ++p;
    ws();
    if (p < end && *p == ']') { ++p; ws(); return p == end; }
    while (true) {
        ws();
        if (p >= end || *p != '{') return false;
        ++p;
        std::string addr, b64;
        bool got_addr = false, got_b64 = false;
        while (true) {
            ws();
            std::string key;
            if (!jstr(key)) return false;
            ws();
            if (p >= end || *p != ':') return false;
            ++p;
            ws();
            std::string val;
            if (!jval(&val)) return false;
            if (key == "addr") { addr = val; got_addr = true; }
            if (key == "b64") { b64 = val; got_b64 = true; }
            ws();
            if (p < end && *p == ',') { ++p; continue; }
            if (p < end && *p == '}') { ++p; break; }
            return false;
        }
        if (!got_addr || !got_b64) return false;
        out.emplace_back(addr, b64);
        ws();
        if (p < end && *p == ',') { ++p; continue; }
        if (p < end && *p == ']') { ++p; break; }
        return false;
    }
    ws();
    return p == end;
}

// ------------------------------------------------------- service impl ----

class SqufsManagerServiceImpl final : public squfs::v1::SqufsManager::Service {
public:
    explicit SqufsManagerServiceImpl(std::string root, uint32_t rep_n)
        : root_(std::move(root)) {
        if (rep_n >= 1) {
            rep_.configure(rep_n);
            rep_configured_ = true;
        }
    }

    grpc::Status MkVolume(grpc::ServerContext*, const squfs::v1::MkVolumeRequest* req,
                          squfs::v1::MkVolumeResponse* resp) override {
        if (!valid_volume_name(req->name()))
            return set_err(resp->mutable_error(), "invalid volume name"), grpc::Status::OK;
        const std::string path = vol_path(root_, req->name());
        std::lock_guard<std::mutex> lk(vol_mu(req->name()));
        std::string err;
        if (Image::create(path, req->size_bytes(), req->label(), err) != 0)
            return set_err(resp->mutable_error(), "mkimg failed: " + err), grpc::Status::OK;
        Image img;
        if (img.open_ro(path, err) == 0) {
            resp->set_quantum_bytes(img.info().sb.quantum_bytes);
            resp->set_extent_bytes(img.info().sb.extent_bytes);
        } else {
            resp->set_quantum_bytes(SQUFS_QUANTUM_BYTES);
            resp->set_extent_bytes(SQUFS_EXTENT_BYTES);
        }
        resp->set_ok(true);
        return grpc::Status::OK;
    }

    grpc::Status VerifyVolume(grpc::ServerContext*, const squfs::v1::VerifyVolumeRequest* req,
                              squfs::v1::VerifyVolumeResponse* resp) override {
        const std::string path = vol_path(root_, req->name());
        if (::access(path.c_str(), F_OK) != 0)
            return set_err(resp->mutable_error(), "no such volume"), grpc::Status::OK;
        std::lock_guard<std::mutex> lk(vol_mu(req->name()));
        VerifyReport rep;
        verify_image_ro(path, rep);
        resp->set_ok(rep.ok);
        resp->set_root_ok(rep.root_ok);
        resp->set_total_bytes(rep.total_bytes);
        resp->set_meta_errors(rep.meta_errors);
        if (!rep.error.empty()) resp->set_error(rep.error);
        return grpc::Status::OK;
    }

    grpc::Status ListSnapshots(grpc::ServerContext*, const squfs::v1::ListSnapshotsRequest* req,
                               squfs::v1::ListSnapshotsResponse* resp) override {
        FsSession s;
        std::string err;
        if (!open_vol(req->volume(), s, err))
            return set_err(resp->mutable_error(), err), grpc::Status::OK;
        std::vector<SnapInfo> snaps;
        if (s.fs->snapshot_list(snaps) != 0)
            return set_err(resp->mutable_error(), "snapshot list failed"), grpc::Status::OK;
        for (const auto& sn : snaps) {
            auto* r = resp->add_snapshots();
            r->set_name(sn.name);
            r->set_created_unix(sn.created_unix);
            r->set_wal_epoch(sn.wal_epoch);
        }
        resp->set_ok(true);
        return grpc::Status::OK;
    }

    grpc::Status CreateSnapshot(grpc::ServerContext*, const squfs::v1::SnapshotRequest* req,
                                squfs::v1::SnapshotResponse* resp) override {
        FsSession s;
        std::string err;
        if (!open_vol(req->volume(), s, err))
            return set_err(resp->mutable_error(), err), grpc::Status::OK;
        const int rc = s.fs->snapshot_create(req->name());
        if (rc != 0)
            return set_err(resp->mutable_error(),
                           rc == -EEXIST ? "snapshot exists" : "snapshot create failed"),
                   grpc::Status::OK;
        resp->set_ok(true);
        return grpc::Status::OK;
    }

    grpc::Status DeleteSnapshot(grpc::ServerContext*, const squfs::v1::SnapshotRequest* req,
                                squfs::v1::SnapshotResponse* resp) override {
        FsSession s;
        std::string err;
        if (!open_vol(req->volume(), s, err))
            return set_err(resp->mutable_error(), err), grpc::Status::OK;
        const int rc = s.fs->snapshot_rm(req->name());
        if (rc != 0 && rc != -ENOENT)
            return set_err(resp->mutable_error(), "snapshot rm failed"), grpc::Status::OK;
        resp->set_ok(true);
        return grpc::Status::OK;
    }

    grpc::Status RollbackSnapshot(grpc::ServerContext*, const squfs::v1::SnapshotRequest* req,
                                  squfs::v1::SnapshotResponse* resp) override {
        FsSession s;
        std::string err;
        if (!open_vol(req->volume(), s, err))
            return set_err(resp->mutable_error(), err), grpc::Status::OK;
        const int rc = s.fs->snapshot_rollback(req->name());
        if (rc != 0)
            return set_err(resp->mutable_error(), "rollback failed"), grpc::Status::OK;
        resp->set_ok(true);
        return grpc::Status::OK;
    }

    grpc::Status Probe(grpc::ServerContext*, const squfs::v1::ProbeRequest* req,
                       squfs::v1::ProbeResponse* resp) override {
        ProbeOptions opt;
        opt.scan_system = req->system();
        if (!req->volume().empty()) opt.image_path = vol_path(root_, req->volume());
        resp->set_probe_json(probe_json(opt));
        resp->set_ok(true);
        return grpc::Status::OK;
    }

    grpc::Status TeleportExport(grpc::ServerContext*, const squfs::v1::TeleportRequest* req,
                                squfs::v1::TeleportResponse* resp) override {
        FsSession s;
        std::string err;
        if (!open_vol(req->volume(), s, err))
            return set_err(resp->mutable_error(), err), grpc::Status::OK;
        CasStore cas;
        MteleManifest man;
        if (mtele_export(*s.fs, *s.raw, cas, man, 1, err) != 0)
            return set_err(resp->mutable_error(), "export failed: " + err), grpc::Status::OK;
        std::vector<uint8_t> wire;
        if (mtele_serialize(wire, man, err) != 0)
            return set_err(resp->mutable_error(), "serialize failed: " + err), grpc::Status::OK;
        // Self-contained bundle: ship every non-stub payload keyed by address
        // (the same JSON-array form the REST gateway emits).
        std::map<std::string, const CasAddr*> uniq;
        for (const auto& e : man.entries)
            for (const auto& a : e.quanta)
                if (a.kind != static_cast<uint8_t>(CasKind::ZeroQuantum) &&
                    a.kind != static_cast<uint8_t>(CasKind::ZeroExtent))
                    uniq.emplace(a.to_hex(), &a);
        std::string bundle = "[";
        bool first = true;
        for (const auto& kv : uniq) {
            std::vector<uint8_t> content;
            if (!cas.get(*kv.second, content)) continue;
            if (!first) bundle += ",";
            first = false;
            bundle += "{\"addr\":\"" + kv.first + "\",\"len\":" +
                      std::to_string(content.size()) + ",\"b64\":\"" +
                      b64_encode(content.data(), content.size()) + "\"}";
        }
        bundle += "]";
        uint64_t files = 0;
        for (const auto& e : man.entries)
            if (!e.is_dir) files++;
        resp->set_ok(true);
        resp->set_manifest_b64(b64_encode(wire.data(), wire.size()));
        resp->set_cas_b64(bundle);
        resp->set_digest_hex(hex_encode(man.data_digest, 32));
        resp->set_files(files);
        return grpc::Status::OK;
    }

    grpc::Status TeleportImport(grpc::ServerContext*, const squfs::v1::TeleportRequest* req,
                                squfs::v1::TeleportResponse* resp) override {
        std::vector<uint8_t> wire;
        if (!b64_decode(req->manifest_b64(), wire))
            return set_err(resp->mutable_error(), "manifest_b64 not base64"), grpc::Status::OK;
        MteleManifest man;
        std::string err;
        if (mtele_deserialize(man, wire.data(), wire.size(), err) != 0)
            return set_err(resp->mutable_error(), "manifest decode failed: " + err),
                   grpc::Status::OK;
        CasStore cas;
        if (!req->cas_b64().empty()) {
            std::vector<std::pair<std::string, std::string>> items;
            if (!cas_bundle_parse(req->cas_b64(), items))
                return set_err(resp->mutable_error(), "cas_b64 bundle malformed"),
                       grpc::Status::OK;
            for (const auto& it : items) {
                std::vector<uint8_t> content;
                if (!b64_decode(it.second, content))
                    return set_err(resp->mutable_error(), "cas payload not base64"),
                           grpc::Status::OK;
                CasAddr out;
                CasError ce = CasError::None;
                if (!cas.put(content.data(), content.size(), out, &ce))
                    return set_err(resp->mutable_error(), "cas payload refused"),
                           grpc::Status::OK;
                if (out.to_hex() != it.first)
                    return set_err(resp->mutable_error(), "cas payload digest mismatch"),
                           grpc::Status::OK;
            }
        }
        FsSession s;
        if (!open_vol(req->volume(), s, err))
            return set_err(resp->mutable_error(), err), grpc::Status::OK;
        if (mtele_import(*s.fs, *s.raw, cas, man, err) != 0)
            return set_err(resp->mutable_error(), "import failed: " + err), grpc::Status::OK;
        uint64_t files = 0;
        for (const auto& e : man.entries)
            if (!e.is_dir) files++;
        resp->set_ok(true);
        resp->set_digest_hex(hex_encode(man.data_digest, 32));
        resp->set_files(files);
        return grpc::Status::OK;
    }

    grpc::Status RepStatus(grpc::ServerContext*, const squfs::v1::RepStatusRequest*,
                           squfs::v1::RepStatusResponse* resp) override {
        std::lock_guard<std::mutex> lk(rep_mu_);
        resp->set_ok(true);
        resp->set_configured(rep_configured_);
        if (!rep_configured_) return grpc::Status::OK;
        resp->set_size(static_cast<uint32_t>(rep_.size()));
        resp->set_quorum(static_cast<uint32_t>(rep_.quorum()));
        resp->set_membership_epoch(rep_.membership_epoch());
        for (const auto& nd : rep_.members()) {
            auto* m = resp->add_members();
            m->set_id(nd.id);
            m->set_plane(nd.plane == RepPlane::A    ? "A"
                         : nd.plane == RepPlane::B  ? "B"
                                                    : "Observer");
            m->set_addr(nd.addr);
        }
        return grpc::Status::OK;
    }

    int rep_join(uint32_t id, const std::string& plane, const std::string& addr, std::string& err) {
        std::lock_guard<std::mutex> lk(rep_mu_);
        if (!rep_configured_) { err = "group not configured"; return -EBUSY; }
        RepNode nd;
        nd.id = id;
        nd.plane = plane == "B" ? RepPlane::B
                   : plane == "Observer" || plane == "observer" ? RepPlane::Observer
                                                                : RepPlane::A;
        nd.addr = addr.empty() ? "127.0.0.1:4700" + std::to_string(id) : addr;
        return rep_.join(nd);
    }

private:
    static void set_err(std::string* field, const std::string& msg) { *field = msg; }

    bool open_vol(const std::string& name, FsSession& s, std::string& err) {
        const std::string path = vol_path(root_, name);
        if (::access(path.c_str(), F_OK) != 0) {
            err = "no such volume";
            return false;
        }
        if (open_session(path, s, err) != 0) {
            err = "open failed: " + err;
            return false;
        }
        return true;
    }

    std::mutex& vol_mu(const std::string& name) {
        std::lock_guard<std::mutex> lk(vol_mus_mu_);
        auto it = vol_mus_.find(name);
        if (it == vol_mus_.end())
            it = vol_mus_.emplace(name, std::make_shared<std::mutex>()).first;
        return *it->second;
    }

    std::string root_;
    std::map<std::string, std::shared_ptr<std::mutex>> vol_mus_;
    std::mutex vol_mus_mu_;
    RepGroup rep_;
    std::mutex rep_mu_;
    bool rep_configured_ = false;
};

} // namespace

struct GrpcManagerServer::Impl {
    std::string root;
    std::unique_ptr<SqufsManagerServiceImpl> service;
    std::unique_ptr<grpc::Server> server;
    std::string addr;
};

GrpcManagerServer::GrpcManagerServer(std::string root, uint32_t rep_n)
    : impl_(std::make_unique<Impl>()) {
    crypto_init();
    impl_->root = root;
    impl_->service = std::make_unique<SqufsManagerServiceImpl>(std::move(root), rep_n);
}

GrpcManagerServer::~GrpcManagerServer() { stop(); }

int GrpcManagerServer::start(const std::string& addr, std::string& err) {
    if (impl_->server) { err = "already started"; return -EBUSY; }
    grpc::ServerBuilder builder;
    builder.AddListeningPort(addr, grpc::InsecureServerCredentials());
    builder.RegisterService(impl_->service.get());
    impl_->server = builder.BuildAndStart();
    if (!impl_->server) {
        err = "grpc BuildAndStart failed for " + addr;
        return -EIO;
    }
    impl_->addr = addr;
    return 0;
}

void GrpcManagerServer::stop() {
    if (!impl_->server) return;
    impl_->server->Shutdown();
    impl_->server->Wait();
    impl_->server.reset();
}

bool GrpcManagerServer::running() const { return impl_->server != nullptr; }

int GrpcManagerServer::rep_join(uint32_t id, const std::string& plane, const std::string& addr,
                                std::string& err) {
    return impl_->service->rep_join(id, plane, addr, err);
}

const std::string& GrpcManagerServer::root() const { return impl_->root; }

} // namespace squfs
