// SPDX-License-Identifier: GPL-3.0
#include "squfs_csi.h"

#include "squfs01.h"
#include "squfs_crypto.h"
#include "squfs_fs.h"
#include "squfs_image.h"
#include "squfs_verify.h"
#include "squfs_wal.h"

#include <algorithm>
#include <cerrno>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace squfs {

namespace {

constexpr uint64_t kMinVolumeBytes = 2 * 1024 * 1024; // geometry floor (rev1)
constexpr uint64_t kMiB = 1024 * 1024;

uint64_t round_capacity(uint64_t req) {
    if (req <= kMinVolumeBytes) return kMinVolumeBytes;
    return ((req + kMiB - 1) / kMiB) * kMiB;
}

int mkdir_p(const std::string& path) {
    if (path.empty()) return -EINVAL;
    std::string cur;
    size_t i = 0;
    if (path[0] == '/') {
        cur = "/";
        i = 1;
    }
    while (i <= path.size()) {
        size_t slash = path.find('/', i);
        std::string part = path.substr(i, slash == std::string::npos ? std::string::npos : slash - i);
        if (!part.empty()) {
            if (!cur.empty() && cur.back() != '/') cur += '/';
            cur += part;
            if (::mkdir(cur.c_str(), 0755) != 0 && errno != EEXIST) return -errno;
        }
        if (slash == std::string::npos) break;
        i = slash + 1;
    }
    return 0;
}

// Verify the image opens read-only and the superblock validates.
bool image_usable(const std::string& path) {
    Image img;
    std::string err;
    if (img.open_ro(path, err) != 0) return false;
    const auto& sb = img.info().sb;
    return sb.quantum_bytes == SQUFS_QUANTUM_BYTES && sb.extent_bytes == SQUFS_EXTENT_BYTES;
}

} // namespace

CsiAdapter::CsiAdapter(std::string root, std::string node_id)
    : root_(std::move(root)), node_id_(std::move(node_id)) {
    crypto_init();
}

CsiAdapter::~CsiAdapter() = default;

std::string CsiAdapter::vol_path(const std::string& volume_id) const {
    return root_ + "/" + volume_id + ".img";
}

bool CsiAdapter::valid_volume_name(const std::string& name) {
    if (name.empty() || name.size() > 64) return false;
    for (char c : name) {
        const bool ok = std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '.' ||
                        c == '_';
        if (!ok) return false;
    }
    return true;
}

const CsiAdapter::VolRec* CsiAdapter::find(const std::string& volume_id) const {
    auto it = vols_.find(volume_id);
    return it == vols_.end() ? nullptr : &it->second;
}

bool CsiAdapter::volume_exists(const std::string& volume_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    return vols_.count(volume_id) != 0;
}

uint64_t CsiAdapter::volume_capacity(const std::string& volume_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    const VolRec* r = find(volume_id);
    return r ? r->capacity : 0;
}

size_t CsiAdapter::staged_count(const std::string& volume_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    const VolRec* r = find(volume_id);
    return r ? r->staged.size() : 0;
}

size_t CsiAdapter::published_count(const std::string& volume_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    const VolRec* r = find(volume_id);
    return r ? r->published.size() : 0;
}

size_t CsiAdapter::attached_count(const std::string& volume_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    const VolRec* r = find(volume_id);
    return r ? r->attached.size() : 0;
}

// ------------------------------------------------------------- Identity ---

CsiStatus CsiAdapter::get_plugin_info(const CsiGetPluginInfoRequest&,
                                      CsiPluginInfo& out) const {
    out.name = "squfs.csi.qnex.ai";
    out.vendor_version = "1.0.0";
    out.manifest = {{"squfs-csi-contract", "1"}, {"squfs-format", "SQUFS01"}};
    return CsiStatus::ok();
}

CsiStatus CsiAdapter::get_plugin_capabilities(const CsiGetPluginCapabilitiesRequest&,
                                              std::vector<CsiPluginCapability>& out) const {
    out = {{CsiPluginCapability::Service::Controller}, {CsiPluginCapability::Service::Node}};
    return CsiStatus::ok();
}

CsiStatus CsiAdapter::probe(const CsiProbeRequest&, CsiProbeResult& out) const {
    DIR* d = ::opendir(root_.c_str());
    if (!d) {
        out.ready = false;
        out.message = "root not accessible";
        return CsiStatus::err(CsiCode::Unavailable, out.message);
    }
    ::closedir(d);
    out.ready = true;
    out.message = "root accessible";
    return CsiStatus::ok();
}

// ----------------------------------------------------------- Controller ---

CsiStatus CsiAdapter::create_volume(const CsiCreateVolumeRequest& req,
                                    CsiCreateVolumeResponse& out) {
    if (!valid_volume_name(req.name))
        return CsiStatus::err(CsiCode::InvalidArgument, "invalid volume name");
    if (req.capacity_required_bytes == 0)
        return CsiStatus::err(CsiCode::InvalidArgument, "capacity_required_bytes is 0");
    if (req.capacity_limit_bytes != 0 &&
        round_capacity(req.capacity_required_bytes) > req.capacity_limit_bytes)
        return CsiStatus::err(CsiCode::OutOfRange, "rounded capacity exceeds limit");
    const uint64_t cap = round_capacity(req.capacity_required_bytes);
    std::lock_guard<std::mutex> lk(mu_);
    if (const VolRec* existing = find(req.name)) {
        // CSI idempotency: same name + same capacity -> the same volume.
        if (existing->capacity == cap) {
            out.volume.volume_id = req.name;
            out.volume.capacity_bytes = existing->capacity;
            out.volume.context = {{"squfs/image", existing->path}};
            return CsiStatus::ok();
        }
        return CsiStatus::err(CsiCode::AlreadyExists,
                              "volume exists with different capacity");
    }
    std::string err;
    if (Image::create(vol_path(req.name), cap, "csi-" + req.name, err) != 0)
        return CsiStatus::err(CsiCode::Internal, "mkimg failed: " + err);
    VolRec rec;
    rec.path = vol_path(req.name);
    rec.capacity = cap;
    vols_[req.name] = rec;
    out.volume.volume_id = req.name;
    out.volume.capacity_bytes = cap;
    out.volume.context = {{"squfs/image", rec.path}};
    return CsiStatus::ok();
}

CsiStatus CsiAdapter::delete_volume(const CsiDeleteVolumeRequest& req) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = vols_.find(req.volume_id);
    if (it == vols_.end()) return CsiStatus::ok(); // CSI idempotent delete
    if (!it->second.staged.empty() || !it->second.published.empty() ||
        !it->second.attached.empty())
        return CsiStatus::err(CsiCode::FailedPrecondition,
                              "volume still attached/staged/published");
    ::unlink(it->second.path.c_str());
    vols_.erase(it);
    return CsiStatus::ok();
}

CsiStatus CsiAdapter::create_snapshot(const CsiCreateSnapshotRequest& req,
                                      CsiCreateSnapshotResponse& out) {
    std::lock_guard<std::mutex> lk(mu_);
    const VolRec* rec = find(req.source_volume_id);
    if (!rec) return CsiStatus::err(CsiCode::NotFound, "no such volume");
    // Snapshot through the Fs layer (metadata consistency point, ADR-116).
    Image img;
    std::string err;
    if (img.open_rw(rec->path, err) != 0)
        return CsiStatus::err(CsiCode::Internal, "open failed: " + err);
    WalEngine wal(img);
    Fs fs(img, wal);
    if (fs.mount() != 0) return CsiStatus::err(CsiCode::Internal, "mount failed");
    int rc = fs.snapshot_create(req.name);
    if (rc != 0)
        return CsiStatus::err(rc == -EEXIST ? CsiCode::AlreadyExists : CsiCode::Internal,
                              "snapshot create failed");
    out.snapshot.snapshot_id = req.name;
    out.snapshot.source_volume_id = req.source_volume_id;
    out.snapshot.created_unix = static_cast<uint64_t>(::time(nullptr));
    out.snapshot.size_bytes = rec->capacity;
    return CsiStatus::ok();
}

CsiStatus CsiAdapter::delete_snapshot(const CsiDeleteSnapshotRequest& req) {
    std::lock_guard<std::mutex> lk(mu_);
    const VolRec* rec = find(req.volume_id);
    if (!rec) return CsiStatus::ok(); // idempotent
    Image img;
    std::string err;
    if (img.open_rw(rec->path, err) != 0)
        return CsiStatus::err(CsiCode::Internal, "open failed: " + err);
    WalEngine wal(img);
    Fs fs(img, wal);
    if (fs.mount() != 0) return CsiStatus::err(CsiCode::Internal, "mount failed");
    int rc = fs.snapshot_rm(req.snapshot_id);
    if (rc != 0 && rc != -ENOENT)
        return CsiStatus::err(CsiCode::Internal, "snapshot rm failed");
    return CsiStatus::ok();
}

CsiStatus CsiAdapter::list_volumes(const CsiListVolumesRequest& req,
                                   CsiListVolumesResponse& out) const {
    std::lock_guard<std::mutex> lk(mu_);
    out.entries.clear();
    for (const auto& kv : vols_) {
        CsiVolume v;
        v.volume_id = kv.first;
        v.capacity_bytes = kv.second.capacity;
        v.context = {{"squfs/image", kv.second.path}};
        out.entries.push_back(std::move(v));
        if (req.max_entries != 0 && out.entries.size() >= req.max_entries) break;
    }
    return CsiStatus::ok();
}

CsiStatus CsiAdapter::validate_volume_capabilities(
    const CsiValidateVolumeCapabilitiesRequest& req,
    CsiValidateVolumeCapabilitiesResponse& out) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (!find(req.volume_id)) {
        out.confirmed = false;
        out.message = "no such volume";
        return CsiStatus::err(CsiCode::NotFound, out.message);
    }
    for (const auto& c : req.capabilities) {
        const bool mode_ok =
            c.access_mode == CsiAccessMode::SingleNodeWriter ||
            c.access_mode == CsiAccessMode::SingleNodeReaderOnly ||
            c.access_mode == CsiAccessMode::MultiNodeReaderOnly;
        if (c.fs_type != "squfs" || !mode_ok) {
            out.confirmed = false;
            out.message = "unsupported capability";
            return CsiStatus::ok(); // spec: valid response, not confirmed
        }
    }
    out.confirmed = true;
    out.message = "confirmed";
    return CsiStatus::ok();
}

CsiStatus CsiAdapter::controller_get_capabilities(
    const CsiControllerGetCapabilitiesRequest&,
    CsiControllerGetCapabilitiesResponse& out) const {
    out.capabilities = {"CREATE_DELETE_VOLUME", "CREATE_DELETE_SNAPSHOT", "LIST_VOLUMES",
                        "PUBLISH_UNPUBLISH_VOLUME"};
    return CsiStatus::ok();
}

CsiStatus CsiAdapter::controller_publish_volume(const CsiControllerPublishVolumeRequest& req) {
    if (req.node_id.empty())
        return CsiStatus::err(CsiCode::InvalidArgument, "node_id empty");
    std::lock_guard<std::mutex> lk(mu_);
    VolRec* rec = find(req.volume_id) ? &vols_[req.volume_id] : nullptr;
    if (!rec) return CsiStatus::err(CsiCode::NotFound, "no such volume");
    rec->attached.insert(req.node_id); // idempotent set semantics
    return CsiStatus::ok();
}

CsiStatus CsiAdapter::controller_unpublish_volume(const CsiControllerUnpublishVolumeRequest& req) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = vols_.find(req.volume_id);
    if (it == vols_.end()) return CsiStatus::ok(); // idempotent
    if (req.node_id.empty()) it->second.attached.clear();
    else it->second.attached.erase(req.node_id);
    return CsiStatus::ok();
}

// ---------------------------------------------------------------- Node ----

CsiStatus CsiAdapter::node_stage_volume(const CsiNodeStageVolumeRequest& req) {
    if (req.staging_target_path.empty())
        return CsiStatus::err(CsiCode::InvalidArgument, "staging_target_path empty");
    std::lock_guard<std::mutex> lk(mu_);
    VolRec* rec = find(req.volume_id) ? &vols_[req.volume_id] : nullptr;
    if (!rec) return CsiStatus::err(CsiCode::NotFound, "no such volume");
    if (!image_usable(rec->path))
        return CsiStatus::err(CsiCode::Internal, "image failed validation");
    rec->staged.insert(req.staging_target_path);
    return CsiStatus::ok();
}

CsiStatus CsiAdapter::node_unstage_volume(const CsiNodeUnstageVolumeRequest& req) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = vols_.find(req.volume_id);
    if (it == vols_.end()) return CsiStatus::ok(); // idempotent
    it->second.staged.erase(req.staging_target_path);
    return CsiStatus::ok();
}

CsiStatus CsiAdapter::node_publish_volume(const CsiNodePublishVolumeRequest& req) {
    if (req.target_path.empty())
        return CsiStatus::err(CsiCode::InvalidArgument, "target_path empty");
    std::lock_guard<std::mutex> lk(mu_);
    VolRec* rec = find(req.volume_id) ? &vols_[req.volume_id] : nullptr;
    if (!rec) return CsiStatus::err(CsiCode::NotFound, "no such volume");
    if (req.readonly && req.capability.access_mode == CsiAccessMode::SingleNodeWriter)
        return CsiStatus::err(CsiCode::InvalidArgument, "readonly with writer capability");
    if (rec->staged.count(req.staging_target_path) == 0)
        return CsiStatus::err(CsiCode::FailedPrecondition, "volume not staged at path");
    // File target: expose the image through a symlink at target_path.
    struct stat st {};
    if (::lstat(req.target_path.c_str(), &st) == 0) {
        char linkbuf[4096];
        ssize_t n = ::readlink(req.target_path.c_str(), linkbuf, sizeof(linkbuf) - 1);
        if (n < 0) return CsiStatus::err(CsiCode::AlreadyExists, "target exists (not a symlink)");
        linkbuf[n] = '\0';
        if (linkbuf == rec->path) {
            rec->published.insert(req.target_path); // idempotent
            return CsiStatus::ok();
        }
        return CsiStatus::err(CsiCode::AlreadyExists, "target occupied by another volume");
    }
    const size_t slash = req.target_path.find_last_of('/');
    const std::string parent = slash == std::string::npos ? "." : req.target_path.substr(0, slash);
    if (int rc = mkdir_p(parent); rc != 0)
        return CsiStatus::err(CsiCode::Internal, "target parent mkdir failed");
    if (::symlink(rec->path.c_str(), req.target_path.c_str()) != 0)
        return CsiStatus::err(CsiCode::Internal, "symlink failed");
    rec->published.insert(req.target_path);
    return CsiStatus::ok();
}

CsiStatus CsiAdapter::node_unpublish_volume(const CsiNodeUnpublishVolumeRequest& req) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = vols_.find(req.volume_id);
    if (it == vols_.end()) return CsiStatus::ok(); // idempotent
    ::unlink(req.target_path.c_str());
    it->second.published.erase(req.target_path);
    return CsiStatus::ok();
}

CsiStatus CsiAdapter::node_get_info(const CsiNodeGetInfoRequest&,
                                    CsiNodeGetInfoResponse& out) const {
    out.node_id = node_id_;
    out.max_volumes_per_node = 64;
    return CsiStatus::ok();
}

CsiStatus CsiAdapter::node_get_capabilities(const CsiNodeGetCapabilitiesRequest&,
                                            CsiNodeGetCapabilitiesResponse& out) const {
    out.capabilities = {"STAGE_UNSTAGE_VOLUME", "GET_VOLUME_STATS"};
    return CsiStatus::ok();
}

CsiStatus CsiAdapter::node_get_volume_stats(const CsiNodeGetVolumeStatsRequest& req,
                                            CsiNodeGetVolumeStatsResponse& out) const {
    std::string path;
    uint64_t capacity = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        const VolRec* rec = find(req.volume_id);
        if (!rec) return CsiStatus::err(CsiCode::NotFound, "no such volume");
        if (rec->staged.empty() && rec->published.empty())
            return CsiStatus::err(CsiCode::FailedPrecondition, "volume not staged/published");
        path = rec->path;
        capacity = rec->capacity;
    }
    VerifyReport rep;
    if (verify_image_ro(path, rep) != 0 || !rep.ok)
        return CsiStatus::err(CsiCode::Internal, "verify failed: " + rep.error);
    uint64_t used = rep.meta_extents_used * SQUFS_EXTENT_BYTES;
    if (used > capacity) used = capacity;
    out.usage.capacity_bytes = capacity;
    out.usage.used_bytes = used;
    out.usage.available_bytes = capacity - used;
    return CsiStatus::ok();
}

} // namespace squfs
