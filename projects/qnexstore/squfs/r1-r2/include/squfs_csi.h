// SPDX-License-Identifier: GPL-3.0
// SQUFS CSI adapter contract (Stage 5, task e): a CSI v1-shaped plugin over
// squfs images as file targets, with hand-rolled IDL structures (no external
// CSI/protobuf libraries — same toolchain constraint as the gRPC contract,
// ADR-121). Volumes are SQUFS01 images under the adapter root; NodeStage
// verifies the image, NodePublish exposes it as a filesystem target (a file
// target: symlink <target_path> -> <image>), NodeUnpublish/Unstage are the
// exact inverses. All RPCs are deterministic and errno-stable so the contract
// tests pin behavior byte-for-byte.
//
// Coverage: Identity {GetPluginInfo, GetPluginCapabilities, Probe},
// Controller {CreateVolume, DeleteVolume, CreateSnapshot, DeleteSnapshot,
// ListVolumes, ValidateVolumeCapabilities, ControllerGetCapabilities},
// Node {NodeStageVolume, NodeUnstageVolume, NodePublishVolume,
// NodeUnpublishVolume, NodeGetInfo, NodeGetCapabilities}.
// ControllerPublishVolume/ControllerUnpublishVolume remain explicit
// UNIMPLEMENTED stubs (file targets publish on the node).
#pragma once
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace squfs {

// Canonical CSI status codes (grpc mapping documented per value).
enum class CsiCode : uint32_t {
    Ok = 0,
    Unknown = 2,
    InvalidArgument = 3,
    DeadlineExceeded = 4,
    NotFound = 5,
    AlreadyExists = 6,
    PermissionDenied = 7,
    ResourceExhausted = 8,
    FailedPrecondition = 9,
    OutOfRange = 11,
    Unimplemented = 12,
    Internal = 13,
    Unavailable = 14,
    Unauthenticated = 16,
};

struct CsiStatus {
    CsiCode code = CsiCode::Ok;
    std::string message;
    static CsiStatus ok() { return {}; }
    static CsiStatus err(CsiCode c, const std::string& m) { return {c, m}; }
    bool is_ok() const { return code == CsiCode::Ok; }
};

enum class CsiAccessMode : uint32_t {
    Unknown = 0,
    SingleNodeWriter = 1,
    SingleNodeReaderOnly = 2,
    MultiNodeReaderOnly = 3,
    MultiNodeSingleWriter = 4,
    MultiNodeMultiWriter = 5,
};

// Hand-rolled IDL: VolumeCapability{mount{fs_type}, access_mode}.
struct CsiVolumeCapability {
    std::string fs_type = "squfs"; // mount.fs_type
    CsiAccessMode access_mode = CsiAccessMode::SingleNodeWriter;
};

struct CsiVolume {
    std::string volume_id;
    uint64_t capacity_bytes = 0;
    std::map<std::string, std::string> context; // e.g. squfs/image path
};

struct CsiSnapshot {
    std::string snapshot_id;
    std::string source_volume_id;
    uint64_t created_unix = 0;
    uint64_t size_bytes = 0;
};

// ---- request/response structs (per-RPC, CSI field naming) ----

struct CsiGetPluginInfoRequest {};
struct CsiPluginInfo {
    std::string name;
    std::string vendor_version;
    std::map<std::string, std::string> manifest;
};
struct CsiGetPluginCapabilitiesRequest {};
struct CsiPluginCapability {
    enum class Service : uint32_t { Controller = 1, Node = 2 };
    Service service = Service::Controller;
};
struct CsiProbeRequest {};
struct CsiProbeResult {
    bool ready = false;
    std::string message;
};

struct CsiCreateVolumeRequest {
    std::string name;
    uint64_t capacity_required_bytes = 0;
    uint64_t capacity_limit_bytes = 0;
    CsiVolumeCapability capability{};
    std::map<std::string, std::string> parameters;
};
struct CsiCreateVolumeResponse {
    CsiVolume volume;
};

struct CsiDeleteVolumeRequest {
    std::string volume_id;
};
struct CsiCreateSnapshotRequest {
    std::string name;
    std::string source_volume_id;
};
struct CsiCreateSnapshotResponse {
    CsiSnapshot snapshot;
};
struct CsiDeleteSnapshotRequest {
    std::string snapshot_id;
    std::string volume_id;
};
struct CsiListVolumesRequest {
    uint32_t max_entries = 0; // 0 = all
};
struct CsiListVolumesResponse {
    std::vector<CsiVolume> entries;
};
struct CsiValidateVolumeCapabilitiesRequest {
    std::string volume_id;
    std::vector<CsiVolumeCapability> capabilities;
};
struct CsiValidateVolumeCapabilitiesResponse {
    bool confirmed = false;
    std::string message;
};
struct CsiControllerGetCapabilitiesRequest {};
struct CsiControllerGetCapabilitiesResponse {
    std::vector<const char*> capabilities; // CREATE_DELETE_VOLUME, ...
};

// ControllerPublish/Unpublish: the controller-side attachment bookkeeping.
// File targets publish on the node (NodePublish), so the controller RPCs
// record/erase the node attachment — the kubelet-visible attach contour.
struct CsiControllerPublishVolumeRequest {
    std::string volume_id;
    std::string node_id;
    bool readonly = false;
};
struct CsiControllerPublishVolumeResponse {};
struct CsiControllerUnpublishVolumeRequest {
    std::string volume_id;
    std::string node_id;
};

struct CsiNodeStageVolumeRequest {
    std::string volume_id;
    std::string staging_target_path;
    CsiVolumeCapability capability{};
};
struct CsiNodeUnstageVolumeRequest {
    std::string volume_id;
    std::string staging_target_path;
};
struct CsiNodePublishVolumeRequest {
    std::string volume_id;
    std::string staging_target_path;
    std::string target_path;
    CsiVolumeCapability capability{};
    bool readonly = false;
};
struct CsiNodeUnpublishVolumeRequest {
    std::string volume_id;
    std::string target_path;
};
struct CsiNodeGetInfoRequest {};
struct CsiNodeGetInfoResponse {
    std::string node_id;
    uint64_t max_volumes_per_node = 0;
};
struct CsiNodeGetCapabilitiesRequest {};
struct CsiNodeGetCapabilitiesResponse {
    std::vector<const char*> capabilities;
};

// NodeGetVolumeStats: usage of a staged/published volume (capacity from the
// adapter record, used/available from the rev1 extent allocation bitmap via
// the read-only verify pass).
struct CsiVolumeUsage {
    uint64_t capacity_bytes = 0;
    uint64_t used_bytes = 0;
    uint64_t available_bytes = 0;
};
struct CsiNodeGetVolumeStatsRequest {
    std::string volume_id;
    std::string staging_target_path; // may be empty when published only
};
struct CsiNodeGetVolumeStatsResponse {
    CsiVolumeUsage usage;
};

class CsiAdapter {
public:
    // root owns the volume images (<root>/<volume_id>.img). node_id is
    // reported by NodeGetInfo.
    explicit CsiAdapter(std::string root, std::string node_id = "squfs-node");
    ~CsiAdapter();
    CsiAdapter(const CsiAdapter&) = delete;
    CsiAdapter& operator=(const CsiAdapter&) = delete;

    const std::string& root() const { return root_; }

    // ---- Identity ----
    CsiStatus get_plugin_info(const CsiGetPluginInfoRequest&, CsiPluginInfo&) const;
    CsiStatus get_plugin_capabilities(const CsiGetPluginCapabilitiesRequest&,
                                      std::vector<CsiPluginCapability>&) const;
    CsiStatus probe(const CsiProbeRequest&, CsiProbeResult&) const;

    // ---- Controller ----
    CsiStatus create_volume(const CsiCreateVolumeRequest&, CsiCreateVolumeResponse&);
    CsiStatus delete_volume(const CsiDeleteVolumeRequest&);
    CsiStatus create_snapshot(const CsiCreateSnapshotRequest&, CsiCreateSnapshotResponse&);
    CsiStatus delete_snapshot(const CsiDeleteSnapshotRequest&);
    CsiStatus list_volumes(const CsiListVolumesRequest&, CsiListVolumesResponse&) const;
    CsiStatus validate_volume_capabilities(const CsiValidateVolumeCapabilitiesRequest&,
                                           CsiValidateVolumeCapabilitiesResponse&) const;
    CsiStatus controller_get_capabilities(const CsiControllerGetCapabilitiesRequest&,
                                          CsiControllerGetCapabilitiesResponse&) const;
    // Controller-side attachment bookkeeping for file targets: the working
    // ControllerPublish/Unpublish contour (idempotent; attachments are the
    // record a kubelet attach flow expects before NodeStage).
    CsiStatus controller_publish_volume(const CsiControllerPublishVolumeRequest&);
    CsiStatus controller_unpublish_volume(const CsiControllerUnpublishVolumeRequest&);

    // ---- Node ----
    CsiStatus node_stage_volume(const CsiNodeStageVolumeRequest&);
    CsiStatus node_unstage_volume(const CsiNodeUnstageVolumeRequest&);
    CsiStatus node_publish_volume(const CsiNodePublishVolumeRequest&);
    CsiStatus node_unpublish_volume(const CsiNodeUnpublishVolumeRequest&);
    CsiStatus node_get_info(const CsiNodeGetInfoRequest&, CsiNodeGetInfoResponse&) const;
    CsiStatus node_get_capabilities(const CsiNodeGetCapabilitiesRequest&,
                                    CsiNodeGetCapabilitiesResponse&) const;
    CsiStatus node_get_volume_stats(const CsiNodeGetVolumeStatsRequest&,
                                    CsiNodeGetVolumeStatsResponse&) const;

    // ---- introspection for tests/probe ----
    bool volume_exists(const std::string& volume_id) const;
    uint64_t volume_capacity(const std::string& volume_id) const;
    size_t staged_count(const std::string& volume_id) const;
    size_t published_count(const std::string& volume_id) const;
    size_t attached_count(const std::string& volume_id) const;

private:
    struct VolRec {
        std::string path;
        uint64_t capacity = 0;
        std::set<std::string> attached;   // controller-side attachments (node ids)
        std::set<std::string> staged;
        std::set<std::string> published;
    };
    std::string vol_path(const std::string& volume_id) const;
    static bool valid_volume_name(const std::string& name);
    const VolRec* find(const std::string& volume_id) const;

    std::string root_;
    std::string node_id_;
    mutable std::mutex mu_;
    std::map<std::string, VolRec> vols_; // in-memory contract state (paths on disk)
};

} // namespace squfs
