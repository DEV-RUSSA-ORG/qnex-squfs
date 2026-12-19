// SPDX-License-Identifier: GPL-3.0
// test_csi — SQUFS CSI adapter contract (Stage 5, task e): Identity /
// Controller / Node RPCs over squfs images as file targets, hand-rolled IDL
// structures (no external CSI libraries). Covers the full lifecycle
// (CreateVolume -> Stage -> Publish -> live-data check through the file
// target -> Unpublish -> Unstage -> Delete), CSI idempotency and canonical
// error codes, snapshot RPCs, capability validation, and the explicit
// UNIMPLEMENTED controller-publish stub.
#include "squfs_csi.h"
#include "squfs01.h"
#include "squfs_image.h"
#include "test_util.h"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

using namespace squfs;

namespace {

bool is_link_to(const std::string& path, const std::string& want) {
    struct stat st {};
    if (::lstat(path.c_str(), &st) != 0) return false;
    if (!S_ISLNK(st.st_mode)) return false;
    char buf[4096];
    ssize_t n = ::readlink(path.c_str(), buf, sizeof(buf) - 1);
    if (n < 0) return false;
    buf[n] = '\0';
    return buf == want;
}

std::string read_through_target(const std::string& target, size_t len) {
    int fd = ::open(target.c_str(), O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    std::string out(len, '\0');
    CHECK(::read(fd, &out[0], len) == static_cast<ssize_t>(len));
    ::close(fd);
    return out;
}

} // namespace

int main() {
    crypto_init();
    const std::string dir = make_temp_dir("csi");
    const std::string bad_dir = dir + "/no-such-root";
    {
        CsiAdapter ad(dir, "creep-test");
        // ---- Identity ------------------------------------------------------
        CsiPluginInfo info;
        CHECK(ad.get_plugin_info({}, info).is_ok());
        CHECK(info.name == "squfs.csi.qnex.ai");
        CHECK(info.vendor_version == "1.0.0");
        CHECK(info.manifest.count("squfs-csi-contract") == 1);
        std::vector<CsiPluginCapability> pcaps;
        CHECK(ad.get_plugin_capabilities({}, pcaps).is_ok());
        CHECK(pcaps.size() == 2);
        CsiProbeResult pr;
        CHECK(ad.probe({}, pr).is_ok());
        CHECK(pr.ready);
        {
            CsiAdapter bad(bad_dir);
            CsiProbeResult bpr;
            CsiStatus st = bad.probe({}, bpr);
            CHECK(st.code == CsiCode::Unavailable);
            CHECK(!bpr.ready);
        }
        std::cout << "ok: identity (plugin info/caps/probe, bad root Unavailable)\n";

        // ---- Controller: CreateVolume semantics ----------------------------
        CsiCreateVolumeResponse cr;
        CHECK(ad.create_volume(CsiCreateVolumeRequest{"vol-a", 3 * 1024 * 1024, 0, {}, {}}, cr)
                  .is_ok());
        CHECK(cr.volume.volume_id == "vol-a");
        CHECK(cr.volume.capacity_bytes == 3 * 1024 * 1024); // MiB-aligned
        CHECK(cr.volume.context["squfs/image"] == dir + "/vol-a.img");
        CHECK(ad.volume_exists("vol-a"));
        CHECK(ad.volume_capacity("vol-a") == 3 * 1024 * 1024);
        {
            CsiCreateVolumeResponse r2;
            CHECK(ad.create_volume(CsiCreateVolumeRequest{"vol-a", 3 * 1024 * 1024, 0, {}, {}}, r2)
                      .is_ok()); // idempotent, same capacity
            CHECK(r2.volume.capacity_bytes == cr.volume.capacity_bytes);
            CsiStatus st = ad.create_volume(
                CsiCreateVolumeRequest{"vol-a", 5 * 1024 * 1024, 0, {}, {}}, r2);
            CHECK(st.code == CsiCode::AlreadyExists); // different capacity
            st = ad.create_volume(CsiCreateVolumeRequest{"bad name", 1, 0, {}, {}}, r2);
            CHECK(st.code == CsiCode::InvalidArgument);
            st = ad.create_volume(CsiCreateVolumeRequest{"vol-z", 0, 0, {}, {}}, r2);
            CHECK(st.code == CsiCode::InvalidArgument);
            st = ad.create_volume(
                CsiCreateVolumeRequest{"vol-z", 3 * 1024 * 1024, 2 * 1024 * 1024, {}, {}}, r2);
            CHECK(st.code == CsiCode::OutOfRange); // rounded 3MiB > limit 2MiB
        }
        CHECK(ad.create_volume(CsiCreateVolumeRequest{"vol-b", 1, 0, {}, {}}, cr).is_ok());
        CHECK(cr.volume.capacity_bytes == 2 * 1024 * 1024); // geometry floor
        std::cout << "ok: CreateVolume (round/idempotent/AlreadyExists/Invalid/OutOfRange)\n";

        // ---- ListVolumes -----------------------------------------------------
        CsiListVolumesResponse lv;
        CHECK(ad.list_volumes({}, lv).is_ok());
        CHECK(lv.entries.size() == 2);
        CHECK(lv.entries[0].volume_id == "vol-a"); // map order: deterministic
        CHECK(lv.entries[1].volume_id == "vol-b");
        CsiListVolumesResponse lv1;
        CHECK(ad.list_volumes(CsiListVolumesRequest{1}, lv1).is_ok());
        CHECK(lv1.entries.size() == 1);
        std::cout << "ok: ListVolumes (all + max_entries)\n";

        // ---- ValidateVolumeCapabilities --------------------------------------
        {
            CsiValidateVolumeCapabilitiesResponse vr;
            CHECK(ad.validate_volume_capabilities(
                      CsiValidateVolumeCapabilitiesRequest{"vol-a",
                                                           {{ "squfs", CsiAccessMode::SingleNodeWriter }}},
                      vr).is_ok());
            CHECK(vr.confirmed);
            CHECK(ad.validate_volume_capabilities(
                      CsiValidateVolumeCapabilitiesRequest{"vol-a",
                                                           {{ "ext4", CsiAccessMode::SingleNodeWriter }}},
                      vr).is_ok());
            CHECK(!vr.confirmed); // unsupported fs_type: valid response, not confirmed
            CsiStatus st = ad.validate_volume_capabilities(
                CsiValidateVolumeCapabilitiesRequest{"ghost", {{ "squfs", CsiAccessMode::SingleNodeWriter }}},
                vr);
            CHECK(st.code == CsiCode::NotFound);
        }
        CsiControllerGetCapabilitiesResponse cc;
        CHECK(ad.controller_get_capabilities({}, cc).is_ok());
        CHECK(cc.capabilities.size() == 4);
        CHECK(cc.capabilities[3] == std::string("PUBLISH_UNPUBLISH_VOLUME"));
        {
            CsiStatus st = ad.controller_publish_volume(CsiControllerPublishVolumeRequest{"vol-a", "", false});
            CHECK(st.code == CsiCode::InvalidArgument); // node_id empty
            st = ad.controller_publish_volume(CsiControllerPublishVolumeRequest{"ghost", "node-1", false});
            CHECK(st.code == CsiCode::NotFound);
            CHECK(ad.controller_publish_volume(CsiControllerPublishVolumeRequest{"vol-a", "node-1", false}).is_ok());
            CHECK(ad.attached_count("vol-a") == 1);
            CHECK(ad.controller_publish_volume(CsiControllerPublishVolumeRequest{"vol-a", "node-1", false}).is_ok());
            CHECK(ad.attached_count("vol-a") == 1); // idempotent
            CHECK(ad.controller_publish_volume(CsiControllerPublishVolumeRequest{"vol-a", "node-2", false}).is_ok());
            CHECK(ad.attached_count("vol-a") == 2);
            CHECK(ad.controller_unpublish_volume(CsiControllerUnpublishVolumeRequest{"vol-a", "node-1"}).is_ok());
            CHECK(ad.controller_unpublish_volume(CsiControllerUnpublishVolumeRequest{"vol-a", "node-1"}).is_ok()); // idem
            CHECK(ad.attached_count("vol-a") == 1);
            CHECK(ad.controller_unpublish_volume(CsiControllerUnpublishVolumeRequest{"vol-a", "node-2"}).is_ok());
            CHECK(ad.attached_count("vol-a") == 0);
            CHECK(ad.controller_unpublish_volume(CsiControllerUnpublishVolumeRequest{"ghost", "node-9"}).is_ok()); // idem
        }
        std::cout << "ok: ValidateVolumeCapabilities + controller caps + publish/unpublish contour\n";

        // ---- Node lifecycle (file targets) -----------------------------------
        const std::string stage_path = dir + "/stage/vol-a";
        const std::string target_a = dir + "/targets/vol-a";
        {
            CsiStatus st = ad.node_publish_volume(
                CsiNodePublishVolumeRequest{"vol-a", stage_path, target_a, {}, false});
            CHECK(st.code == CsiCode::FailedPrecondition); // not staged yet
            st = ad.node_stage_volume(
                CsiNodeStageVolumeRequest{"ghost", stage_path, {},});
            CHECK(st.code == CsiCode::NotFound);
            st = ad.node_stage_volume(CsiNodeStageVolumeRequest{"vol-a", "", {},});
            CHECK(st.code == CsiCode::InvalidArgument);
        }
        CHECK(ad.node_stage_volume(CsiNodeStageVolumeRequest{"vol-a", stage_path, {},}).is_ok());
        CHECK(ad.staged_count("vol-a") == 1);
        CHECK(ad.node_stage_volume(CsiNodeStageVolumeRequest{"vol-a", stage_path, {},}).is_ok());
        CHECK(ad.staged_count("vol-a") == 1); // idempotent set semantics
        CHECK(ad.node_publish_volume(CsiNodePublishVolumeRequest{"vol-a", stage_path, target_a,
                                                                 {}, false}).is_ok());
        CHECK(ad.published_count("vol-a") == 1);
        CHECK(is_link_to(target_a, dir + "/vol-a.img"));
        // the published file target is live: SQUFS01 magic readable through it
        const std::string magic = read_through_target(target_a, 8);
        CHECK(magic.size() == 8);
        CHECK(std::memcmp(magic.data(), SQUFS_MAGIC, 8) == 0);
        std::cout << "ok: Stage/Publish, file target exposes SQUFS01 magic\n";
        {
            // idempotent publish + occupied target + readonly/writer mismatch
            CHECK(ad.node_publish_volume(CsiNodePublishVolumeRequest{"vol-a", stage_path, target_a,
                                                                     {}, false}).is_ok());
            CsiStatus st = ad.node_publish_volume(CsiNodePublishVolumeRequest{"vol-b", "", target_a,
                                                                              {}, false});
            CHECK(st.code == CsiCode::FailedPrecondition); // vol-b not staged there...
            CHECK(ad.node_stage_volume(CsiNodeStageVolumeRequest{"vol-b", dir + "/stage/vol-b", {},})
                      .is_ok());
            st = ad.node_publish_volume(CsiNodePublishVolumeRequest{"vol-b", dir + "/stage/vol-b",
                                                                    target_a, {}, false});
            CHECK(st.code == CsiCode::AlreadyExists); // target occupied by vol-a
            CsiVolumeCapability ro_cap{"squfs", CsiAccessMode::SingleNodeReaderOnly};
            st = ad.node_publish_volume(CsiNodePublishVolumeRequest{"vol-a", stage_path,
                                                                    dir + "/targets/ro",
                                                                    ro_cap, true});
            CHECK(st.is_ok()); // readonly publish with reader-only capability
            CHECK(is_link_to(dir + "/targets/ro", dir + "/vol-a.img"));
        }
        std::cout << "ok: publish idempotency/occupied target/readonly\n";
        {
            CsiStatus st = ad.node_publish_volume(
                CsiNodePublishVolumeRequest{"vol-a", stage_path, dir + "/targets/bad", {},
                                            true});
            CHECK(st.code == CsiCode::InvalidArgument); // readonly + SingleNodeWriter
            (void)st;
        }
        CHECK(ad.node_unpublish_volume(CsiNodeUnpublishVolumeRequest{"vol-a", target_a}).is_ok());
        CHECK(!is_link_to(target_a, dir + "/vol-a.img"));
        struct stat st2 {};
        CHECK(::lstat(target_a.c_str(), &st2) != 0); // target removed
        CHECK(ad.node_unpublish_volume(CsiNodeUnpublishVolumeRequest{"vol-a", target_a}).is_ok());
        CHECK(ad.node_unstage_volume(CsiNodeUnstageVolumeRequest{"vol-a", stage_path}).is_ok());
        CHECK(ad.staged_count("vol-a") == 0);
        CHECK(ad.node_unstage_volume(CsiNodeUnstageVolumeRequest{"vol-a", stage_path}).is_ok());
        std::cout << "ok: Unpublish/Unstage idempotent inverses\n";

        // ---- DeleteVolume guards ----------------------------------------------
        CHECK(ad.node_stage_volume(CsiNodeStageVolumeRequest{"vol-a", stage_path, {},}).is_ok());
        CsiStatus st = ad.delete_volume(CsiDeleteVolumeRequest{"vol-a"});
        CHECK(st.code == CsiCode::FailedPrecondition); // still staged
        CHECK(ad.node_unstage_volume(CsiNodeUnstageVolumeRequest{"vol-a", stage_path}).is_ok());
        CHECK(ad.controller_publish_volume(CsiControllerPublishVolumeRequest{"vol-a", "node-1", false}).is_ok());
        st = ad.delete_volume(CsiDeleteVolumeRequest{"vol-a"});
        CHECK(st.code == CsiCode::FailedPrecondition); // still attached
        CHECK(ad.controller_unpublish_volume(CsiControllerUnpublishVolumeRequest{"vol-a", "node-1"}).is_ok());
        CHECK(ad.node_stage_volume(CsiNodeStageVolumeRequest{"vol-a", stage_path, {},}).is_ok());
        CHECK(ad.node_unstage_volume(CsiNodeUnstageVolumeRequest{"vol-a", stage_path}).is_ok());
        CHECK(ad.node_unpublish_volume(CsiNodeUnpublishVolumeRequest{"vol-a", dir + "/targets/ro"})
                  .is_ok());
        CHECK(ad.delete_volume(CsiDeleteVolumeRequest{"vol-a"}).is_ok());
        CHECK(!ad.volume_exists("vol-a"));
        CHECK(::access((dir + "/vol-a.img").c_str(), F_OK) != 0); // image removed
        CHECK(ad.delete_volume(CsiDeleteVolumeRequest{"vol-a"}).is_ok()); // idempotent
        CHECK(ad.delete_volume(CsiDeleteVolumeRequest{"never-was"}).is_ok());
        std::cout << "ok: DeleteVolume (guard, idempotent, image unlinked)\n";

        // ---- Snapshots over the controller -------------------------------------
        CsiCreateSnapshotResponse snp;
        CHECK(ad.create_snapshot(CsiCreateSnapshotRequest{"snap-1", "vol-b"}, snp).is_ok());
        CHECK(snp.snapshot.snapshot_id == "snap-1");
        CHECK(snp.snapshot.source_volume_id == "vol-b");
        CHECK(snp.snapshot.size_bytes == 2 * 1024 * 1024);
        st = ad.create_snapshot(CsiCreateSnapshotRequest{"snap-1", "vol-b"}, snp);
        CHECK(st.code == CsiCode::AlreadyExists);
        st = ad.create_snapshot(CsiCreateSnapshotRequest{"snap-x", "ghost"}, snp);
        CHECK(st.code == CsiCode::NotFound);
        CHECK(ad.delete_snapshot(CsiDeleteSnapshotRequest{"snap-1", "vol-b"}).is_ok());
        CHECK(ad.delete_snapshot(CsiDeleteSnapshotRequest{"snap-1", "vol-b"}).is_ok()); // idem
        CHECK(ad.delete_snapshot(CsiDeleteSnapshotRequest{"snap-x", "ghost"}).is_ok()); // idem
        std::cout << "ok: CreateSnapshot/DeleteSnapshot (Fs consistency points)\n";

        // ---- Node info/caps ------------------------------------------------------
        CsiNodeGetInfoResponse ni;
        CHECK(ad.node_get_info({}, ni).is_ok());
        CHECK(ni.node_id == "creep-test");
        CHECK(ni.max_volumes_per_node == 64);
        CsiNodeGetCapabilitiesResponse nc;
        CHECK(ad.node_get_capabilities({}, nc).is_ok());
        CHECK(nc.capabilities.size() == 2);
        CHECK(nc.capabilities[1] == std::string("GET_VOLUME_STATS"));
        std::cout << "ok: NodeGetInfo/NodeGetCapabilities\n";

        // ---- E2E kubelet-style cycle (release-audit wave) -------------------
        // CreateVolume -> ControllerPublish -> NodeStage -> NodePublish ->
        // byte-exact write/read through the published target -> Stats ->
        // NodeUnpublish -> NodeUnstage -> ControllerUnpublish -> DeleteVolume,
        // every step repeated to pin CSI idempotency.
        CsiCreateVolumeResponse kv;
        CHECK(ad.create_volume(CsiCreateVolumeRequest{"vol-k", 4 * 1024 * 1024, 0, {}, {}}, kv).is_ok());
        CHECK(kv.volume.capacity_bytes == 4 * 1024 * 1024);
        {
            CsiNodeGetVolumeStatsResponse sr;
            CsiStatus st = ad.node_get_volume_stats(CsiNodeGetVolumeStatsRequest{"vol-k", ""}, sr);
            CHECK(st.code == CsiCode::FailedPrecondition); // not staged/published yet
            st = ad.node_get_volume_stats(CsiNodeGetVolumeStatsRequest{"ghost", ""}, sr);
            CHECK(st.code == CsiCode::NotFound);
        }
        CHECK(ad.controller_publish_volume(CsiControllerPublishVolumeRequest{"vol-k", "creep-test", false}).is_ok());
        CHECK(ad.controller_publish_volume(CsiControllerPublishVolumeRequest{"vol-k", "creep-test", false}).is_ok());
        CHECK(ad.attached_count("vol-k") == 1);
        const std::string k_stage = dir + "/stage/vol-k";
        const std::string k_target = dir + "/targets/vol-k";
        CHECK(ad.node_stage_volume(CsiNodeStageVolumeRequest{"vol-k", k_stage, {},}).is_ok());
        CHECK(ad.node_stage_volume(CsiNodeStageVolumeRequest{"vol-k", k_stage, {},}).is_ok());
        CHECK(ad.staged_count("vol-k") == 1);
        CHECK(ad.node_publish_volume(CsiNodePublishVolumeRequest{"vol-k", k_stage, k_target, {}, false}).is_ok());
        CHECK(ad.node_publish_volume(CsiNodePublishVolumeRequest{"vol-k", k_stage, k_target, {}, false}).is_ok());
        CHECK(ad.published_count("vol-k") == 1);
        // data path through the published file target: raw extent write into
        // the image, then byte-exact read back through the symlinked target.
        {
            std::vector<uint8_t> want(8192);
            fill_pattern(want.data(), want.size(), 0xC51);
            squfs::Image img;
            std::string oerr;
            CHECK(img.open_rw(dir + "/vol-k.img", oerr) == 0);
            // data extent 1 of THIS image (past the root-dir extent 0), from
            // the superblock's own data_offset — never a fixed constant.
            const uint64_t off = img.info().sb.data_offset + SQUFS_EXTENT_BYTES;
            CHECK(img.write_at(off, want.data(), want.size()) == 0);
            img.close();
            int fd = ::open(k_target.c_str(), O_RDONLY | O_CLOEXEC);
            CHECK(fd >= 0);
            std::vector<uint8_t> got(8192);
            CHECK(::pread(fd, got.data(), got.size(), static_cast<off_t>(off)) ==
                  static_cast<ssize_t>(got.size()));
            ::close(fd);
            CHECK(got == want); // byte-exact through the published target
        }
        {
            CsiNodeGetVolumeStatsResponse sr;
            CHECK(ad.node_get_volume_stats(CsiNodeGetVolumeStatsRequest{"vol-k", k_stage}, sr).is_ok());
            CHECK(sr.usage.capacity_bytes == 4 * 1024 * 1024);
            CHECK(sr.usage.used_bytes >= SQUFS_EXTENT_BYTES);
            CHECK(sr.usage.used_bytes <= sr.usage.capacity_bytes);
            CHECK(sr.usage.available_bytes == sr.usage.capacity_bytes - sr.usage.used_bytes);
        }
        CHECK(ad.node_unpublish_volume(CsiNodeUnpublishVolumeRequest{"vol-k", k_target}).is_ok());
        CHECK(ad.node_unpublish_volume(CsiNodeUnpublishVolumeRequest{"vol-k", k_target}).is_ok());
        CHECK(ad.published_count("vol-k") == 0);
        CHECK(ad.node_unstage_volume(CsiNodeUnstageVolumeRequest{"vol-k", k_stage}).is_ok());
        CHECK(ad.node_unstage_volume(CsiNodeUnstageVolumeRequest{"vol-k", k_stage}).is_ok());
        CHECK(ad.staged_count("vol-k") == 0);
        CHECK(ad.controller_unpublish_volume(CsiControllerUnpublishVolumeRequest{"vol-k", "creep-test"}).is_ok());
        CHECK(ad.controller_unpublish_volume(CsiControllerUnpublishVolumeRequest{"vol-k", "creep-test"}).is_ok());
        CHECK(ad.attached_count("vol-k") == 0);
        CHECK(ad.delete_volume(CsiDeleteVolumeRequest{"vol-k"}).is_ok());
        CHECK(ad.delete_volume(CsiDeleteVolumeRequest{"vol-k"}).is_ok()); // idempotent
        CHECK(::access((dir + "/vol-k.img").c_str(), F_OK) != 0);
        std::cout << "ok: E2E kubelet cycle (publish->stage->publish-target->byte-exact->stats->unpublish chain)\n";
    }
    remove_tree(dir);
    std::cout << "TEST-CSI-SUMMARY: ALL PASS\n";
    return 0;
}
