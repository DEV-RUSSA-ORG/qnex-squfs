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
        CHECK(cc.capabilities.size() == 3);
        CHECK(ad.controller_publish_volume("vol-a").code == CsiCode::Unimplemented);
        std::cout << "ok: ValidateVolumeCapabilities + controller caps + publish stub\n";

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
        std::cout << "ok: NodeGetInfo/NodeGetCapabilities\n";
    }
    remove_tree(dir);
    std::cout << "TEST-CSI-SUMMARY: ALL PASS\n";
    return 0;
}
