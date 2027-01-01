// SPDX-License-Identifier: GPL-3.0
// test_grpc_e2e — release-audit wave: the REAL gRPC serving side of
// idl/squfs.proto (SqufsManager, package squfs.v1) end-to-end over a unix
// socket: GrpcManagerServer (protoc/grpc_cpp generated service) + a real
// grpc channel client. Covers every rpc of the contract (MkVolume/
// VerifyVolume/ListSnapshots/CreateSnapshot/DeleteSnapshot/RollbackSnapshot/
// Probe/TeleportExport/TeleportImport/RepStatus), contract-level error
// strings, a concurrent MkVolume fan-in, and a wire-level cross-check that
// the stage-5 codegen stub and the real protobuf codegen agree byte-for-byte
// on the golden vectors (0A 01 61 10 AC 02 for MkVolumeRequest{a,300}).
#include "squfs_grpc_server.h"
#include "squfs_grpc_stub.h"

#include "squfs.pb.h"
#include "squfs.grpc.pb.h"

#include "squfs01.h"
#include "squfs_fs.h"
#include "squfs_image.h"
#include "squfs_meta.h"
#include "squfs_wal.h"
#include "test_util.h"

#include <grpcpp/grpcpp.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <vector>
#include <unistd.h>

namespace {

constexpr const char* kSock = "/squfs-e2e.sock"; // inside the temp dir

template <typename F>
bool with_deadline(::grpc::ClientContext& ctx, F&& f) {
    ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(20));
    return f(&ctx);
}

bool eq_bytes(const std::string& a, const std::vector<uint8_t>& b) {
    return a.size() == b.size() && std::memcmp(a.data(), b.data(), a.size()) == 0;
}

void wire_cross_check() {
    // MkVolumeRequest{name="a", size_bytes=300} golden: 0A 01 61 10 AC 02
    {
        squfs::grpc::MkVolumeRequest stub_msg;
        stub_msg.name = "a";
        stub_msg.size_bytes = 300;
        std::vector<uint8_t> stub_wire;
        CHECK(squfs::grpc::grpc_wire_encode(stub_msg, stub_wire));
        const uint8_t golden[] = {0x0A, 0x01, 0x61, 0x10, 0xAC, 0x02};
        CHECK(stub_wire == std::vector<uint8_t>(golden, golden + sizeof(golden)));

        squfs::v1::MkVolumeRequest real_msg;
        real_msg.set_name("a");
        real_msg.set_size_bytes(300);
        std::string real_wire;
        CHECK(real_msg.SerializeToString(&real_wire));
        CHECK(eq_bytes(real_wire, stub_wire));

        squfs::v1::MkVolumeRequest rt;
        CHECK(rt.ParseFromString(real_wire));
        CHECK(rt.name() == "a" && rt.size_bytes() == 300 && rt.label().empty());
    }
    // Round-trip both directions on a fuller message: TeleportResponse.
    {
        squfs::grpc::TeleportResponse s;
        s.ok = true;
        s.manifest_b64 = "QUJD";
        s.cas_b64 = "e30=";
        s.digest_hex = "deadbeef";
        s.files = 7;
        std::vector<uint8_t> wire;
        CHECK(squfs::grpc::grpc_wire_encode(s, wire));
        squfs::v1::TeleportResponse r;
        CHECK(r.ParseFromArray(wire.data(), static_cast<int>(wire.size())));
        CHECK(r.ok() && r.manifest_b64() == "QUJD" && r.cas_b64() == "e30=" &&
              r.digest_hex() == "deadbeef" && r.files() == 7 && r.error().empty());
        // and back: protobuf -> stub decode
        std::string rw;
        CHECK(r.SerializeToString(&rw));
        squfs::grpc::TeleportResponse s2;
        std::string err;
        CHECK(squfs::grpc::grpc_wire_decode(s2, reinterpret_cast<const uint8_t*>(rw.data()), rw.size(), err));
        CHECK(s2.ok && s2.manifest_b64 == "QUJD" && s2.cas_b64 == "e30=" &&
              s2.digest_hex == "deadbeef" && s2.files == 7 && s2.error.empty());
    }
    std::cout << "ok: stub<->protobuf wire agreement (golden + round-trip)\n";
}

} // namespace

int main() {
    squfs::crypto_init();
    wire_cross_check();

    const std::string dir = make_temp_dir("grpc-e2e");
    const std::string sock = dir + kSock;
    squfs::GrpcManagerServer srv(dir, /*rep_n=*/1);
    std::string err;
    CHECK(srv.start("unix:" + sock, err) == 0);
    CHECK(srv.running());

    auto channel = ::grpc::CreateChannel("unix:" + sock, ::grpc::InsecureChannelCredentials());
    CHECK(channel);
    auto stub = squfs::v1::SqufsManager::NewStub(channel);
    CHECK(stub);

    // ---- RepStatus: configured group (rep_n=1 at construction), joins -------
    {
        ::grpc::ClientContext ctx;
        squfs::v1::RepStatusResponse resp;
        CHECK(with_deadline(ctx, [&](::grpc::ClientContext* c) {
            return stub->RepStatus(c, squfs::v1::RepStatusRequest(), &resp).ok();
        }));
        CHECK(resp.ok() && resp.configured() && resp.size() == 0);
        CHECK(srv.rep_join(1, "A", "", err) == 0);
        CHECK(srv.rep_join(2, "B", "", err) == 0);
        CHECK(srv.rep_join(3, "Observer", "", err) == 0);
        ::grpc::ClientContext ctx2;
        squfs::v1::RepStatusResponse resp2;
        CHECK(with_deadline(ctx2, [&](::grpc::ClientContext* c) {
            return stub->RepStatus(c, squfs::v1::RepStatusRequest(), &resp2).ok();
        }));
        CHECK(resp2.ok() && resp2.configured());
        CHECK(resp2.size() == 3);
        CHECK(resp2.quorum() == 2);
        CHECK(resp2.membership_epoch() >= 1);
        CHECK(resp2.members_size() == 3);
        CHECK(resp2.members(0).id() == 1 && resp2.members(0).plane() == "A");
        CHECK(resp2.members(1).plane() == "B");
        CHECK(resp2.members(2).plane() == "Observer");
        // group is at capacity (2N+1 = 3): a 4th join is refused
        CHECK(srv.rep_join(4, "A", "", err) != 0);
        std::cout << "ok: RepStatus (configured group, members, quorum, capacity)\n";
    }

    // ---- MkVolume -> file appears; geometry reported ------------------------
    {
        ::grpc::ClientContext ctx;
        squfs::v1::MkVolumeResponse resp;
        squfs::v1::MkVolumeRequest req;
        req.set_name("e2e");
        req.set_size_bytes(8 * 1024 * 1024);
        req.set_label("grpc-e2e");
        CHECK(with_deadline(ctx, [&](::grpc::ClientContext* c) {
            return stub->MkVolume(c, req, &resp).ok();
        }));
        CHECK(resp.ok());
        CHECK(resp.quantum_bytes() == squfs::SQUFS_QUANTUM_BYTES);
        CHECK(resp.extent_bytes() == squfs::SQUFS_EXTENT_BYTES);
        struct stat st {};
        CHECK(::stat((dir + "/e2e.img").c_str(), &st) == 0);
        CHECK(static_cast<uint64_t>(st.st_size) == 8 * 1024 * 1024);
        // invalid name: contract-level error, gRPC status stays OK
        ::grpc::ClientContext ctx2;
        squfs::v1::MkVolumeResponse bad;
        squfs::v1::MkVolumeRequest badreq;
        badreq.set_name("bad name");
        badreq.set_size_bytes(1024);
        CHECK(with_deadline(ctx2, [&](::grpc::ClientContext* c) {
            return stub->MkVolume(c, badreq, &bad).ok();
        }));
        CHECK(!bad.ok() && bad.error() == "invalid volume name");
        std::cout << "ok: MkVolume (image on disk, geometry, invalid name)\n";
    }

    // ---- Probe: image + system scan -----------------------------------------
    {
        ::grpc::ClientContext ctx;
        squfs::v1::ProbeResponse resp;
        squfs::v1::ProbeRequest req;
        req.set_volume("e2e");
        CHECK(with_deadline(ctx, [&](::grpc::ClientContext* c) {
            return stub->Probe(c, req, &resp).ok();
        }));
        CHECK(resp.ok());
        CHECK(resp.probe_json().find("SQUFS01") != std::string::npos);
        ::grpc::ClientContext ctx2;
        squfs::v1::ProbeResponse sys;
        squfs::v1::ProbeRequest sreq;
        sreq.set_system(true);
        CHECK(with_deadline(ctx2, [&](::grpc::ClientContext* c) {
            return stub->Probe(c, sreq, &sys).ok();
        }));
        CHECK(sys.ok() && !sys.probe_json().empty());
        std::cout << "ok: Probe (image + system scan)\n";
    }

    // ---- VerifyVolume ---------------------------------------------------------
    {
        ::grpc::ClientContext ctx;
        squfs::v1::VerifyVolumeResponse resp;
        squfs::v1::VerifyVolumeRequest req;
        req.set_name("e2e");
        CHECK(with_deadline(ctx, [&](::grpc::ClientContext* c) {
            return stub->VerifyVolume(c, req, &resp).ok();
        }));
        CHECK(resp.ok() && resp.root_ok() && resp.total_bytes() == 8 * 1024 * 1024 &&
              resp.meta_errors() == 0);
        ::grpc::ClientContext ctx2;
        squfs::v1::VerifyVolumeResponse ghost;
        squfs::v1::VerifyVolumeRequest greq;
        greq.set_name("ghost");
        CHECK(with_deadline(ctx2, [&](::grpc::ClientContext* c) {
            return stub->VerifyVolume(c, greq, &ghost).ok();
        }));
        CHECK(!ghost.ok() && ghost.error() == "no such volume");
        std::cout << "ok: VerifyVolume (clean volume, unknown volume)\n";
    }

    // ---- Snapshot lifecycle -----------------------------------------------------
    {
        auto snap_call = [&](const char* method, const std::string& name,
                             squfs::v1::SnapshotResponse& resp) {
            ::grpc::ClientContext ctx;
            squfs::v1::SnapshotRequest req;
            req.set_volume("e2e");
            req.set_name(name);
            return with_deadline(ctx, [&](::grpc::ClientContext* c) {
                if (std::strcmp(method, "create") == 0) return stub->CreateSnapshot(c, req, &resp).ok();
                if (std::strcmp(method, "delete") == 0) return stub->DeleteSnapshot(c, req, &resp).ok();
                return stub->RollbackSnapshot(c, req, &resp).ok();
            });
        };
        squfs::v1::SnapshotResponse resp;
        CHECK(snap_call("create", "s1", resp) && resp.ok());
        CHECK(snap_call("create", "s1", resp) && !resp.ok()); // duplicate
        {
            ::grpc::ClientContext ctx;
            squfs::v1::ListSnapshotsResponse lr;
            squfs::v1::ListSnapshotsRequest lreq;
            lreq.set_volume("e2e");
            CHECK(with_deadline(ctx, [&](::grpc::ClientContext* c) {
                return stub->ListSnapshots(c, lreq, &lr).ok();
            }));
            CHECK(lr.ok() && lr.snapshots_size() == 1 && lr.snapshots(0).name() == "s1");
        }
        CHECK(snap_call("rollback", "s1", resp) && resp.ok());
        CHECK(snap_call("delete", "s1", resp) && resp.ok());
        CHECK(snap_call("delete", "s1", resp) && resp.ok()); // idempotent rm
        {
            ::grpc::ClientContext ctx;
            squfs::v1::ListSnapshotsResponse lr;
            squfs::v1::ListSnapshotsRequest lreq;
            lreq.set_volume("e2e");
            CHECK(with_deadline(ctx, [&](::grpc::ClientContext* c) {
                return stub->ListSnapshots(c, lreq, &lr).ok();
            }));
            CHECK(lr.ok() && lr.snapshots_size() == 0);
        }
        {
            ::grpc::ClientContext ctx;
            squfs::v1::SnapshotResponse gr;
            squfs::v1::SnapshotRequest req;
            req.set_volume("ghost");
            req.set_name("x");
            CHECK(with_deadline(ctx, [&](::grpc::ClientContext* c) {
                return stub->CreateSnapshot(c, req, &gr).ok();
            }));
            CHECK(!gr.ok() && gr.error() == "no such volume");
        }
        std::cout << "ok: snapshots (create/list/rollback/delete, idempotent rm, unknown volume)\n";
    }

    // ---- Teleport export -> import round-trip over the socket -------------------
    // Give the volume real content first (namespace + raw quantum writes, the
    // same pattern test_mtele uses), so the CAS bundle is non-empty.
    {
        squfs::Image img, raw;
        std::string oerr;
        CHECK(img.open_rw(dir + "/e2e.img", oerr) == 0);
        CHECK(raw.open_rw(dir + "/e2e.img", oerr) == 0);
        squfs::WalEngine wal(img);
        squfs::Fs fs(img, wal);
        CHECK(fs.mount() == 0);
        CHECK(fs.create("/hello", 0644) == 0);
        CHECK(fs.truncate("/hello", 8192) == 0);
        squfs::InodeV1 stt {};
        CHECK(fs.stat("/hello", stt) == 0);
        std::vector<uint8_t> buf(squfs::SQUFS_QUANTUM_BYTES);
        fill_pattern(buf.data(), buf.size(), 0x5EED);
        const uint32_t ext = stt.extents[0];
        const uint64_t aq = static_cast<uint64_t>(ext) * squfs::SQUFS_QUANTA_PER_EXT;
        CHECK(raw.write_at(fs.data_offset() + aq * squfs::SQUFS_QUANTUM_BYTES, buf.data(), buf.size()) == 0);
        img.close();
        raw.close();
    }
    {
        ::grpc::ClientContext ctx;
        squfs::v1::TeleportResponse exp;
        squfs::v1::TeleportRequest ereq;
        ereq.set_volume("e2e");
        CHECK(with_deadline(ctx, [&](::grpc::ClientContext* c) {
            return stub->TeleportExport(c, ereq, &exp).ok();
        }));
        CHECK(exp.ok());
        CHECK(exp.manifest_b64().size() > 8);
        CHECK(exp.digest_hex().size() == 64);
        CHECK(exp.files() == 1);
        CHECK(exp.cas_b64().find("\"addr\":") != std::string::npos); // non-empty bundle
        // import into a second volume created over the same channel
        {
            ::grpc::ClientContext mctx;
            squfs::v1::MkVolumeResponse mk;
            squfs::v1::MkVolumeRequest mreq;
            mreq.set_name("e2e-copy");
            mreq.set_size_bytes(8 * 1024 * 1024);
            CHECK(with_deadline(mctx, [&](::grpc::ClientContext* c) {
                return stub->MkVolume(c, mreq, &mk).ok();
            }));
            CHECK(mk.ok());
        }
        ::grpc::ClientContext ictx;
        squfs::v1::TeleportResponse imp;
        squfs::v1::TeleportRequest ireq;
        ireq.set_volume("e2e-copy");
        ireq.set_manifest_b64(exp.manifest_b64());
        ireq.set_cas_b64(exp.cas_b64());
        CHECK(with_deadline(ictx, [&](::grpc::ClientContext* c) {
            return stub->TeleportImport(c, ireq, &imp).ok();
        }));
        if (!imp.ok()) std::cout << "DEBUG import error: " << imp.error() << "\n";
        CHECK(imp.ok());
        CHECK(imp.digest_hex() == exp.digest_hex());
        CHECK(imp.files() == exp.files());
        // the imported copy serves the same bytes through the data path
        {
            squfs::Image img;
            std::string oerr;
            CHECK(img.open_ro(dir + "/e2e-copy.img", oerr) == 0);
            squfs::WalEngine wal(img);
            squfs::Fs fs(img, wal);
            CHECK(fs.mount() == 0);
            squfs::InodeV1 stt {};
            CHECK(fs.stat("/hello", stt) == 0);
            CHECK(stt.size == 8192);
            const uint64_t aq = static_cast<uint64_t>(stt.extents[0]) * squfs::SQUFS_QUANTA_PER_EXT;
            std::vector<uint8_t> got(squfs::SQUFS_QUANTUM_BYTES);
            CHECK(img.read_at(fs.data_offset() + aq * squfs::SQUFS_QUANTUM_BYTES, got.data(), got.size()) == 0);
            std::vector<uint8_t> want(squfs::SQUFS_QUANTUM_BYTES);
            fill_pattern(want.data(), want.size(), 0x5EED);
            CHECK(got == want);
            img.close();
        }
        // corrupt a CAS payload digest: import must refuse (byte-level honesty)
        {
            std::string tampered = exp.cas_b64();
            const size_t pos = tampered.find("\"addr\":\"");
            CHECK(pos != std::string::npos);
            tampered[pos + 9] = 'f'; // break the hex digest
            ::grpc::ClientContext tctx;
            squfs::v1::TeleportResponse timp;
            squfs::v1::TeleportRequest treq;
            treq.set_volume("e2e-copy");
            treq.set_manifest_b64(exp.manifest_b64());
            treq.set_cas_b64(tampered);
            CHECK(with_deadline(tctx, [&](::grpc::ClientContext* c) {
                return stub->TeleportImport(c, treq, &timp).ok();
            }));
            CHECK(!timp.ok());
        }
        std::cout << "ok: teleport (export -> import, content match, digest-mismatch refusal)\n";
    }

    // ---- Concurrent MkVolume fan-in (server-side thread safety) -----------------
    {
        std::vector<std::thread> ths;
        std::vector<int> rc(5, 1);
        for (int i = 0; i < 5; ++i) {
            ths.emplace_back([&, i] {
                ::grpc::ClientContext ctx;
                squfs::v1::MkVolumeResponse resp;
                squfs::v1::MkVolumeRequest req;
                req.set_name("fan" + std::to_string(i));
                req.set_size_bytes(2 * 1024 * 1024);
                rc[i] = with_deadline(ctx, [&](::grpc::ClientContext* c) {
                    return stub->MkVolume(c, req, &resp).ok() && resp.ok();
                }) ? 0 : 1;
            });
        }
        for (auto& t : ths) t.join();
        for (int i = 0; i < 5; ++i) {
            CHECK(rc[i] == 0);
            struct stat st {};
            CHECK(::stat((dir + "/fan" + std::to_string(i) + ".img").c_str(), &st) == 0);
        }
        std::cout << "ok: concurrent MkVolume fan-in 5x\n";
    }

    srv.stop();
    CHECK(!srv.running());
    remove_tree(dir);
    std::cout << "TEST-GRPC-E2E-SUMMARY: ALL PASS\n";
    return 0;
}
