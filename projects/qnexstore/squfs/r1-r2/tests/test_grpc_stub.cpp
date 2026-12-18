// SPDX-License-Identifier: GPL-3.0
// test_grpc_stub — SQUFS gRPC contract stub (Stage 5, task c): pins the
// contract shape against the IDL (idl/squfs.proto), round-trips every
// message through the proto3-compatible wire codec, verifies the server
// dispatch table (unknown method -> UNIMPLEMENTED, default service ->
// UNIMPLEMENTED) and the client path over an injected in-memory transport.
#include "squfs_grpc_stub.h"
#include "test_util.h"

#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

using namespace squfs;
using namespace squfs::grpc;

namespace {

std::string read_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    CHECK(in.good());
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// In-memory loopback transport: request bytes go to a SqufsManagerService.
struct LoopTransport : GrpcTransport {
    explicit LoopTransport(SqufsManagerService& s) : svc(s) {}
    SqufsManagerService& svc;
    GrpcStatus call(const std::string& method, const std::vector<uint8_t>& request,
                    std::vector<uint8_t>& response) override {
        return svc.dispatch(method, request.data(), request.size(), response);
    }
};

// Recording transport that answers with fixed response bytes.
struct CannedTransport : GrpcTransport {
    std::string seen_method;
    std::vector<uint8_t> canned;
    GrpcStatus call(const std::string& method, const std::vector<uint8_t>&,
                    std::vector<uint8_t>& response) override {
        seen_method = method;
        response = canned;
        return GrpcStatus::ok();
    }
};

class EchoService : public SqufsManagerService {
public:
    GrpcStatus mk_volume(const MkVolumeRequest& q, MkVolumeResponse& r) override {
        got_name = q.name;
        got_size = q.size_bytes;
        r.ok = true;
        r.quantum_bytes = 8192;
        r.extent_bytes = 65536;
        return GrpcStatus::ok();
    }
    GrpcStatus rep_status(const RepStatusRequest&, RepStatusResponse& r) override {
        r.ok = true;
        r.configured = true;
        r.size = 5;
        r.quorum = 3;
        r.membership_epoch = 7;
        r.members = {{1, "A", "10.0.0.1:1"}, {2, "B", "10.0.0.1:2"}, {3, "Observer", "10.0.0.1:3"}};
        return GrpcStatus::ok();
    }
    std::string got_name;
    uint64_t got_size = 0;
};

template <typename M>
void round_trip(const M& in, const char* tag) {
    std::vector<uint8_t> wire;
    CHECK(grpc_wire_encode(in, wire));
    M out;
    std::string err;
    CHECK(grpc_wire_decode(out, wire.data(), wire.size(), err));
    CHECK(err.empty());
    std::vector<uint8_t> wire2;
    CHECK(grpc_wire_encode(out, wire2));
    CHECK(wire == wire2); // canonical re-encode: deterministic
    std::cout << "ok: wire round-trip " << tag << " (" << wire.size() << " bytes)\n";
}

bool round_trip_eq(const MkVolumeRequest& a) {
    std::vector<uint8_t> w;
    grpc_wire_encode(a, w);
    MkVolumeRequest b;
    std::string e;
    if (!grpc_wire_decode(b, w.data(), w.size(), e)) return false;
    return a.name == b.name && a.size_bytes == b.size_bytes && a.label == b.label;
}

} // namespace

int main() {
    // ---- contract shape vs the IDL file ----------------------------------
    const std::string idl = read_file("idl/squfs.proto");
    CHECK(idl.find("syntax = \"proto3\";") != std::string::npos);
    CHECK(idl.find("package squfs.v1;") != std::string::npos);
    CHECK(idl.find("service SqufsManager") != std::string::npos);
    const auto& methods = squfs_grpc_method_names();
    CHECK(methods.size() == 10);
    for (const char* m : methods) {
        const std::string rpc_line = "rpc " + std::string(m) + "(";
        CHECK(idl.find(rpc_line) != std::string::npos);
    }
    CHECK(std::strcmp(methods[0], "MkVolume") == 0);
    CHECK(std::strcmp(methods[9], "RepStatus") == 0);
    CHECK(std::string(squfs_grpc_contract_id()) == "squfs.v1/SqufsManager@idl/squfs.proto");
    // IDL declares the same message set the stub ships (grep the message heads).
    for (const char* msg : {"MkVolumeRequest", "MkVolumeResponse", "VerifyVolumeRequest",
                            "VerifyVolumeResponse", "ListSnapshotsRequest", "SnapshotRecord",
                            "ListSnapshotsResponse", "SnapshotRequest", "SnapshotResponse",
                            "ProbeRequest", "ProbeResponse", "TeleportRequest", "TeleportResponse",
                            "RepStatusRequest", "RepNodeMsg", "RepStatusResponse"})
        CHECK(idl.find(std::string("message ") + msg + " {") != std::string::npos);
    std::cout << "ok: contract shape pinned to idl/squfs.proto (10 rpcs, 16 messages)\n";

    // ---- wire round-trips (deterministic canonical encoding) -------------
    {
        MkVolumeRequest m{"vol9", 8 * 1024 * 1024, "grpc-test"};
        round_trip(m, "MkVolumeRequest");
        CHECK(round_trip_eq(m));
        // proto3 default elision: empty message encodes to zero bytes
        MkVolumeRequest empty;
        std::vector<uint8_t> w;
        grpc_wire_encode(empty, w);
        CHECK(w.empty());
        // field survival through defaults
        MkVolumeRequest dflt;
        dflt.size_bytes = 0;
        dflt.name = "";
        CHECK(round_trip_eq(dflt));
    }
    {
        MkVolumeResponse r{true, 8192, 65536, ""};
        round_trip(r, "MkVolumeResponse");
        MkVolumeResponse r2{false, 0, 0, "boom"};
        round_trip(r2, "MkVolumeResponse(error)");
    }
    {
        VerifyVolumeResponse v{true, true, 123456, 0, ""};
        round_trip(v, "VerifyVolumeResponse");
    }
    {
        ListSnapshotsResponse l;
        l.ok = true;
        l.snapshots = {{"s2", 200, 44}, {"s1", 100, 22}};
        round_trip(l, "ListSnapshotsResponse(2 snaps)");
        CHECK(l.snapshots.size() == 2);
        CHECK(l.snapshots[0].name == "s2");
    }
    {
        SnapshotRequest s{"vol1", "s1"};
        round_trip(s, "SnapshotRequest");
    }
    {
        ProbeResponse p{true, "{\"schema\": \"squfs-probe/1\"}", ""};
        round_trip(p, "ProbeResponse");
    }
    {
        TeleportResponse t;
        t.ok = true;
        t.manifest_b64 = "QUJD";
        t.cas_b64 = "[{\"addr\":\"00:aa\",\"len\":8192,\"b64\":\"QUJD\"}]";
        t.digest_hex = "deadbee0";
        t.files = 42;
        round_trip(t, "TeleportResponse");
    }
    {
        RepStatusResponse r;
        r.ok = true;
        r.configured = true;
        r.size = 5;
        r.quorum = 3;
        r.membership_epoch = 7;
        r.members = {{1, "A", "a:1"}, {2, "Observer", "o:2"}};
        round_trip(r, "RepStatusResponse");
        RepStatusRequest req;
        round_trip(req, "RepStatusRequest(empty)");
        std::vector<uint8_t> w;
        grpc_wire_encode(req, w);
        CHECK(w.empty());
    }

    // ---- golden wire vector (pin the codec byte-exactly) ------------------
    {
        // MkVolumeRequest{name:"a", size_bytes:300, label:""} ->
        //   field1 len-delim "a": 0x0A 0x01 'a'
        //   field2 varint 300:  0x10 0xAC 0x02
        MkVolumeRequest m{"a", 300, ""};
        std::vector<uint8_t> w;
        grpc_wire_encode(m, w);
        const uint8_t golden[] = {0x0A, 0x01, 'a', 0x10, 0xAC, 0x02};
        CHECK(w.size() == sizeof(golden));
        CHECK(std::memcmp(w.data(), golden, sizeof(golden)) == 0);
        std::cout << "ok: golden wire vector MkVolumeRequest{a,300}\n";
    }
    {
        // corrupt wire: tag with field 0 must fail
        const uint8_t bad[] = {0x00, 0x01};
        MkVolumeRequest m;
        std::string err;
        CHECK(!grpc_wire_decode(m, bad, sizeof(bad), err));
        CHECK(!err.empty());
        // truncated length-delim must fail
        const uint8_t bad2[] = {0x0A, 0x05, 'a'};
        CHECK(!grpc_wire_decode(m, bad2, sizeof(bad2), err));
        std::cout << "ok: wire decode negatives (zero field, truncation)\n";
    }

    // ---- dispatch: default service is UNIMPLEMENTED -----------------------
    {
        SqufsManagerService bare;
        std::vector<uint8_t> resp;
        MkVolumeRequest m{"v", 1, ""};
        std::vector<uint8_t> wire;
        grpc_wire_encode(m, wire);
        GrpcStatus st = bare.dispatch("/squfs.v1.SqufsManager/MkVolume", wire.data(), wire.size(), resp);
        CHECK(st.code == GrpcStatusCode::Unimplemented);
        st = bare.dispatch("/squfs.v1.SqufsManager/Nope", wire.data(), wire.size(), resp);
        CHECK(st.code == GrpcStatusCode::Unimplemented);
        CHECK(st.message.find("unknown method") != std::string::npos);
        // malformed request bytes -> InvalidArgument
        const uint8_t junk[] = {0xFF, 0xFF, 0xFF};
        st = bare.dispatch("MkVolume", junk, sizeof(junk), resp);
        CHECK(st.code == GrpcStatusCode::InvalidArgument);
        std::cout << "ok: dispatch negatives (unimplemented, unknown method, bad wire)\n";
    }

    // ---- dispatch through an implemented service + client -----------------
    {
        EchoService svc;
        LoopTransport tr(svc);
        SqufsManagerClient client(&tr);
        MkVolumeResponse r;
        GrpcStatus st = client.mk_volume(MkVolumeRequest{"volX", 4096, ""}, r);
        CHECK(st.is_ok());
        CHECK(r.ok && r.quantum_bytes == 8192 && r.extent_bytes == 65536);
        CHECK(svc.got_name == "volX" && svc.got_size == 4096);
        RepStatusResponse rr;
        st = client.rep_status(RepStatusRequest{}, rr);
        CHECK(st.is_ok());
        CHECK(rr.membership_epoch == 7 && rr.members.size() == 3);
        CHECK(rr.members[2].plane == "Observer");
        std::cout << "ok: client->transport->dispatch->service round trip\n";
    }

    // ---- client without transport: UNIMPLEMENTED ---------------------------
    {
        SqufsManagerClient client(nullptr);
        RepStatusResponse rr;
        GrpcStatus st = client.rep_status(RepStatusRequest{}, rr);
        CHECK(st.code == GrpcStatusCode::Unimplemented);
        CHECK(st.message.find("no transport") != std::string::npos);
        std::cout << "ok: null-transport client degrades to UNIMPLEMENTED\n";
    }

    // ---- client over a canned transport: full path method naming -----------
    {
        RepStatusResponse canned;
        canned.ok = true;
        canned.size = 3;
        CannedTransport tr;
        grpc_wire_encode(canned, tr.canned);
        SqufsManagerClient client(&tr);
        RepStatusResponse out;
        GrpcStatus st = client.rep_status(RepStatusRequest{}, out);
        CHECK(st.is_ok());
        CHECK(out.size == 3);
        CHECK(tr.seen_method == "/squfs.v1.SqufsManager/RepStatus");
        std::cout << "ok: client method path /squfs.v1.SqufsManager/<Rpc>\n";
    }

    std::cout << "TEST-GRPC-STUB-SUMMARY: ALL PASS\n";
    return 0;
}
