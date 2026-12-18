// SPDX-License-Identifier: GPL-3.0
// test_domains — SQUFS domain access graph (Stage 5, task a): the eight Roy
// canon domains D0..D7 as isolated access contexts over volumes and extent
// ranges. Covers: owner sovereignty, foreign isolation (implicit access
// refused and audited), explicit one-way non-transitive bridges, direct ACL
// grants (volume and extent-range scoped, per-permission refinement),
// revocation, and the deterministic denial audit trail.
#include "squfs_domains.h"
#include "test_util.h"

#include <cerrno>
#include <cstring>
#include <iostream>
#include <string>

using namespace squfs;

namespace {

DomainId dom(uint8_t v) { return DomainId{v}; }

constexpr uint8_t P_R  = static_cast<uint8_t>(DomainPerm::Read);
constexpr uint8_t P_W  = static_cast<uint8_t>(DomainPerm::Write);
constexpr uint8_t P_RW = static_cast<uint8_t>(DomainPerm::Read) |
                         static_cast<uint8_t>(DomainPerm::Write);

DomainGraph make_graph() {
    DomainGraph g;
    std::string err;
    for (uint8_t i = 0; i < 8; ++i)
        CHECK(g.domain_add(dom(i), "domain " + std::to_string(i), err) == 0);
    CHECK(g.volume_add("volA", dom(1), err) == 0);
    CHECK(g.volume_add("volB", dom(2), err) == 0);
    return g;
}

void expect_deny(DomainGraph& g, DomainId actor, const std::string& vol,
                 DomainPerm p, DomainDeny want, const char* tag) {
    DomainDeny why = DomainDeny::None;
    CHECK(g.allow(actor, vol, p, &why) == false);
    CHECK(why == want);
    std::cout << "ok: " << tag << " (deny=" << domain_deny_str(why) << ")\n";
}

} // namespace

int main() {
    {
        DomainGraph g;
        std::string err;
        for (uint8_t i = 0; i < 8; ++i)
            CHECK(g.domain_add(dom(i), "tenant-" + std::to_string(i), err) == 0);
        CHECK(g.domain_add(dom(0), "again", err) == -EEXIST);
        CHECK(g.domain_add(dom(8), "outside", err) == -EINVAL);
        CHECK(g.domain_exists(dom(7)));
        CHECK(!g.domain_exists(dom(8)));
        CHECK(g.volume_add("v", dom(0), err) == 0);
        CHECK(g.volume_add("v", dom(1), err) == -EEXIST);
        CHECK(g.volume_add("w", dom(9), err) == -EINVAL);
        DomainId owner;
        CHECK(g.volume_owner("v", owner) && owner.v == 0);
        CHECK(!g.volume_owner("nope", owner));
        std::cout << "ok: registration negatives (double domain, D8, dup volume, unknown owner)\n";
    }
    {
        DomainGraph g = make_graph();
        // Owner sovereignty: full access, no ACL needed.
        CHECK(g.allow(dom(1), "volA", DomainPerm::Read));
        CHECK(g.allow(dom(1), "volA", DomainPerm::Write));
        CHECK(g.allow(dom(1), "volA", DomainPerm::Manage));
        // Isolation: a third domain sees neither volume (no bridge, no ACL).
        expect_deny(g, dom(3), "volA", DomainPerm::Read, DomainDeny::NoBridge, "isolation A vs foreign");
        expect_deny(g, dom(3), "volB", DomainPerm::Read, DomainDeny::NoBridge, "isolation B vs foreign");
        expect_deny(g, dom(7), "volA", DomainPerm::Manage, DomainDeny::NoBridge, "manage also isolated");
        // Unknown volume.
        expect_deny(g, dom(7), "ghost", DomainPerm::Read, DomainDeny::NoVolume, "unknown volume");
        // Unregistered actor domain: NoDomain even though the volume exists.
        std::string err;
        DomainGraph gu;
        CHECK(gu.domain_add(dom(0), "only-D0", err) == 0);
        CHECK(gu.volume_add("x", dom(0), err) == 0);
        expect_deny(gu, dom(3), "x", DomainPerm::Read, DomainDeny::NoDomain, "unregistered actor domain");
        std::cout << "ok: owner sovereignty + foreign isolation\n";
    }
    {
        DomainGraph g = make_graph();
        std::string err;
        // Direct volume ACL: Read only.
        CHECK(g.acl_grant("volA", dom(3), P_R, err) == 0);
        CHECK(g.allow(dom(3), "volA", DomainPerm::Read));
        expect_deny(g, dom(3), "volA", DomainPerm::Write, DomainDeny::PermMissing,
                    "ACL read-only blocks write");
        expect_deny(g, dom(3), "volA", DomainPerm::Manage, DomainDeny::PermMissing,
                    "ACL read-only blocks manage");
        // Granting to the owner / zero mask / unknown sides.
        CHECK(g.acl_grant("volA", dom(1), P_R, err) == -EINVAL);
        CHECK(g.acl_grant("volA", dom(3), 0, err) == -EINVAL);
        CHECK(g.acl_grant("ghost", dom(3), P_R, err) == -EINVAL);
        CHECK(g.acl_grant("volA", dom(9), P_R, err) == -EINVAL);
        // Revoke closes the door again; double revoke is ENOENT.
        CHECK(g.acl_revoke("volA", dom(3), err) == 0);
        expect_deny(g, dom(3), "volA", DomainPerm::Read, DomainDeny::NoBridge, "revoke restores isolation");
        CHECK(g.acl_revoke("volA", dom(3), err) == -ENOENT);
        std::cout << "ok: direct ACL grant/refine/revoke\n";
    }
    {
        DomainGraph g = make_graph();
        std::string err;
        // Explicit bridge: one-way, least-privilege.
        CHECK(g.bridge_add(dom(3), dom(2), P_R, err) == 0);
        CHECK(g.allow(dom(3), "volB", DomainPerm::Read));
        expect_deny(g, dom(3), "volB", DomainPerm::Write, DomainDeny::PermMissing,
                    "bridge carries read only");
        expect_deny(g, dom(3), "volB", DomainPerm::Manage, DomainDeny::PermMissing,
                    "bridge carries no manage");
        // One-way: the owner side gains nothing back.
        expect_deny(g, dom(2), "volA", DomainPerm::Read, DomainDeny::NoBridge, "bridge is one-way");
        // Bridge negatives: self, duplicate, unknown, zero mask.
        CHECK(g.bridge_add(dom(3), dom(3), P_R, err) == -EINVAL);
        CHECK(g.bridge_add(dom(3), dom(2), P_R, err) == -EEXIST);
        CHECK(g.bridge_add(dom(3), dom(9), P_R, err) == -EINVAL);
        CHECK(g.bridge_add(dom(0), dom(1), 0, err) == -EINVAL);
        // Non-transitivity: D4->D3 and D3->D2 do not compose into D4->D2.
        CHECK(g.bridge_add(dom(4), dom(3), P_R, err) == 0);
        expect_deny(g, dom(4), "volB", DomainPerm::Read, DomainDeny::NoBridge,
                    "bridges are not transitive");
        // Direct ACL beats the "no bridge" path independently of bridges.
        CHECK(g.acl_grant("volA", dom(4), P_RW, err) == 0);
        CHECK(g.allow(dom(4), "volA", DomainPerm::Write));
        expect_deny(g, dom(4), "volA", DomainPerm::Manage, DomainDeny::PermMissing,
                    "ACL write still no manage");
        // Bridge removal restores isolation.
        CHECK(g.bridge_remove(dom(3), dom(2), err) == 0);
        expect_deny(g, dom(3), "volB", DomainPerm::Read, DomainDeny::NoBridge,
                    "bridge removal restores isolation");
        CHECK(g.bridge_remove(dom(3), dom(2), err) == -ENOENT);
        std::cout << "ok: explicit bridges (one-way, least-privilege, non-transitive)\n";
    }
    {
        DomainGraph g = make_graph();
        std::string err;
        CHECK(g.acl_grant("volB", dom(5), P_RW, err) == 0);
        // Extent policy refines the granted access to covered ranges.
        CHECK(g.ext_acl_grant("volB", dom(5), 10, 4, P_R, err) == 0);
        CHECK(g.allow_extent(dom(5), "volB", 10, 1, DomainPerm::Read));
        CHECK(g.allow_extent(dom(5), "volB", 13, 1, DomainPerm::Read));
        DomainDeny why = DomainDeny::None;
        CHECK(!g.allow_extent(dom(5), "volB", 9, 1, DomainPerm::Read, &why));
        CHECK(why == DomainDeny::RangeMismatch);
        CHECK(!g.allow_extent(dom(5), "volB", 14, 1, DomainPerm::Read, &why));
        CHECK(why == DomainDeny::RangeMismatch);
        CHECK(!g.allow_extent(dom(5), "volB", 10, 5, DomainPerm::Read, &why));
        CHECK(why == DomainDeny::RangeMismatch);
        // The extent grant refines per permission: Write has no extent grant,
        // and once an extent policy exists for (volume, domain) the whole
        // foreign access is range-bound — write falls to RangeMismatch too.
        CHECK(!g.allow_extent(dom(5), "volB", 10, 1, DomainPerm::Write, &why));
        CHECK(why == DomainDeny::RangeMismatch);
        // Second overlapping grant widens coverage.
        CHECK(g.ext_acl_grant("volB", dom(5), 20, 2, P_R, err) == 0);
        CHECK(g.allow_extent(dom(5), "volB", 21, 1, DomainPerm::Read));
        // Owner stays sovereign over extent policies.
        CHECK(g.allow_extent(dom(2), "volB", 0, 1000, DomainPerm::Write));
        // Foreign domain without any grant is still fully isolated.
        CHECK(!g.allow_extent(dom(6), "volB", 10, 1, DomainPerm::Read, &why));
        CHECK(why == DomainDeny::NoBridge);
        // Extent grant negatives.
        CHECK(g.ext_acl_grant("volB", dom(5), 0, 0, P_R, err) == -EINVAL);
        CHECK(g.ext_acl_grant("volB", dom(2), 0, 1, P_R, err) == -EINVAL); // owner
        CHECK(g.ext_acl_grant("ghost", dom(5), 0, 1, P_R, err) == -EINVAL);
        // Revoke of the first range restores the boundary there.
        CHECK(g.ext_acl_revoke("volB", dom(5), 10, 4, err) == 0);
        CHECK(!g.allow_extent(dom(5), "volB", 10, 1, DomainPerm::Read, &why));
        CHECK(why == DomainDeny::RangeMismatch);
        CHECK(g.allow_extent(dom(5), "volB", 20, 1, DomainPerm::Read));
        CHECK(g.ext_acl_revoke("volB", dom(5), 10, 4, err) == -ENOENT);
        std::cout << "ok: extent-range ACL refinement (coverage, per-permission, revoke)\n";
    }
    {
        DomainGraph g = make_graph();
        std::string err;
        // Audit trail: every deny recorded with a monotonic ordinal.
        for (int i = 0; i < 3; ++i) CHECK(!g.allow(dom(3), "volA", DomainPerm::Read));
        CHECK(g.denials().size() == 3);
        for (size_t i = 0; i < g.denials().size(); ++i)
            CHECK(g.denials()[i].seq == i + 1);
        CHECK(g.denials()[0].reason == DomainDeny::NoBridge);
        CHECK(std::strcmp(g.denials()[0].volume.c_str(), "volA") == 0);
        // to_json is deterministic and self-describing.
        CHECK(g.bridge_add(dom(3), dom(2), P_R, err) == 0);
        const std::string j1 = g.to_json();
        const std::string j2 = g.to_json();
        CHECK(j1 == j2);
        CHECK(j1.find("\"D0\"") != std::string::npos);
        CHECK(j1.find("\"volA\"") != std::string::npos);
        CHECK(j1.find("\"from\":\"D3\",\"to\":\"D2\",\"perms\":1") != std::string::npos);
        CHECK(j1.find("\"denials\":3") != std::string::npos);
        std::cout << "ok: denial audit + deterministic json dump\n";
    }
    std::cout << "TEST-DOMAINS-SUMMARY: ALL PASS\n";
    return 0;
}
