// SPDX-License-Identifier: GPL-3.0
// SQUFS domain access graph (Stage 5, task a): the eight Roy canon domains
// D0..D7 are isolated access contexts over volumes and extent ranges.
//   - a volume belongs to exactly one owner domain; foreign access needs an
//     explicit ACL entry on the volume or on an extent range of it;
//   - bridges are the only cross-domain path and are strictly one-way,
//     one-hop and least-privilege (a bridge carries a permission mask); a
//     bridge never composes transitively and never widens permissions;
//   - every denied access is recorded with a reason (auditability of the
//     isolation boundary): NO_DOMAIN, NO_VOLUME, NO_ACL, NO_BRIDGE,
//     PERM_MISSING, RANGE_MISMATCH.
// The graph is policy-only: it does not touch image bytes (enforcement seam
// for the data path is stage 6; hot CAS/WAL paths are out of scope here).
#pragma once
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace squfs {

// Roy canon: exactly eight domains, addressed D0..D7.
constexpr uint32_t SQUFS_DOMAINS_MAX = 8;

enum class DomainPerm : uint8_t {
    None   = 0,
    Read   = 1,
    Write  = 2,
    Manage = 4, // snapshot/rollback/admin operations
};
constexpr uint8_t operator|(DomainPerm a, DomainPerm b) {
    return static_cast<uint8_t>(a) | static_cast<uint8_t>(b);
}
constexpr uint8_t operator|(uint8_t a, DomainPerm b) {
    return static_cast<uint8_t>(a | static_cast<uint8_t>(b));
}
inline bool perm_has(uint8_t mask, DomainPerm p) {
    return (mask & static_cast<uint8_t>(p)) != 0;
}

struct DomainId {
    uint8_t v = 0;
    bool valid() const { return v < SQUFS_DOMAINS_MAX; }
    std::string name() const; // "D0".."D7" (invalid: "D?")
};

// Why an access was denied (audit trail; never returned on success).
enum class DomainDeny : uint8_t {
    None = 0,
    NoDomain,      // unknown / unregistered domain id
    NoVolume,      // unknown volume
    NoAcl,         // no ACL entry covers (domain, volume)
    NoBridge,      // foreign volume, no explicit bridge into the owner domain
    PermMissing,   // ACL/bridge exists but the requested permission is absent
    RangeMismatch, // extent-range ACL exists but the range does not cover
};

const char* domain_deny_str(DomainDeny d);

struct DomainDenyRec {
    DomainId actor;
    std::string volume;
    uint64_t extent = 0;
    uint64_t count = 0;
    uint8_t perm = 0;
    DomainDeny reason = DomainDeny::None;
    uint64_t seq = 0; // monotonically increasing denial ordinal
};

struct VolumeRec {
    std::string name;
    DomainId owner;
};

struct VolumeAce {
    DomainId domain;
    uint8_t perms = 0; // bitmask of DomainPerm
};

// Extent-scoped grant: [extent0, extent0+count) of a volume, for one domain.
struct ExtentAce {
    DomainId domain;
    uint64_t extent0 = 0;
    uint64_t count = 0;
    uint8_t perms = 0;
};

// Explicit one-way, one-hop bridge between two domains.
struct BridgeRec {
    DomainId from;
    DomainId to;
    uint8_t perms = 0;
};

class DomainGraph {
public:
    // Register a domain under its canon id. -EEXIST on double registration,
    // -EINVAL on an id outside D0..D7.
    int domain_add(DomainId d, const std::string& descr, std::string& err);
    bool domain_exists(DomainId d) const;
    std::string domain_descr(DomainId d) const;

    // Declare a volume owned by a domain. -EINVAL when either side is
    // unknown, -EEXIST on a duplicate volume name.
    int volume_add(const std::string& vol, DomainId owner, std::string& err);
    bool volume_exists(const std::string& vol) const;
    bool volume_owner(const std::string& vol, DomainId& out) const;

    // Grant/revoke volume-level ACL entries (owner domain always has full
    // access and its entry is implicit; granting to the owner is -EINVAL).
    int acl_grant(const std::string& vol, DomainId d, uint8_t perms, std::string& err);
    int acl_revoke(const std::string& vol, DomainId d, std::string& err);
    // Effective volume-level permission mask for a domain (0 = none).
    uint8_t acl_effective(DomainId d, const std::string& vol) const;

    // Grant/revoke extent-range ACL entries; ranges of one domain may
    // overlap (widest covering grant wins per permission bit). A foreign
    // domain needs volume Read first: extent grants refine, never grant,
    // cross-domain visibility.
    int ext_acl_grant(const std::string& vol, DomainId d, uint64_t extent0,
                      uint64_t count, uint8_t perms, std::string& err);
    int ext_acl_revoke(const std::string& vol, DomainId d, uint64_t extent0,
                       uint64_t count, std::string& err);

    // Explicit bridge from -> to carrying a permission mask. -EEXIST on a
    // duplicate pair, -EINVAL on unknown domains / zero mask / self-bridge.
    int bridge_add(DomainId from, DomainId to, uint8_t perms, std::string& err);
    int bridge_remove(DomainId from, DomainId to, std::string& err);
    bool bridge_exists(DomainId from, DomainId to) const;

    // Access decision for a volume as a whole. The owner always passes.
    // A foreign domain passes only with an ACL entry (direct grant) — a
    // bridge alone never opens a volume; it only carries an already granted
    // permission into the bridged domain. Every deny is audited.
    bool allow(DomainId actor, const std::string& vol, DomainPerm p,
               DomainDeny* why = nullptr);
    // Extent-level decision: as allow(), with extent coverage on top —
    // when any extent ACL exists for (volume, actor-side), the range must
    // be covered by a grant carrying the permission.
    bool allow_extent(DomainId actor, const std::string& vol, uint64_t extent,
                      uint64_t count, DomainPerm p, DomainDeny* why = nullptr);

    const std::vector<DomainDenyRec>& denials() const { return denials_; }
    std::string to_json() const; // deterministic dump (policy review / probe)

private:
    bool allow_noaudit(DomainId actor, const std::string& vol, DomainPerm p,
                       DomainDeny* why) const;
    bool deny(DomainId actor, const std::string& vol, uint64_t extent,
              uint64_t count, DomainPerm p, DomainDeny why);
    static bool range_covers(const ExtentAce& e, uint64_t extent, uint64_t count);

    std::map<uint8_t, std::string> domains_;
    std::map<std::string, VolumeRec> volumes_;
    std::map<std::string, std::vector<VolumeAce>> aces_;     // by volume
    std::map<std::string, std::vector<ExtentAce>> ext_aces_; // by volume
    std::vector<BridgeRec> bridges_;
    std::vector<DomainDenyRec> denials_;
};

} // namespace squfs
