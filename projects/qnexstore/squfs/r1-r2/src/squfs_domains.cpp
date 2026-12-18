// SPDX-License-Identifier: GPL-3.0
#include "squfs_domains.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>

namespace squfs {

std::string DomainId::name() const {
    char b[3] = {'D', '?', '\0'};
    if (valid()) b[1] = static_cast<char>('0' + v);
    return std::string(b, 2); // "D0".."D7" — no trailing NUL in the string
}

const char* domain_deny_str(DomainDeny d) {
    switch (d) {
        case DomainDeny::None:         return "NONE";
        case DomainDeny::NoDomain:     return "NO_DOMAIN";
        case DomainDeny::NoVolume:     return "NO_VOLUME";
        case DomainDeny::NoAcl:        return "NO_ACL";
        case DomainDeny::NoBridge:     return "NO_BRIDGE";
        case DomainDeny::PermMissing:  return "PERM_MISSING";
        case DomainDeny::RangeMismatch: return "RANGE_MISMATCH";
    }
    return "?";
}

namespace {
constexpr uint8_t kFullPerms = DomainPerm::Read | DomainPerm::Write | DomainPerm::Manage;

uint8_t perm_bit(DomainPerm p) { return static_cast<uint8_t>(p); }
} // namespace

int DomainGraph::domain_add(DomainId d, const std::string& descr, std::string& err) {
    if (!d.valid()) { err = "domain id outside D0..D7"; return -EINVAL; }
    if (domains_.count(d.v)) { err = "domain " + d.name() + " already registered"; return -EEXIST; }
    domains_[d.v] = descr;
    return 0;
}

bool DomainGraph::domain_exists(DomainId d) const {
    return d.valid() && domains_.count(d.v) != 0;
}

std::string DomainGraph::domain_descr(DomainId d) const {
    auto it = domains_.find(d.v);
    return it == domains_.end() ? std::string() : it->second;
}

int DomainGraph::volume_add(const std::string& vol, DomainId owner, std::string& err) {
    if (vol.empty()) { err = "empty volume name"; return -EINVAL; }
    if (!domain_exists(owner)) { err = "unknown owner domain " + owner.name(); return -EINVAL; }
    if (volumes_.count(vol)) { err = "volume already registered"; return -EEXIST; }
    volumes_[vol] = VolumeRec{vol, owner};
    return 0;
}

bool DomainGraph::volume_exists(const std::string& vol) const {
    return volumes_.count(vol) != 0;
}

bool DomainGraph::volume_owner(const std::string& vol, DomainId& out) const {
    auto it = volumes_.find(vol);
    if (it == volumes_.end()) return false;
    out = it->second.owner;
    return true;
}

int DomainGraph::acl_grant(const std::string& vol, DomainId d, uint8_t perms, std::string& err) {
    if (!domain_exists(d)) { err = "unknown domain " + d.name(); return -EINVAL; }
    if (perms == 0) { err = "grant with empty permission mask"; return -EINVAL; }
    auto vit = volumes_.find(vol);
    if (vit == volumes_.end()) { err = "unknown volume " + vol; return -EINVAL; }
    if (vit->second.owner.v == d.v) { err = "owner domain has implicit full access"; return -EINVAL; }
    auto& v = aces_[vol];
    for (auto& e : v) {
        if (e.domain.v == d.v) { e.perms = perms; return 0; }
    }
    v.push_back(VolumeAce{d, perms});
    return 0;
}

int DomainGraph::acl_revoke(const std::string& vol, DomainId d, std::string& err) {
    auto it = aces_.find(vol);
    if (it == aces_.end()) { err = "no ACL entries on volume " + vol; return -ENOENT; }
    auto& v = it->second;
    auto old = v.size();
    v.erase(std::remove_if(v.begin(), v.end(),
                           [&](const VolumeAce& e) { return e.domain.v == d.v; }),
            v.end());
    if (v.size() == old) { err = "no ACL entry for " + d.name() + " on " + vol; return -ENOENT; }
    if (v.empty()) aces_.erase(it);
    return 0;
}

uint8_t DomainGraph::acl_effective(DomainId d, const std::string& vol) const {
    auto vit = volumes_.find(vol);
    if (vit == volumes_.end()) return 0;
    if (vit->second.owner.v == d.v) return kFullPerms;
    auto ait = aces_.find(vol);
    if (ait != aces_.end()) {
        for (const auto& e : ait->second)
            if (e.domain.v == d.v) return e.perms;
    }
    // Explicit bridge into the owner domain carries the trust (one hop only;
    // never transitive, never widened by anything downstream).
    for (const auto& b : bridges_) {
        if (b.from.v == d.v && b.to.v == vit->second.owner.v) return b.perms;
    }
    return 0;
}

int DomainGraph::ext_acl_grant(const std::string& vol, DomainId d, uint64_t extent0,
                               uint64_t count, uint8_t perms, std::string& err) {
    if (!domain_exists(d)) { err = "unknown domain " + d.name(); return -EINVAL; }
    if (perms == 0) { err = "grant with empty permission mask"; return -EINVAL; }
    if (count == 0) { err = "empty extent range"; return -EINVAL; }
    auto vit = volumes_.find(vol);
    if (vit == volumes_.end()) { err = "unknown volume " + vol; return -EINVAL; }
    if (vit->second.owner.v == d.v) { err = "owner domain has implicit full access"; return -EINVAL; }
    ext_aces_[vol].push_back(ExtentAce{d, extent0, count, perms});
    return 0;
}

int DomainGraph::ext_acl_revoke(const std::string& vol, DomainId d, uint64_t extent0,
                                uint64_t count, std::string& err) {
    auto it = ext_aces_.find(vol);
    if (it == ext_aces_.end()) { err = "no extent ACL entries on volume " + vol; return -ENOENT; }
    auto& v = it->second;
    auto old = v.size();
    v.erase(std::remove_if(v.begin(), v.end(), [&](const ExtentAce& e) {
                return e.domain.v == d.v && e.extent0 == extent0 && e.count == count;
            }),
            v.end());
    if (v.size() == old) { err = "no matching extent ACL entry"; return -ENOENT; }
    if (v.empty()) ext_aces_.erase(it);
    return 0;
}

int DomainGraph::bridge_add(DomainId from, DomainId to, uint8_t perms, std::string& err) {
    if (!domain_exists(from)) { err = "unknown domain " + from.name(); return -EINVAL; }
    if (!domain_exists(to)) { err = "unknown domain " + to.name(); return -EINVAL; }
    if (from.v == to.v) { err = "self-bridge is not allowed"; return -EINVAL; }
    if (perms == 0) { err = "bridge with empty permission mask"; return -EINVAL; }
    for (const auto& b : bridges_) {
        if (b.from.v == from.v && b.to.v == to.v) { err = "bridge already exists"; return -EEXIST; }
    }
    bridges_.push_back(BridgeRec{from, to, perms});
    return 0;
}

int DomainGraph::bridge_remove(DomainId from, DomainId to, std::string& err) {
    auto old = bridges_.size();
    bridges_.erase(std::remove_if(bridges_.begin(), bridges_.end(), [&](const BridgeRec& b) {
                       return b.from.v == from.v && b.to.v == to.v;
                   }),
                   bridges_.end());
    if (bridges_.size() == old) { err = "no bridge " + from.name() + "->" + to.name(); return -ENOENT; }
    return 0;
}

bool DomainGraph::bridge_exists(DomainId from, DomainId to) const {
    for (const auto& b : bridges_)
        if (b.from.v == from.v && b.to.v == to.v) return true;
    return false;
}

bool DomainGraph::range_covers(const ExtentAce& e, uint64_t extent, uint64_t count) {
    return extent >= e.extent0 && extent + count <= e.extent0 + e.count;
}

bool DomainGraph::deny(DomainId actor, const std::string& vol, uint64_t extent,
                       uint64_t count, DomainPerm p, DomainDeny why) {
    DomainDenyRec r;
    r.actor = actor;
    r.volume = vol;
    r.extent = extent;
    r.count = count;
    r.perm = perm_bit(p);
    r.reason = why;
    r.seq = denials_.size() + 1;
    denials_.push_back(r);
    return false;
}

bool DomainGraph::allow_noaudit(DomainId actor, const std::string& vol, DomainPerm p,
                                DomainDeny* why) const {
    if (!actor.valid() || !domains_.count(actor.v)) {
        if (why) *why = DomainDeny::NoDomain;
        return false;
    }
    auto vit = volumes_.find(vol);
    if (vit == volumes_.end()) {
        if (why) *why = DomainDeny::NoVolume;
        return false;
    }
    if (vit->second.owner.v == actor.v) return true;
    bool have_direct = false;
    uint8_t mask = 0;
    auto ait = aces_.find(vol);
    if (ait != aces_.end()) {
        for (const auto& e : ait->second) {
            if (e.domain.v == actor.v) { have_direct = true; mask = e.perms; }
        }
    }
    bool have_bridge = false;
    if (!have_direct) {
        for (const auto& b : bridges_) {
            if (b.from.v == actor.v && b.to.v == vit->second.owner.v) {
                have_bridge = true;
                mask = b.perms;
            }
        }
    }
    // Neither a direct ACL entry nor an explicit bridge: the request would be
    // an implicit cross-domain access — refused and audited as such.
    if (!have_direct && !have_bridge) {
        if (why) *why = DomainDeny::NoBridge;
        return false;
    }
    if (!perm_has(mask, p)) {
        if (why) *why = DomainDeny::PermMissing;
        return false;
    }
    return true;
}

bool DomainGraph::allow(DomainId actor, const std::string& vol, DomainPerm p,
                        DomainDeny* why) {
    DomainDeny w = DomainDeny::None;
    if (allow_noaudit(actor, vol, p, &w)) return true;
    if (why) *why = w;
    deny(actor, vol, 0, 0, p, w);
    return false;
}

bool DomainGraph::allow_extent(DomainId actor, const std::string& vol, uint64_t extent,
                               uint64_t count, DomainPerm p, DomainDeny* why) {
    if (count == 0) return allow(actor, vol, p, why);
    DomainDeny w = DomainDeny::None;
    if (!allow_noaudit(actor, vol, p, &w)) {
        if (why) *why = w;
        deny(actor, vol, extent, count, p, w);
        return false;
    }
    // Owner is sovereign even over its own extent ACLs; foreign access with
    // extent grants defined is refined to the covered ranges.
    auto vit = volumes_.find(vol);
    if (vit != volumes_.end() && vit->second.owner.v == actor.v) return true;
    bool have_ext_policy = false;
    bool covered = false;
    auto it = ext_aces_.find(vol);
    if (it != ext_aces_.end()) {
        for (const auto& e : it->second) {
            if (e.domain.v != actor.v) continue;
            have_ext_policy = true;
            if (perm_has(e.perms, p) && range_covers(e, extent, count)) covered = true;
        }
    }
    if (have_ext_policy && !covered) {
        if (why) *why = DomainDeny::RangeMismatch;
        deny(actor, vol, extent, count, p, DomainDeny::RangeMismatch);
        return false;
    }
    return true;
}

std::string DomainGraph::to_json() const {
    std::string out = "{";
    out += "\"domains\":[";
    bool first = true;
    for (const auto& kv : domains_) {
        if (!first) out += ",";
        first = false;
        char b[96];
        std::snprintf(b, sizeof(b), "{\"id\":\"D%u\",\"descr\":\"%s\"}", kv.first,
                      kv.second.c_str());
        out += b;
    }
    out += "],\"volumes\":[";
    first = true;
    for (const auto& kv : volumes_) {
        if (!first) out += ",";
        first = false;
        char b[160];
        std::snprintf(b, sizeof(b), "{\"name\":\"%s\",\"owner\":\"%s\"}", kv.first.c_str(),
                      kv.second.owner.name().c_str());
        out += b;
    }
    out += "],\"bridges\":[";
    first = true;
    for (const auto& br : bridges_) {
        if (!first) out += ",";
        first = false;
        char b[96];
        std::snprintf(b, sizeof(b), "{\"from\":\"%s\",\"to\":\"%s\",\"perms\":%u}",
                      br.from.name().c_str(), br.to.name().c_str(), br.perms);
        out += b;
    }
    char tail[96];
    std::snprintf(tail, sizeof(tail), "],\"denials\":%zu}", denials_.size());
    out += tail;
    return out;
}

} // namespace squfs
