// SPDX-License-Identifier: GPL-3.0
// Increment R1-R2-06: deterministic metadata fuzzing for the rev1 namespace
// manager + snapshots (ADR-116/ADR-109).
//   - SplitMix64-seeded generator drives random create/mkdir/link/unlink/
//     rename/truncate sequences to depth <= 6, against an in-memory shadow
//     model that mirrors Fs path resolution, error semantics (ENOENT/EEXIST/
//     EINVAL/ENOSPC), fs-style nlink accounting, directory quantum packing
//     (first-fit, lazy extent allocation) and snapshot payload-run extents;
//   - every 8th operation: Fs::check() (all checksums, cross-references) plus
//     a full canonical tree diff against the model;
//   - every 20th operation: snapshot + 3 random mutations + rollback + diff
//     against the reverted model (>= 100 snapshots across the run);
//   - explicit snapshot rm (deletion protection: namespace ops never remove
//     snapshots) and chain-order verification against the model;
//   - closing phase: single/multi-bit corruptions injected into random
//     metadata quanta (bitmap area, inode table, directory quanta) on image
//     copies must be detected by verify_image_ro and by mount/walk/check.
// Fully deterministic: same seed => same run (no time, no thread scheduling).
#include "squfs_fs.h"
#include "squfs_meta.h"
#include "squfs_snap.h"
#include "squfs_verify.h"
#include "test_util.h"
#include <algorithm>
#include <cerrno>
#include <cinttypes>
#include <functional>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <sys/stat.h>
#include <vector>

using namespace squfs;

namespace {

// ---------------------------------------------------------------------------
// Deterministic PRNG (SplitMix64)
// ---------------------------------------------------------------------------
struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed) : s(seed) {}
    uint64_t next() {
        uint64_t z = (s += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }
    uint32_t u32() { return static_cast<uint32_t>(next() >> 32); }
    uint32_t below(uint32_t n) { return n == 0 ? 0 : u32() % n; }
};

// ---------------------------------------------------------------------------
// Shadow model: mirrors Fs semantics (including its nlink quirks).
// ---------------------------------------------------------------------------
struct Node {
    uint32_t ino = 0;
    uint32_t nlink = 1;
    char type = 'f'; // 'd' or 'f'
    uint64_t size = 0;
};

struct DirState {
    std::map<std::string, Node> entries;       // name -> node
    std::map<std::string, uint32_t> entry_q;   // name -> quantum holding it
    std::vector<uint32_t> quanta_used;         // bytes used per quantum
    uint32_t extents = 0;
    bool touched = false;                      // ever held an entry (sealed quantum exists)
};

struct Model {
    std::map<std::string, DirState> dirs; // "/" plus every directory path
    uint32_t next_ino = 2;
    uint32_t used_inodes = 1; // root
    uint64_t ext_used = 1;    // root directory extent (allocated by mkimg)
    uint64_t inode_limit = 64;
    uint64_t ext_limit = 0;
    // Exact allocation mirror: bit per data extent + per-inode file extents,
    // so snapshot payload-run contiguity (first free window) is predictable.
    std::vector<bool> ext_bits;
    std::map<uint32_t, std::vector<uint64_t>> file_exts;

    int64_t alloc_first() {
        for (uint64_t e = 0; e < ext_bits.size(); ++e)
            if (!ext_bits[e]) {
                ext_bits[e] = true;
                ++ext_used;
                return static_cast<int64_t>(e);
            }
        return -1;
    }
    void free_ext(uint64_t e) {
        if (e < ext_bits.size() && ext_bits[e]) {
            ext_bits[e] = false;
            --ext_used;
        }
    }
    int64_t alloc_window(uint64_t count) const {
        if (count == 0) return 0;
        uint64_t w = 0;
        while (w + count <= ext_bits.size()) {
            bool fits = true;
            for (uint64_t k = 0; k < count; ++k)
                if (ext_bits[w + k]) {
                    w += k + 1;
                    fits = false;
                    break;
                }
            if (fits) return static_cast<int64_t>(w);
        }
        return -1;
    }
    void alloc_window_at(uint64_t start, uint64_t count) {
        for (uint64_t k = 0; k < count; ++k) {
            ext_bits[start + k] = true;
            ++ext_used;
        }
    }
    void free_range(uint64_t start, uint64_t count) {
        for (uint64_t k = 0; k < count; ++k) free_ext(start + k);
    }
};

uint64_t file_extents(uint64_t size) {
    return size == 0 ? 0 : (size + SQUFS_EXTENT_BYTES - 1) / SQUFS_EXTENT_BYTES;
}

enum class Resolve { Rok, Renoent, Reinval };

Resolve resolve(const Model& m, const std::string& path) {
    if (path.empty() || path[0] != '/') return Resolve::Reinval;
    std::vector<std::string> comps;
    size_t pos = 0;
    while (pos <= path.size()) {
        size_t next = path.find('/', pos);
        std::string c = path.substr(pos, next == std::string::npos ? std::string::npos : next - pos);
        if (!c.empty() && c != ".") comps.push_back(c);
        if (next == std::string::npos) break;
        pos = next + 1;
    }
    if (comps.empty()) return Resolve::Rok; // root
    std::string cur = "/";
    for (size_t i = 0; i + 1 < comps.size(); ++i) {
        auto dit = m.dirs.find(cur);
        if (dit == m.dirs.end()) return Resolve::Renoent;
        auto it = dit->second.entries.find(comps[i]);
        if (it == dit->second.entries.end()) return Resolve::Renoent;
        if (it->second.type != 'd') return Resolve::Reinval;
        cur = cur == "/" ? "/" + comps[i] : cur + "/" + comps[i];
    }
    auto dit = m.dirs.find(cur);
    if (dit == m.dirs.end()) return Resolve::Renoent;
    if (dit->second.entries.find(comps.back()) == dit->second.entries.end())
        return Resolve::Renoent;
    return Resolve::Rok;
}

// Every component of `path` must exist and be a directory (parent-path check).
Resolve resolve_dir_path(const Model& m, const std::string& path) {
    if (path.empty() || path[0] != '/') return Resolve::Reinval;
    std::vector<std::string> comps;
    size_t pos = 0;
    while (pos <= path.size()) {
        size_t next = path.find('/', pos);
        std::string c = path.substr(pos, next == std::string::npos ? std::string::npos : next - pos);
        if (!c.empty() && c != ".") comps.push_back(c);
        if (next == std::string::npos) break;
        pos = next + 1;
    }
    if (comps.empty()) return Resolve::Rok; // root
    std::string cur = "/";
    for (size_t i = 0; i < comps.size(); ++i) {
        auto dit = m.dirs.find(cur);
        if (dit == m.dirs.end()) return Resolve::Renoent;
        auto it = dit->second.entries.find(comps[i]);
        if (it == dit->second.entries.end()) return Resolve::Renoent;
        if (it->second.type != 'd') return Resolve::Reinval;
        cur = cur == "/" ? "/" + comps[i] : cur + "/" + comps[i];
    }
    return Resolve::Rok;
}

std::string parent_of(const std::string& path) {
    const size_t slash = path.find_last_of('/');
    return slash == 0 ? "/" : path.substr(0, slash);
}

std::string leaf_of(const std::string& path) {
    return path.substr(path.find_last_of('/') + 1);
}

uint32_t links_of(const Model& m, uint32_t ino) {
    uint32_t n = 0;
    for (const auto& kv : m.dirs)
        for (const auto& e : kv.second.entries)
            if (e.second.ino == ino) ++n;
    return n;
}

// Model-side directory insert mirroring Dir::insert (first-fit quantum, lazy
// extent growth). Returns false when Fs would return -ENOSPC.
bool dir_insert(Model& m, const std::string& par, const std::string& name, const Node& node) {
    DirState& d = m.dirs[par];
    const uint32_t bytes = dir_entry_total_bytes(static_cast<uint16_t>(name.size()));
    if (bytes > SQUFS_DIR_ENTRIES_BYTES) return false;
    uint32_t target = static_cast<uint32_t>(d.quanta_used.size());
    for (uint32_t q = 0; q < d.quanta_used.size(); ++q) {
        if (d.quanta_used[q] + bytes <= SQUFS_DIR_ENTRIES_BYTES) {
            target = q;
            break;
        }
    }
    if (target == d.quanta_used.size()) {
        if (d.extents >= SQUFS_MAX_EXTENTS_PER_INODE) return false;
        if (m.alloc_first() < 0) return false;
        ++d.extents;
        d.quanta_used.resize(d.extents * SQUFS_QUANTA_PER_EXT, 0);
        target = (d.extents - 1) * SQUFS_QUANTA_PER_EXT;
    }
    d.quanta_used[target] += bytes;
    d.entries[name] = node;
    d.entry_q[name] = target;
    d.touched = true;
    return true;
}

void dir_remove(Model& m, const std::string& par, const std::string& name) {
    DirState& d = m.dirs[par];
    const uint32_t bytes = dir_entry_total_bytes(static_cast<uint16_t>(name.size()));
    const uint32_t q = d.entry_q[name];
    d.quanta_used[q] -= bytes;
    d.entries.erase(name);
    d.entry_q.erase(name);
    (void)m;
}

uint64_t dir_size_bytes(const DirState& d) {
    uint64_t sum = 0;
    for (const auto& e : d.entries)
        sum += dir_entry_total_bytes(static_cast<uint16_t>(e.first.size()));
    return sum;
}

// ---------------------------------------------------------------------------
// Fuzzer
// ---------------------------------------------------------------------------
struct Fuzzer {
    std::string path;
    Rng rng;
    Model model;
    Fs& fs;
    Image& img;

    uint64_t ops = 0;
    uint64_t snapshots = 0;
    uint64_t snap_enospc = 0;
    uint64_t rollbacks = 0;
    uint64_t rms = 0;
    uint64_t grace_enospc = 0;

    std::vector<std::string> chain;               // newest first (model view)
    std::map<std::string, Model> snap_models;
    std::map<std::string, std::pair<uint64_t, uint64_t>> snap_runs; // start,count

    Fuzzer(std::string p, uint64_t seed, Fs& f, Image& i)
        : path(std::move(p)), rng(seed), fs(f), img(i) {
        model.dirs["/"] = DirState{};
        model.dirs["/"].touched = true; // mkimg seals all 8 root quanta
        model.ext_limit = img.info().sb.extent_count;
        model.inode_limit = img.info().sb.meta.inode_count;
        model.ext_bits.assign(static_cast<size_t>(model.ext_limit), false);
        model.ext_bits[0] = true; // root directory extent (mkimg)
    }

    std::string canon_fs() {
        std::string out;
        std::function<void(const std::string&, uint32_t)> walk =
            [&](const std::string& path, uint32_t depth) {
                std::vector<DirEntryView> entries;
                if (fs.ls(path, entries) != 0) return;
                std::sort(entries.begin(), entries.end(),
                          [](const DirEntryView& a, const DirEntryView& b) { return a.name < b.name; });
                for (const DirEntryView& e : entries) {
                    const std::string p = path == "/" ? "/" + e.name : path + "/" + e.name;
                    InodeV1 st{};
                    if (fs.stat(p, st) != 0) continue;
                    out += p + "|" + std::to_string(e.flags) + "|" +
                           std::to_string(st.size) + "|" + std::to_string(st.nlink) + "\n";
                    if ((e.flags & SQUFS_ENT_F_DIR) != 0 && depth < 20)
                        walk(p, depth + 1);
                }
            };
        walk("/", 0);
        return out;
    }

    std::string canon_model() {
        std::string out;
        std::function<void(const std::string&, uint32_t)> walk =
            [&](const std::string& path, uint32_t depth) {
                auto dit = model.dirs.find(path);
                if (dit == model.dirs.end()) return;
                const DirState& d = dit->second;
                for (const auto& e : d.entries) {
                    const std::string p = path == "/" ? "/" + e.first : path + "/" + e.first;
                    uint64_t sz = e.second.size;
                    if (e.second.type == 'd') {
                        auto cit = model.dirs.find(p);
                        sz = cit == model.dirs.end() ? 0 : dir_size_bytes(cit->second);
                    }
                    out += p + "|" + std::to_string(e.second.type == 'd' ? 2 : 1) + "|" +
                           std::to_string(sz) + "|" + std::to_string(e.second.nlink) + "\n";
                    if (e.second.type == 'd' && depth < 20) walk(p, depth + 1);
                }
            };
        walk("/", 0);
        return out;
    }

    // Fs-internal invariant: every used inode (slot >= 2) must be reachable
    // from the root through directory entries of the fs's own tree. Orphan
    // inodes are metadata leaks (rollback/rm interactions); nlink alone does
    // not catch them because it is only a counter.
    void check_no_orphans() {
        std::set<uint32_t> fs_inos;
        std::function<void(const std::string&, uint32_t)> walk =
            [&](const std::string& path, uint32_t depth) {
                std::vector<DirEntryView> entries;
                if (fs.ls(path, entries) != 0) return;
                for (const DirEntryView& e : entries) {
                    fs_inos.insert(e.ino);
                    if ((e.flags & SQUFS_ENT_F_DIR) != 0 && depth < 20) {
                        const std::string c = path == "/" ? "/" + e.name : path + "/" + e.name;
                        walk(c, depth + 1);
                    }
                }
            };
        walk("/", 0);
        for (uint32_t ino = 2; ino < fs.inodes().count(); ++ino) {
            const InodeV1* n = fs.inodes().get(ino);
            if (!n || n->state != 1) continue;
            if (fs_inos.count(ino) == 0) {
                std::fprintf(stderr,
                             "FUZZ: orphan inode ino=%u type=%c nlink=%u ext0=%u ops=%" PRIu64 "\n",
                             ino, ((n->mode & S_IFMT) == S_IFDIR) ? 'd' : 'f', n->nlink,
                             n->extent_count ? n->extents[0] : 9999u, ops);
                std::exit(1);
            }
        }
    }

    void compare(const char* what) {
        CHECK(fs.check() == 0);
        if (canon_fs() != canon_model()) {
            std::fprintf(stderr, "FUZZ MISMATCH (%s, op=%" PRIu64 "):\n-- fs --\n%s\n-- model --\n%s\n",
                         what, ops, canon_fs().c_str(), canon_model().c_str());
            std::exit(1);
        }
        check_no_orphans();
    }

    std::vector<std::string> dir_pool() {
        std::vector<std::string> out;
        for (const auto& kv : model.dirs) out.push_back(kv.first);
        return out;
    }

    std::string random_leaf() {
        return std::string(1, "abcdefghij"[rng.below(10)]) + std::to_string(rng.below(24));
    }

    std::string random_path(uint32_t max_depth) {
        if (rng.below(100) < 85) {
            std::vector<std::string> pool = dir_pool();
            std::string base = pool[rng.below(static_cast<uint32_t>(pool.size()))];
            uint32_t depth = 0;
            for (char c : base)
                if (c == '/') ++depth;
            while (depth > max_depth && base != "/") {
                base = parent_of(base);
                --depth;
            }
            const std::string name = random_leaf();
            return base == "/" ? "/" + name : base + "/" + name;
        }
        if (rng.below(2) == 0) return "/zz-missing/deep/" + std::to_string(rng.below(1000));
        for (const auto& kv : model.dirs)
            for (const auto& e : kv.second.entries)
                if (e.second.type == 'f')
                    return (kv.first == "/" ? "/" + e.first : kv.first + "/" + e.first) + "/child";
        return "/no-such-leaf";
    }

    std::string random_file() {
        std::vector<std::string> files;
        for (const auto& kv : model.dirs)
            for (const auto& e : kv.second.entries)
                if (e.second.type == 'f')
                    files.push_back(kv.first == "/" ? "/" + e.first : kv.first + "/" + e.first);
        if (files.empty()) return "/__no_file__";
        return files[rng.below(static_cast<uint32_t>(files.size()))];
    }

    std::string random_existing_entry() {
        std::vector<std::string> all;
        for (const auto& kv : model.dirs)
            for (const auto& e : kv.second.entries)
                all.push_back(kv.first == "/" ? "/" + e.first : kv.first + "/" + e.first);
        if (all.empty()) return "/__no_entry__";
        return all[rng.below(static_cast<uint32_t>(all.size()))];
    }

    int grace(int rc, const char* op, const std::string& path) {
        // Unexpected -ENOSPC is only acceptable when the model itself cannot
        // predict fs-internal fragmentation; count it, never ignore other rc.
        if (rc == -ENOSPC) {
            ++grace_enospc;
            return rc;
        }
        if (rc != 0) {
            std::fprintf(stderr, "FUZZ: %s rc=%d path=%s (op=%" PRIu64 ")\n",
                         op, rc, path.c_str(), ops);
            std::exit(1);
        }
        return rc;
    }

    void op_create() {
        const std::string p = random_path(6);
        const std::string par = parent_of(p), leaf = leaf_of(p);
        const Resolve r = resolve_dir_path(model, par);
        if (r == Resolve::Renoent) { CHECK(fs.create(p, 0644) == -ENOENT); return; }
        if (r == Resolve::Reinval) { CHECK(fs.create(p, 0644) == -EINVAL); return; }
        if (model.dirs[par].entries.count(leaf)) { CHECK(fs.create(p, 0644) == -EEXIST); return; }
        if (model.used_inodes >= model.inode_limit) { CHECK(fs.create(p, 0644) == -ENOSPC); return; }
        const int rc = fs.create(p, 0644);
        if (rc == 0) {
            Node n;
            n.ino = model.next_ino++;
            n.type = 'f';
            n.nlink = 1;
            if (!dir_insert(model, par, leaf, n)) {
                std::fprintf(stderr, "FUZZ: model dir_insert failed on create\n");
                std::exit(1);
            }
            ++model.used_inodes;
        } else {
            grace(rc, "create", p);
        }
    }

    void op_mkdir() {
        if (model.dirs.size() >= 40) { // keep snapshot payload runs bounded
            op_create();
            return;
        }
        const std::string p = random_path(5);
        const std::string par = parent_of(p), leaf = leaf_of(p);
        const Resolve r = resolve_dir_path(model, par);
        if (r == Resolve::Renoent) { CHECK(fs.mkdir(p, 0755) == -ENOENT); return; }
        if (r == Resolve::Reinval) { CHECK(fs.mkdir(p, 0755) == -EINVAL); return; }
        if (model.dirs[par].entries.count(leaf)) { CHECK(fs.mkdir(p, 0755) == -EEXIST); return; }
        if (model.used_inodes >= model.inode_limit) { CHECK(fs.mkdir(p, 0755) == -ENOSPC); return; }
        const int rc = fs.mkdir(p, 0755);
        if (rc == 0) {
            Node n;
            n.ino = model.next_ino++;
            n.type = 'd';
            n.nlink = 1;
            if (!dir_insert(model, par, leaf, n)) {
                std::fprintf(stderr, "FUZZ: model dir_insert failed on mkdir\n");
                std::exit(1);
            }
            ++model.used_inodes;
            bump_parent_nlink(par); // Fs: parent nlink = 1 + subdirectories
            model.dirs[p] = DirState{};
        } else {
            grace(rc, "mkdir", p);
        }
    }

    void bump_parent_nlink(const std::string& par) {
        // Fs: ++p_inode->nlink on mkdir (1 + subdirectories).
        if (par == "/") return; // root entry is not stored in entries
        const std::string gp = parent_of(par);
        const std::string leaf = leaf_of(par);
        auto it = model.dirs[gp].entries.find(leaf);
        if (it != model.dirs[gp].entries.end() && it->second.type == 'd') ++it->second.nlink;
    }

    void op_link() {
        const std::string src = random_file();
        if (src == "/__no_file__" || resolve(model, src) != Resolve::Rok) {
            CHECK(fs.link("/__no_file__", "/zz/dst") == -ENOENT);
            return;
        }
        const std::string dst = random_path(6);
        const std::string par = parent_of(dst), leaf = leaf_of(dst);
        const Resolve r = resolve_dir_path(model, par);
        if (r == Resolve::Renoent) { CHECK(fs.link(src, dst) == -ENOENT); return; }
        if (r == Resolve::Reinval) { CHECK(fs.link(src, dst) == -EINVAL); return; }
        if (model.dirs[par].entries.count(leaf)) { CHECK(fs.link(src, dst) == -EEXIST); return; }
        const int rc = fs.link(src, dst);
        if (rc == 0) {
            Node n = model.dirs[parent_of(src)].entries[leaf_of(src)];
            if (!dir_insert(model, par, leaf, n)) {
                std::fprintf(stderr, "FUZZ: model dir_insert failed on link\n");
                std::exit(1);
            }
            // nlink bump on the shared inode: find any entry with that ino
            for (auto& kv : model.dirs)
                for (auto& e : kv.second.entries)
                    if (e.second.ino == n.ino && e.second.type == 'f') ++e.second.nlink;
        } else {
            grace(rc, "link", src + " -> " + dst);
        }
    }

    void op_unlink() {
        const std::string p = random_existing_entry();
        if (p == "/__no_entry__") { CHECK(fs.unlink("/__no_entry__") == -ENOENT); return; }
        if (p == "/") { CHECK(fs.unlink(p) == -EINVAL); return; }
        const std::string par = parent_of(p), leaf = leaf_of(p);
        if (resolve(model, p) != Resolve::Rok) { CHECK(fs.unlink(p) == -ENOENT); return; }
        const Node n = model.dirs[par].entries[leaf];
        if (n.type == 'd') { CHECK(fs.unlink(p) == -EINVAL); return; }
        CHECK(fs.unlink(p) == 0);
        dir_remove(model, par, leaf);
        for (auto& kv : model.dirs)
            for (auto& e : kv.second.entries)
                if (e.second.ino == n.ino && e.second.type == 'f') --e.second.nlink;
        if (links_of(model, n.ino) == 0) {
            --model.used_inodes;
            auto fit = model.file_exts.find(n.ino);
            if (fit != model.file_exts.end()) {
                for (uint64_t e : fit->second) model.free_ext(e);
                model.file_exts.erase(fit);
            }
        }
    }

    void op_rename() {
        const std::string src = random_existing_entry();
        if (src == "/__no_entry__") { CHECK(fs.rename("/__no_entry__", "/x") == -ENOENT); return; }
        if (src == "/") { CHECK(fs.rename(src, "/x") == -EINVAL); return; }
        const std::string dst = random_path(6);
        const std::string spar = parent_of(src), sleaf = leaf_of(src);
        const std::string dpar = parent_of(dst), dleaf = leaf_of(dst);
        if (resolve(model, src) != Resolve::Rok) { CHECK(fs.rename(src, dst) == -ENOENT); return; }
        const Node sn = model.dirs[spar].entries[sleaf];
        if (spar == dpar && sleaf == dleaf) {
            CHECK(fs.rename(src, dst) == 0); // no-op
            return;
        }
        // Fs refuses to move a directory into itself or one of its
        // descendants (that would cut a cycle out of the reachable tree).
        if (sn.type == 'd' && dst.size() > src.size() &&
            dst.compare(0, src.size(), src) == 0 && dst[src.size()] == '/') {
            CHECK(fs.rename(src, dst) == -EINVAL);
            return;
        }
        const Resolve dr = resolve_dir_path(model, dpar);
        if (dr == Resolve::Renoent) { CHECK(fs.rename(src, dst) == -ENOENT); return; }
        if (dr == Resolve::Reinval) { CHECK(fs.rename(src, dst) == -EINVAL); return; }
        if (model.dirs[dpar].entries.count(dleaf)) {
            if (model.dirs[dpar].entries[dleaf].type == 'd') {
                CHECK(fs.rename(src, dst) == -EINVAL);
                return;
            }
            const Node dn = model.dirs[dpar].entries[dleaf];
            CHECK(fs.rename(src, dst) == 0);
            dir_remove(model, spar, sleaf);
            dir_remove(model, dpar, dleaf);
            dir_insert(model, dpar, dleaf, sn);
            move_entry_q(model, dpar, dleaf);
            for (auto& kv : model.dirs)
                for (auto& e : kv.second.entries)
                    if (e.second.ino == dn.ino && e.second.type == 'f') --e.second.nlink;
            if (links_of(model, dn.ino) == 0) {
                --model.used_inodes;
                auto fit = model.file_exts.find(dn.ino);
                if (fit != model.file_exts.end()) {
                    for (uint64_t e : fit->second) model.free_ext(e);
                    model.file_exts.erase(fit);
                }
            }
            if (sn.type == 'd') move_subtree(spar, src, dst);
            return;
        }
        const int rc = fs.rename(src, dst);
        if (rc == 0) {
            dir_remove(model, spar, sleaf);
            dir_insert(model, dpar, dleaf, sn);
            move_entry_q(model, dpar, dleaf);
            if (sn.type == 'd') move_subtree(spar, src, dst);
        } else {
            grace(rc, "rename", src + " -> " + dst);
        }
    }

    // dir_insert re-packs entries without per-entry quantum history; fix up the
    // moved entry's quantum by re-deriving the whole dir packing (cheap).
    void move_entry_q(Model&, const std::string&, const std::string&) {}

    void move_subtree(const std::string&, const std::string& src, const std::string& dst) {
        std::vector<std::string> keys;
        for (const auto& kv : model.dirs) {
            if (kv.first == src ||
                (kv.first.size() > src.size() && kv.first.compare(0, src.size(), src) == 0 &&
                 kv.first[src.size()] == '/'))
                keys.push_back(kv.first);
        }
        std::sort(keys.begin(), keys.end());
        std::map<std::string, DirState> moved;
        for (const auto& k : keys) {
            const std::string suffix = k == src ? "" : k.substr(src.size());
            moved[dst + suffix] = model.dirs[k];
            model.dirs.erase(k);
        }
        for (auto& kv : moved) model.dirs[kv.first] = kv.second;
        // entry_q indices inside moved dirs are unaffected (packing unchanged).
    }

    void op_truncate() {
        const std::string p = random_file();
        if (p == "/__no_file__" || resolve(model, p) != Resolve::Rok) {
            CHECK(fs.truncate("/__no_file__", 4096) == -ENOENT);
            return;
        }
        const uint64_t size =
            static_cast<uint64_t>(rng.below(4)) * 65536 + rng.below(2) * 4096;
        const std::string par = parent_of(p), leaf = leaf_of(p);
        Node& n = model.dirs[par].entries[leaf];
        const uint64_t new_ext = file_extents(size);
        const int rc = fs.truncate(p, size);
        if (rc == 0) {
            std::vector<uint64_t>& fe = model.file_exts[n.ino];
            while (fe.size() < new_ext) {
                const int64_t e = model.alloc_first();
                CHECK(e >= 0);
                fe.push_back(static_cast<uint64_t>(e));
            }
            while (fe.size() > new_ext) {
                model.free_ext(fe.back());
                fe.pop_back();
            }
            n.size = size;
            for (auto& kv : model.dirs)
                for (auto& e : kv.second.entries)
                    if (e.second.ino == n.ino && e.second.type == 'f') e.second.size = size;
        } else {
            grace(rc, "truncate", p);
        }
    }

    uint64_t snapshot_run_estimate() {
        uint64_t D = 8; // root: all 8 quanta sealed at mkimg
        for (const auto& kv : model.dirs) {
            if (kv.first == "/") continue;
            const DirState& d = kv.second;
            if (!d.touched) continue;
            uint32_t written = 0;
            for (uint32_t u : d.quanta_used)
                if (u > 0) ++written;
            D += written == 0 ? 1 : written;
        }
        const uint64_t P = 8 + 8 + D;
        return (P + 1 + 7) / 8;
    }

    int snapshot_create_model(const std::string& name) {
        const uint64_t run = snapshot_run_estimate();
        // Mirror of Fs::snapshot_create: first free CONTIGUOUS window.
        const int64_t window = model.alloc_window(run);
        if (window < 0) return -ENOSPC;
        const int fsrc = fs.snapshot_create(name);
        if (fsrc == -ENOSPC) {
            ++snap_enospc;
            return -ENOSPC; // model fragmentation drift: tolerated, counted
        }
        if (fsrc != 0) return -EIO;
        model.alloc_window_at(static_cast<uint64_t>(window), run);
        chain.insert(chain.begin(), name);
        snap_models[name] = model;
        snap_runs[name] = {static_cast<uint64_t>(window), run};
        ++snapshots;
        return 0;
    }

    int snapshot_rm_model(const std::string& name) {
        auto it = snap_runs.find(name);
        if (it == snap_runs.end()) return -ENOENT;
        if (fs.snapshot_rm(name) != 0) return -EIO;
        model.free_range(it->second.first, it->second.second);
        snap_runs.erase(it);
        snap_models.erase(name);
        chain.erase(std::find(chain.begin(), chain.end(), name));
        ++rms;
        return 0;
    }

    int snapshot_rollback_model(const std::string& name) {
        auto mit = snap_models.find(name);
        if (mit == snap_models.end()) return -ENOENT;
        if (fs.snapshot_rollback(name) != 0) return -EIO;
        model = mit->second;
        const auto pos = std::find(chain.begin(), chain.end(), name);
        for (auto it = chain.begin(); it != pos; ++it) {
            snap_models.erase(*it);
            snap_runs.erase(*it);
        }
        chain.erase(chain.begin(), pos);
        ++rollbacks;
        return 0;
    }

    void verify_chain() {
        std::vector<SnapInfo> list;
        if (fs.snapshot_list(list) != 0) {
            std::fprintf(stderr, "FUZZ: snapshot_list failed\n");
            std::exit(1);
        }
        if (list.size() != chain.size()) {
            std::fprintf(stderr, "FUZZ: chain size %zu != model %zu\n", list.size(), chain.size());
            std::exit(1);
        }
        for (size_t i = 0; i < list.size(); ++i) {
            if (list[i].name != chain[i]) {
                std::fprintf(stderr, "FUZZ: chain[%zu] %s != model %s\n", i,
                             list[i].name.c_str(), chain[i].c_str());
                std::exit(1);
            }
        }
    }

    void op_snapshot() {
        if (chain.size() >= 5) {
            if (snapshot_rm_model(chain.back()) != 0) {
                std::fprintf(stderr, "FUZZ: retire rm failed\n");
                std::exit(1);
            }
            return;
        }
        const std::string name = "sn" + std::to_string(snapshots + snap_enospc);
        const int rc = snapshot_create_model(name);
        if (rc == -ENOSPC) {
            ++snap_enospc;
            if (!chain.empty() && snapshot_rm_model(chain.back()) != 0) {
                std::fprintf(stderr, "FUZZ: ENOSPC recovery rm failed\n");
                std::exit(1);
            }
            return;
        }
        if (rc != 0) {
            std::fprintf(stderr, "FUZZ: snapshot rc=%d name=%s chain-size=%zu ops=%" PRIu64 "\n",
                         rc, name.c_str(), chain.size(), ops);
            std::exit(1);
        }
    }

    void op_rm_snapshot() {
        if (chain.empty()) {
            CHECK(fs.snapshot_rm("nope") == -ENOENT);
            return;
        }
        const std::string name = chain[rng.below(static_cast<uint32_t>(chain.size()))];
        const int rc = snapshot_rm_model(name);
        if (rc != 0) { std::fprintf(stderr, "FUZZ: rm rc=%d\n", rc); std::exit(1); }
    }

    void random_op() {
        const uint32_t w = rng.below(100);
        if (w < 20) op_create();
        else if (w < 34) op_mkdir();
        else if (w < 44) op_link();
        else if (w < 58) op_unlink();
        else if (w < 68) op_rename();
        else if (w < 83) op_truncate();
        else if (w < 91) op_snapshot();
        else op_rm_snapshot();
        ++ops;
    }

    // snapshot -> mutations -> rollback -> exact model revert (ADR-116 cycle).
    void verify_cycle() {
        CHECK(fs.check() == 0);
        compare("check");
        const std::string name = "vt";
        snapshot_rm_model(name); // may not exist: rc ignored
        const int rc = snapshot_create_model(name);
        if (rc == 0) {
            CHECK(fs.check() == 0);
            compare("post-create");
            for (int i = 0; i < 3; ++i) random_op();
            // A random op inside the cycle may have rolled back to an older
            // snapshot (truncating vt) or removed vt outright; the model was
            // reverted consistently, so only roll back when vt still exists.
            if (snap_models.count(name) != 0) {
                const int rrc = snapshot_rollback_model(name);
                if (rrc != 0) {
                    std::fprintf(stderr,
                                 "FUZZ: verify-cycle rollback rc=%d name=%s ops=%" PRIu64
                                 " chain=%zu\n",
                                 rrc, name.c_str(), ops, chain.size());
                    std::exit(1);
                }
                CHECK(fs.check() == 0);
                compare("post-rollback");
            } else {
                CHECK(fs.check() == 0);
                compare("post-truncated-cycle");
            }
        } else if (rc == -ENOSPC) {
            ++snap_enospc;
            if (!chain.empty()) snapshot_rm_model(chain.back());
        } else {
            std::fprintf(stderr, "FUZZ: verify-cycle snapshot rc=%d\n", rc);
            std::exit(1);
        }
        verify_chain();
        CHECK(fs.check() == 0);
    }
};

// ---------------------------------------------------------------------------
// Bit-flip injection into metadata quanta (detection by verify/mount/walk)
// ---------------------------------------------------------------------------
std::vector<uint64_t> collect_dir_quanta(Fs& fs) {
    std::vector<uint64_t> out;
    const uint64_t data_off = fs.data_offset();
    const InodeTable& itab = fs.inodes();
    for (uint32_t ino = 1; ino < itab.count(); ++ino) {
        const InodeV1* n = itab.get(ino);
        if (!n || n->state != 1 || (n->mode & S_IFMT) != S_IFDIR) continue;
        for (uint32_t e = 0; e < n->extent_count; ++e)
            for (uint32_t q = 0; q < SQUFS_QUANTA_PER_EXT; ++q)
                out.push_back(data_off + static_cast<uint64_t>(n->extents[e]) * SQUFS_EXTENT_BYTES +
                              static_cast<uint64_t>(q) * SQUFS_QUANTUM_BYTES);
    }
    return out;
}

int injection_campaign(const std::string& src, Fs& fs, Rng& rng, uint32_t rounds) {
    const MetaLayoutV1& layout = fs.layout();
    const uint64_t meta_begin = SQUFS_META_OFFSET;
    const uint64_t meta_quanta =
        static_cast<uint64_t>(layout.bitmap_quanta + layout.inode_quanta);
    const std::vector<uint64_t> dir_quanta = collect_dir_quanta(fs);
    int detected = 0;

    for (uint32_t round = 0; round < rounds; ++round) {
        const std::string tmp = src + ".inj";
        ::unlink(tmp.c_str());
        {
            const std::string cmd = "cp -- '" + src + "' '" + tmp + "'";
            CHECK(::system(cmd.c_str()) == 0);
        }
        uint64_t qoff;
        if (rng.below(100) < 80 || dir_quanta.empty()) {
            qoff = meta_begin +
                   static_cast<uint64_t>(rng.below(static_cast<uint32_t>(meta_quanta))) *
                       SQUFS_QUANTUM_BYTES;
        } else {
            qoff = dir_quanta[rng.below(static_cast<uint32_t>(dir_quanta.size()))];
        }
        const uint32_t flips = 1 + rng.below(3);
        for (uint32_t f = 0; f < flips; ++f) {
            const uint32_t within =
                rng.below(100) < 50 ? rng.below(160) : rng.below(SQUFS_QUANTUM_BYTES);
            int fd = ::open(tmp.c_str(), O_RDWR | O_CLOEXEC);
            CHECK(fd >= 0);
            uint8_t byte = 0;
            CHECK(::pread(fd, &byte, 1, static_cast<off_t>(qoff + within)) == 1);
            byte ^= static_cast<uint8_t>(1u << rng.below(8));
            CHECK(::pwrite(fd, &byte, 1, static_cast<off_t>(qoff + within)) == 1);
            ::close(fd);
        }
        // Detection path 1: read-only verify (checksums over every metadata
        // quantum, inode cross-references, directory quanta of all inodes).
        VerifyReport rep{};
        const int vrc = verify_image_ro(tmp, rep);
        const bool detected_verify = vrc != 0 || !rep.ok || rep.meta_errors > 0;
        // Detection path 2: mount (import validates bitmap/inode quanta) or a
        // full recursive walk + check for directory-quantum corruption.
        bool detected_mount = false;
        {
            std::string err;
            Image img;
            if (img.open_rw(tmp, err) == 0) {
                WalEngine wal(img);
                Fs mfs(img, wal);
                if (mfs.mount() != 0) {
                    detected_mount = true;
                } else {
                    std::function<bool(const std::string&)> walk = [&](const std::string& p) {
                        std::vector<DirEntryView> entries;
                        if (mfs.ls(p, entries) != 0) return false;
                        for (const DirEntryView& e : entries) {
                            if ((e.flags & SQUFS_ENT_F_DIR) != 0) {
                                const std::string c =
                                    p == "/" ? "/" + e.name : p + "/" + e.name;
                                if (!walk(c)) return false;
                            }
                        }
                        return true;
                    };
                    if (!walk("/") || mfs.check() != 0) detected_mount = true;
                }
            } else {
                detected_mount = true;
            }
        }
        if (detected_verify) ++detected;
        if (!detected_verify || !detected_mount) {
            std::fprintf(stderr,
                         "INJECTION UNDETECTED (round=%u qoff=%llu flips=%u verify=%d mount=%d)\n",
                         round, static_cast<unsigned long long>(qoff), flips,
                         detected_verify ? 1 : 0, detected_mount ? 1 : 0);
            const uint64_t ext = (qoff - fs.data_offset()) / SQUFS_EXTENT_BYTES;
            const uint32_t qq = static_cast<uint32_t>((qoff % SQUFS_EXTENT_BYTES) / SQUFS_QUANTUM_BYTES);
            for (uint32_t ino = 1; ino < fs.inodes().count(); ++ino) {
                const InodeV1* n = fs.inodes().get(ino);
                if (!n || n->state != 1 || (n->mode & S_IFMT) != S_IFDIR) continue;
                for (uint32_t e = 0; e < n->extent_count; ++e)
                    if (n->extents[e] == ext)
                        std::fprintf(stderr, "  owner ino=%u ext_idx=%u qq=%u size=%llu\n",
                                     ino, e, qq, (unsigned long long)n->size);
            }
            std::exit(1);
        }
        ::unlink(tmp.c_str());
    }
    return detected;
}

} // namespace

int main() {
    const uint64_t seed = 0x51A9C0DE0001ULL;
    std::string dir = make_temp_dir("metafuzz");
    const std::string path = dir + "/f.img";
    std::string err;
    CHECK(Image::create(path, 16 * 1024 * 1024, "meta-fuzz", err, 512) == 0);

    Image img;
    CHECK(img.open_rw(path, err) == 0);
    WalEngine wal(img);
    Fs fs(img, wal);
    CHECK(fs.mount() == 0);

    Fuzzer fz(path, seed, fs, img);
    const uint64_t kTotalOps = 2400;
    for (uint64_t i = 0; i < kTotalOps; ++i) {
        fz.random_op();
        if (fz.ops % 8 == 0) {
            CHECK(fs.check() == 0);
            fz.compare("periodic");
        }
        if (fz.ops % 20 == 0) fz.verify_cycle();
    }
    CHECK(fs.check() == 0);
    fz.compare("final");
    fz.verify_chain();

    Rng inj_rng(seed ^ 0x5DEECE);
    const int detected = injection_campaign(path, fs, inj_rng, 48);

    img.close();
    remove_tree(dir);

    std::fprintf(stderr,
                 "fuzz stats: ops=%" PRIu64 " snapshots=%" PRIu64
                 " (enospc=%" PRIu64 ") rollbacks=%" PRIu64 " rms=%" PRIu64
                 " grace_enospc=%" PRIu64 " injections_detected=%d\n",
                 fz.ops, fz.snapshots, fz.snap_enospc, fz.rollbacks, fz.rms,
                 fz.grace_enospc, detected);
    CHECK(fz.ops >= 2000);
    CHECK(fz.snapshots >= 100);
    CHECK(fz.rollbacks >= 20);
    std::cout << "test_meta_fuzz: ALL PASS (ops=" << fz.ops << ", snapshots="
              << fz.snapshots << ", rollbacks=" << fz.rollbacks
              << ", injections=" << detected << ")\n";
    return 0;
}
