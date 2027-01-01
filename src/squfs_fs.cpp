// SPDX-License-Identifier: GPL-3.0
#include "squfs_fs.h"
#include "squfs_meta.h"
#include "squfs_cas.h"
#include "squfs_crypto.h"
#include <cerrno>
#include <ctime>
#include <cstring>
#include <deque>
#include <sys/stat.h>

namespace squfs {

static uint64_t now_seconds() { return static_cast<uint64_t>(::time(nullptr)); }

Fs::Fs(Image& img, WalEngine& wal) : img_(img), wal_(wal) {}

int Fs::load_meta() {
    if (bm_.reset(ext_capacity_, layout_.bitmap_quanta) != 0) return -EINVAL;
    for (uint32_t q = 0; q < layout_.bitmap_quanta; ++q) {
        uint8_t image[SQUFS_QUANTUM_BYTES];
        if (img_.read_at(meta_bitmap_base() + static_cast<uint64_t>(q) * SQUFS_QUANTUM_BYTES,
                         image, sizeof(image)) != 0)
            return -EIO;
        if (bm_.import_quantum(q, image) != 0) return -EIO;
    }

    if (itab_.reset(layout_.inode_count, layout_.inode_quanta) != 0) return -EINVAL;
    for (uint32_t q = 0; q < layout_.inode_quanta; ++q) {
        uint8_t image[SQUFS_QUANTUM_BYTES];
        if (img_.read_at(meta_inode_base(layout_) + static_cast<uint64_t>(q) * SQUFS_QUANTUM_BYTES,
                         image, sizeof(image)) != 0)
            return -EIO;
        if (itab_.import_quantum(q, image) != 0) return -EIO;
    }
    return 0;
}

int Fs::mount() {
    const SuperblockV1& sb = img_.info().sb;
    if (sb.meta.meta_rev != SQUFS_META_REV1) return -EINVAL;
    layout_ = sb.meta;
    data_off_ = sb.data_offset;
    ext_capacity_ = sb.extent_count;

    if (img_.writable()) {
        ReplayStats st{};
        if (wal_.replay(&st) != 0) return -EIO;
    }

    if (load_meta() != 0) return -EIO;

    // 1.0.2 (EVO-TASK-D2-ROOTCAUSE): raw data extents journaled by the WAL
    // (`squfs write` drives WalEngine directly and never consults the Fs
    // allocator) are invisible to the on-disk bitmap, so the snapshot
    // payload run search used to recycle live user data and the next raw
    // write epoch overwrote the manifest (QNXSNP01) -> -EIO on every
    // snapshot op after remount. Replay above (writable mounts) already
    // scanned every slot header in any state, and bm_ is populated just
    // above: mark those extents now. The mark is session-only (Bitmap::set
    // does not dirty quanta); replay re-derives it on every mount, so the
    // invariant holds without a format change and freed snapshot payload
    // runs stay reclaimable.
    for (const uint64_t off : wal_.replay_data_extents()) {
        if (off < data_off_ || (off % SQUFS_EXTENT_BYTES) != 0 ||
            off + SQUFS_EXTENT_BYTES > img_.info().sb.total_bytes)
            continue;
        const uint64_t e = (off - data_off_) / SQUFS_EXTENT_BYTES;
        if (e < ext_capacity_) bm_.set(e);
    }

    const InodeV1* root = itab_.get(SQUFS_INO_ROOT);
    if (!root || root->state != 1 || (root->mode & S_IFMT) != S_IFDIR ||
        root->extent_count == 0 || root->extents[0] >= ext_capacity_ ||
        !bm_.get(root->extents[0]))
        return -EIO;

    // Validate the root directory quanta eagerly so that a broken root is a
    // mount-time -EIO, not a lazy failure deep inside the first operation.
    Dir* root_dir = nullptr;
    if (get_dir(SQUFS_INO_ROOT, root_dir) != 0) return -EIO;
    dirs_.clear();

    mounted_ = true;
    return 0;
}

int Fs::get_dir(uint32_t ino, Dir*& out) {
    auto it = dirs_.find(ino);
    if (it != dirs_.end()) {
        out = it->second.get();
        return 0;
    }
    auto dir = std::make_unique<Dir>();
    int rc = dir->load(img_, data_off_, &itab_, &bm_, ino);
    if (rc != 0) return rc;
    out = dir.get();
    dirs_[ino] = std::move(dir);
    return 0;
}

int Fs::resolve(const std::string& path, Resolved& out, bool want_leaf) {
    if (path.empty() || path[0] != '/') return -EINVAL;
    std::vector<std::string> comps;
    size_t pos = 0;
    while (pos <= path.size()) {
        size_t next = path.find('/', pos);
        std::string c = path.substr(pos, next == std::string::npos ? std::string::npos : next - pos);
        if (!c.empty() && c != ".") comps.push_back(c);
        if (next == std::string::npos) break;
        pos = next + 1;
    }
    if (comps.empty()) {
        out.ino = SQUFS_INO_ROOT;
        out.parent = SQUFS_INO_ROOT;
        out.leaf.clear();
        return 0;
    }

    std::vector<uint32_t> stack = {SQUFS_INO_ROOT};
    uint32_t cur = SQUFS_INO_ROOT;
    for (size_t i = 0; i + 1 < comps.size(); ++i) {
        const std::string& c = comps[i];
        if (c == "..") {
            if (stack.size() > 1) stack.pop_back();
            cur = stack.back();
            continue;
        }
        Dir* dir = nullptr;
        int rc = get_dir(cur, dir);
        if (rc != 0) return rc;
        uint32_t child = 0;
        if (dir->lookup(c, child) != 0) return -ENOENT;
        const InodeV1* inode = itab_.get(child);
        if (!inode || inode->state != 1 || (inode->mode & S_IFMT) != S_IFDIR) return -EINVAL;
        stack.push_back(child);
        cur = child;
    }

    const std::string& last = comps.back();
    if (last == "..") {
        if (stack.size() > 1) stack.pop_back();
        out.ino = stack.back();
        out.parent = stack.size() > 1 ? stack[stack.size() - 2] : SQUFS_INO_ROOT;
        out.leaf.clear();
        return 0;
    }
    out.ino = 0;
    out.parent = cur;
    out.leaf = last;
    Dir* dir = nullptr;
    int rc = get_dir(cur, dir);
    if (rc != 0) return rc;
    if (dir->lookup(last, out.ino) != 0) {
        if (!want_leaf) return -ENOENT;
        out.ino = 0; // leaf does not exist (create/mkdir targets)
    }
    return 0;
}

int Fs::ensure_growth(const Dir& dir, uint32_t entry_bytes) {
    // Precise first-fit check: free_bytes() >= entry_bytes is NOT sufficient
    // (fragmentation across quanta), and a post-mutation failure would leave
    // the operation half-applied (orphaned inode with no directory entry).
    if (!dir.can_fit(entry_bytes)) return -ENOSPC;
    if (dir.would_allocate(entry_bytes) && !bm_.has_free()) return -ENOSPC;
    return 0;
}

int Fs::commit() {
    std::deque<std::array<uint8_t, SQUFS_QUANTUM_BYTES>> images;
    std::vector<MetaTarget> targets;

    for (uint32_t q : bm_.dirty()) {
        images.emplace_back();
        if (bm_.export_quantum(q, images.back().data()) != 0) return -EIO;
        targets.push_back({meta_bitmap_base() + static_cast<uint64_t>(q) * SQUFS_QUANTUM_BYTES,
                           images.back().data()});
    }
    const uint64_t itab_base = meta_inode_base(layout_);
    for (uint32_t q : itab_.dirty()) {
        images.emplace_back();
        if (itab_.export_quantum(q, images.back().data()) != 0) return -EIO;
        targets.push_back({itab_base + static_cast<uint64_t>(q) * SQUFS_QUANTUM_BYTES,
                           images.back().data()});
    }
    for (auto& kv : dirs_) {
        Dir* dir = kv.second.get();
        if (!dir->is_dirty()) continue;
        const std::vector<uint32_t>& extents = dir->extents();
        for (const auto& dq : dir->dirty_images()) {
            uint32_t linear_q = dq.first;
            uint64_t off = data_off_ +
                           static_cast<uint64_t>(extents[linear_q / SQUFS_QUANTA_PER_EXT]) * SQUFS_EXTENT_BYTES +
                           static_cast<uint64_t>(linear_q % SQUFS_QUANTA_PER_EXT) * SQUFS_QUANTUM_BYTES;
            images.push_back(dq.second);
            targets.push_back({off, images.back().data()});
        }
    }
    if (targets.empty()) return 0;
    if (targets.size() > SQUFS_QUANTA_PER_EXT) return -ENOSPC; // rev1 op invariant

    int rc = wal_.write_meta(targets.data(), static_cast<uint32_t>(targets.size()));
    if (rc != 0) return rc;

    bm_.clear_dirty();
    itab_.clear_dirty();
    for (auto& kv : dirs_) kv.second->clear_dirty();
    return 0;
}

uint32_t Fs::entry_flags_for(const InodeV1& ino) {
    return (ino.mode & S_IFMT) == S_IFDIR ? SQUFS_ENT_F_DIR : SQUFS_ENT_F_REG;
}

int Fs::create(const std::string& path, uint32_t mode) {
    if (!img_.writable()) return -EROFS;
    Resolved r{};
    int rc = resolve(path, r, true);
    if (rc != 0) return rc;
    if (r.ino != 0) return -EEXIST;
    if (!valid_leaf_name(r.leaf)) return -EINVAL;
    Dir* parent = nullptr;
    if (get_dir(r.parent, parent) != 0) return -EINVAL;
    uint32_t entry_bytes = dir_entry_total_bytes(static_cast<uint16_t>(r.leaf.size()));
    if (!itab_.has_free()) return -ENOSPC;
    if (ensure_growth(*parent, entry_bytes) != 0) return -ENOSPC;

    uint32_t ino = 0;
    if (itab_.alloc(ino) != 0) return -ENOSPC;
    uint64_t now = now_seconds();
    InodeV1* inode = itab_.get(ino);
    inode->mode = S_IFREG | (mode & 07777);
    inode->uid = 0;
    inode->gid = 0;
    inode->size = 0;
    inode->atime = inode->mtime = inode->ctime = now;
    inode->nlink = 1;
    itab_.mark_dirty(ino);

    rc = parent->insert(r.leaf, ino, SQUFS_ENT_F_REG);
    if (rc != 0) return rc;
    return commit();
}

int Fs::mkdir(const std::string& path, uint32_t mode) {
    if (!img_.writable()) return -EROFS;
    Resolved r{};
    int rc = resolve(path, r, true);
    if (rc != 0) return rc;
    if (r.ino != 0) return -EEXIST;
    if (!valid_leaf_name(r.leaf)) return -EINVAL;
    Dir* parent = nullptr;
    if (get_dir(r.parent, parent) != 0) return -EINVAL;
    uint32_t entry_bytes = dir_entry_total_bytes(static_cast<uint16_t>(r.leaf.size()));
    if (!itab_.has_free()) return -ENOSPC;
    if (ensure_growth(*parent, entry_bytes) != 0) return -ENOSPC;

    uint32_t ino = 0;
    if (itab_.alloc(ino) != 0) return -ENOSPC;
    uint64_t now = now_seconds();
    InodeV1* inode = itab_.get(ino);
    inode->mode = S_IFDIR | (mode & 07777);
    inode->uid = 0;
    inode->gid = 0;
    inode->size = 0;
    inode->atime = inode->mtime = inode->ctime = now;
    inode->nlink = 1; // "." and ".." are virtual in rev1; nlink = 1 + subdirectories
    itab_.mark_dirty(ino);

    InodeV1* p_inode = itab_.get(r.parent);
    ++p_inode->nlink;
    itab_.mark_dirty(r.parent);

    rc = parent->insert(r.leaf, ino, SQUFS_ENT_F_DIR);
    if (rc != 0) return rc;
    return commit();
}

int Fs::link(const std::string& src, const std::string& dst) {
    if (!img_.writable()) return -EROFS;
    Resolved rs{};
    if (resolve(src, rs, false) != 0) return -ENOENT;
    const InodeV1* target = itab_.get(rs.ino);
    if (!target || target->state != 1) return -ENOENT;
    if ((target->mode & S_IFMT) != S_IFREG) return -EINVAL; // no hard links to directories

    Resolved rd{};
    int rc = resolve(dst, rd, true);
    if (rc != 0) return rc;
    if (rd.ino != 0) return -EEXIST;
    if (!valid_leaf_name(rd.leaf)) return -EINVAL;
    Dir* parent = nullptr;
    if (get_dir(rd.parent, parent) != 0) return -EINVAL;
    uint32_t entry_bytes = dir_entry_total_bytes(static_cast<uint16_t>(rd.leaf.size()));
    if (ensure_growth(*parent, entry_bytes) != 0) return -ENOSPC;

    InodeV1* inode = itab_.get(rs.ino);
    ++inode->nlink;
    inode->ctime = now_seconds();
    itab_.mark_dirty(rs.ino);

    rc = parent->insert(rd.leaf, rs.ino, SQUFS_ENT_F_REG);
    if (rc != 0) return rc;
    return commit();
}

int Fs::unlink(const std::string& path) {
    if (!img_.writable()) return -EROFS;
    Resolved r{};
    if (resolve(path, r, false) != 0) return -ENOENT;
    if (r.ino == SQUFS_INO_ROOT) return -EINVAL;
    const InodeV1* target = itab_.get(r.ino);
    if (!target || target->state != 1) return -ENOENT;
    if ((target->mode & S_IFMT) == S_IFDIR) return -EINVAL; // no rmdir in rev1
    Dir* parent = nullptr;
    if (get_dir(r.parent, parent) != 0) return -EINVAL;

    uint32_t ino = 0;
    int rc = parent->remove(r.leaf, &ino);
    if (rc != 0) return rc;
    if (ino != r.ino) return -EIO; // directory changed under us (cannot happen single-threaded)

    InodeV1* inode = itab_.get(ino);
    if (inode->nlink > 0) --inode->nlink;
    inode->ctime = now_seconds();
    if (inode->nlink == 0) {
        for (uint32_t e = 0; e < inode->extent_count; ++e) bm_.free(inode->extents[e]);
        itab_.release(ino);
        dirs_.erase(ino);
    } else {
        itab_.mark_dirty(ino);
    }
    return commit();
}

int Fs::rename(const std::string& src, const std::string& dst) {
    if (!img_.writable()) return -EROFS;
    Resolved rs{}, rd{};
    if (resolve(src, rs, false) != 0) return -ENOENT;
    if (rs.ino == SQUFS_INO_ROOT) return -EINVAL;
    int rc = resolve(dst, rd, true);
    if (rc != 0) return rc;

    bool dst_exists = rd.ino != 0;
    if (dst_exists) {
        const InodeV1* d_inode = itab_.get(rd.ino);
        if (!d_inode || d_inode->state != 1) return -ENOENT;
        if ((d_inode->mode & S_IFMT) == S_IFDIR) return -EINVAL; // never replace a directory
    }
    if (!valid_leaf_name(rd.leaf)) return -EINVAL;
    if (rs.parent == rd.parent && rs.leaf == rd.leaf) return 0; // rename to itself: no-op
    // A directory must not be moved into itself or one of its descendants
    // (that would cut a cycle out of the reachable tree); hard links to
    // directories are impossible in rev1, so the source inode is unique.
    if ((itab_.get(rs.ino)->mode & S_IFMT) == S_IFDIR && dst.size() > src.size() &&
        dst.compare(0, src.size(), src) == 0 && dst[src.size()] == '/')
        return -EINVAL;

    Dir* src_dir = nullptr;
    Dir* dst_dir = nullptr;
    if (get_dir(rs.parent, src_dir) != 0) return -EINVAL;
    if (get_dir(rd.parent, dst_dir) != 0) return -EINVAL;

    uint32_t entry_bytes = dir_entry_total_bytes(static_cast<uint16_t>(rd.leaf.size()));
    if (rs.parent == rd.parent) {
        // One directory: the removal of the source entry returns its bytes,
        // but a longer replacement may still not fit anywhere. Fail before
        // any mutation (the rev1 op invariant: no failure points after
        // mutations begin) via a precise first-fit simulation.
        if (!src_dir->would_fit_after_remove(rs.leaf, entry_bytes)) return -ENOSPC;
    } else {
        if (ensure_growth(*dst_dir, entry_bytes) != 0) return -ENOSPC;
    }

    uint32_t moved_ino = 0;
    if (src_dir->remove(rs.leaf, &moved_ino) != 0) return -ENOENT;
    if (moved_ino != rs.ino) return -EIO;

    if (dst_exists) {
        uint32_t dropped = 0;
        if (dst_dir->remove(rd.leaf, &dropped) != 0) return -EIO;
        if (dropped != rd.ino) return -EIO;
        InodeV1* d_inode = itab_.get(dropped);
        if (d_inode->nlink > 0) --d_inode->nlink;
        if (d_inode->nlink == 0) {
            for (uint32_t e = 0; e < d_inode->extent_count; ++e) bm_.free(d_inode->extents[e]);
            itab_.release(dropped);
            dirs_.erase(dropped);
        } else {
            d_inode->ctime = now_seconds();
            itab_.mark_dirty(dropped);
        }
    }

    const InodeV1* moved = itab_.get(moved_ino);
    rc = dst_dir->insert(rd.leaf, moved_ino, entry_flags_for(*moved));
    if (rc != 0) return rc; // pre-validated: cannot fail
    InodeV1* moved_inode = itab_.get(moved_ino);
    moved_inode->ctime = now_seconds();
    itab_.mark_dirty(moved_ino);
    return commit();
}

int Fs::truncate(const std::string& path, uint64_t size) {
    if (!img_.writable()) return -EROFS;
    Resolved r{};
    if (resolve(path, r, false) != 0) return -ENOENT;
    InodeV1* inode = itab_.get(r.ino);
    if (!inode || inode->state != 1) return -ENOENT;
    if ((inode->mode & S_IFMT) != S_IFREG) return -EINVAL;
    uint64_t max_size = static_cast<uint64_t>(SQUFS_MAX_EXTENTS_PER_INODE) * SQUFS_EXTENT_BYTES;
    if (size > max_size) return -EINVAL;

    uint32_t new_count = static_cast<uint32_t>((size + SQUFS_EXTENT_BYTES - 1) / SQUFS_EXTENT_BYTES);
    if (new_count > inode->extent_count) {
        // Growing allocates direct extents; the extended region's content is
        // indeterminate until written (rev1 has no file write path yet).
        uint32_t need = new_count - inode->extent_count;
        if (bm_.used() + need > bm_.capacity()) return -ENOSPC;
        for (uint32_t e = inode->extent_count; e < new_count; ++e) {
            uint64_t ext = 0;
            if (bm_.alloc(ext) != 0) return -ENOSPC;
            inode->extents[e] = static_cast<uint32_t>(ext);
        }
    } else if (new_count < inode->extent_count) {
        for (uint32_t e = new_count; e < inode->extent_count; ++e) bm_.free(inode->extents[e]);
    }
    for (uint32_t e = new_count; e < SQUFS_MAX_EXTENTS_PER_INODE; ++e) inode->extents[e] = 0xffffffffu;
    inode->extent_count = new_count;
    inode->size = size;
    uint64_t now = now_seconds();
    inode->mtime = now;
    inode->ctime = now;
    itab_.mark_dirty(r.ino);
    return commit();
}

int Fs::ls(const std::string& path, std::vector<DirEntryView>& out) {
    Resolved r{};
    if (resolve(path, r, false) != 0) return -ENOENT;
    const InodeV1* inode = itab_.get(r.ino);
    if (!inode || inode->state != 1 || (inode->mode & S_IFMT) != S_IFDIR) return -EINVAL;
    Dir* dir = nullptr;
    if (get_dir(r.ino, dir) != 0) return -EIO;
    out = dir->entries();
    return 0;
}

int Fs::stat(const std::string& path, InodeV1& out) {
    Resolved r{};
    if (resolve(path, r, false) != 0) return -ENOENT;
    const InodeV1* inode = itab_.get(r.ino);
    if (!inode || inode->state != 1) return -ENOENT;
    out = *inode;
    return 0;
}

// ---------------------------------------------------------------------------
// Increment 06 (ADR-116): snapshots, rollback, recovery
// ---------------------------------------------------------------------------

int Fs::erase_wal_slots() {
    // Rollback tail: the restored metadata is fully applied; the remaining
    // journal only holds post-epoch history, which must never replay again.
    // The whole region is zeroed (headers + payload quanta) so a repeated
    // rollback is byte-for-byte idempotent against the image.
    uint8_t zero[SQUFS_QUANTUM_BYTES]{};
    for (uint32_t q = 0; q < SQUFS_WAL_QUANTA; ++q)
        if (img_.write_at(SQUFS_WAL_OFFSET + static_cast<uint64_t>(q) * SQUFS_QUANTUM_BYTES,
                          zero, sizeof(zero)) != 0)
            return -EIO;
    return img_.sync() != 0 ? -EIO : 0;
}

int Fs::free_run(uint32_t extent0, uint32_t count) {
    // Snapshot payload runs carry non-zero quantum images. rev1 directories
    // format their extents lazily and rely on recycled extents being all-zero
    // (Dir::load treats any non-zero quantum as a sealed one), so a freed run
    // is zeroed through the WAL before its extents return to the bitmap.
    static const uint8_t zero[SQUFS_EXTENT_BYTES]{};
    for (uint32_t i = 0; i < count; ++i) {
        const uint64_t e = static_cast<uint64_t>(extent0) + i;
        if (e < ext_capacity_ && bm_.get(e)) {
            if (wal_.write_extent(data_off_ + e * SQUFS_EXTENT_BYTES, zero, 0xff) != 0)
                return -EIO;
        }
    }
    bool any = false;
    for (uint32_t i = 0; i < count; ++i) {
        const uint64_t e = static_cast<uint64_t>(extent0) + i;
        if (e < ext_capacity_ && bm_.get(e)) {
            bm_.free(e);
            any = true;
        }
    }
    if (any) return commit();
    return 0;
}

// CAS pin/unpin of a manifest payload: the payload images are immutable, so
// the addresses are re-derived from the payload (put() is a dedup hit with a
// byte-exact re-verification) and then pinned/unpinned (ADR-113).
static int snap_cas_touch(CasStore& cas, Image& img, const SnapManifestV1& man,
                          bool unpin) {
    const uint32_t P = man.payload_quanta;
    std::vector<CasAddr> addrs;
    addrs.reserve(P);
    std::vector<uint8_t> image(SQUFS_QUANTUM_BYTES);
    const SuperblockV1& sb = img.info().sb;
    for (uint32_t i = 0; i < P; ++i) {
        if (img.read_at(snap_payload_abs(sb.data_offset, man.payload_extent0, i),
                        image.data(), SQUFS_QUANTUM_BYTES) != 0)
            return -EIO;
        CasAddr a{};
        if (!cas.put(image.data(), SQUFS_QUANTUM_BYTES, a)) return -EIO;
        addrs.push_back(a);
    }
    if (unpin) {
        if (!cas.snapshot_unpin(addrs)) return -EIO;
    } else {
        if (!cas.snapshot_pin(addrs)) return -EIO;
    }
    return 0;
}

int Fs::snapshot_create(const std::string& name, CasStore* cas) {
    if (!img_.writable()) return -EROFS;
    if (!mounted_) return -EINVAL;
    if (name.empty() || name.size() > SQUFS_SNAP_MAX_NAME ||
        name.find('\0') != std::string::npos)
        return -EINVAL;

    SnapAnchorV1 anchor{};
    if (snap_anchor_load(img_, anchor) != 0)return -EIO;
    std::vector<SnapRef> chain;
    {
        const int crc = snap_chain_list(img_, anchor, chain);
        if (crc != 0)return -EIO;
    }
    for (const SnapRef& r : chain)
        if (r.name == name) return -EEXIST;

    if (commit() != 0)return -EIO; // flush any pending dirty quanta first

    const uint32_t K = layout_.bitmap_quanta;
    const uint32_t T = layout_.inode_quanta;

    // Count the written directory quanta (unwritten lazy quanta stay all-zero
    // on disk and decode as empty at restore time, so they are not copied).
    uint32_t D = 0;
    for (uint32_t ino = 1; ino < itab_.count(); ++ino) {
        const InodeV1* inode = itab_.get(ino);
        if (!inode || inode->state != 1 || (inode->mode & S_IFMT) != S_IFDIR) continue;
        Dir* dir = nullptr;
        if (get_dir(ino, dir) != 0)return -EIO;
        uint32_t cnt = 0;
        for (uint32_t q = 0; q < dir->quantum_count(); ++q)
            if (!dir->quantum_is_unwritten(q)) ++cnt;
        D += cnt;
    }
    if (D > SQUFS_SNAP_MAX_DIR_QUANTA) return -ENOSPC;

    const uint32_t P = K + T + D;
    const uint32_t run_extents = (P + 1 + SQUFS_QUANTA_PER_EXT - 1) / SQUFS_QUANTA_PER_EXT;

    // The payload run must be contiguous: the manifest addresses it as
    // (extent0, count). Find the first free window of run_extents.
    std::vector<uint32_t> run;
    {
        uint64_t window = 0;
        while (window + run_extents <= ext_capacity_) {
            bool fits = true;
            for (uint64_t k = 0; k < run_extents; ++k) {
                if (bm_.get(window + k)) {
                    window += k + 1;
                    fits = false;
                    break;
                }
            }
            if (fits) break;
        }
        if (window + run_extents > ext_capacity_) return -ENOSPC;
    if (bm_.alloc_run(window, run_extents) != 0) return -ENOSPC;
        for (uint64_t k = 0; k < run_extents; ++k)
            run.push_back(static_cast<uint32_t>(window + k));
    }

    // Capture the bitmap AFTER the run allocation: the snapshot's allocation
    // state must keep its own payload run allocated — a rollback restores
    // exactly this image, and the payload has to survive it (self-reference
    // is the consistency invariant, not a leak).
    std::vector<std::array<uint8_t, SQUFS_QUANTUM_BYTES>> images(P + 1);
    for (uint32_t q = 0; q < K; ++q)
        if (bm_.export_quantum(q, images[q].data()) != 0)return -EIO;

    for (uint32_t q = 0; q < T; ++q)
        if (itab_.export_quantum(q, images[K + q].data()) != 0)return -EIO;

    std::vector<SnapDirEntV1> ents(D);
    uint32_t idx = K + T;
    const uint64_t data_base_q = data_off_ / SQUFS_QUANTUM_BYTES;
    for (uint32_t ino = 1; ino < itab_.count(); ++ino) {
        const InodeV1* inode = itab_.get(ino);
        if (!inode || inode->state != 1 || (inode->mode & S_IFMT) != S_IFDIR) continue;
        Dir* dir = nullptr;
    if (get_dir(ino, dir) != 0)return -EIO;
        const std::vector<uint32_t>& dext = dir->extents();
        for (uint32_t q = 0; q < dir->quantum_count(); ++q) {
            if (dir->quantum_is_unwritten(q)) continue;
            if (dir->export_quantum(q, images[idx].data()) != 0)return -EIO;
            ents[idx - K - T].target_qidx = static_cast<uint32_t>(data_base_q) +
                dext[q / SQUFS_QUANTA_PER_EXT] * SQUFS_QUANTA_PER_EXT +
                (q % SQUFS_QUANTA_PER_EXT);
            ents[idx - K - T].ino = ino;
            ++idx;
        }
    }

    // Persist the payload-extent allocation (bitmap META txn), then the payload
    // extents themselves (DATA txns, each already carrying quantum checksums).
    // Payload occupies ceil(P/8) extents of the run; the manifest quantum
    // shares the last payload extent or sits at quantum 0 of the next one.
    if (commit() != 0)return -EIO;
    const uint32_t payload_extents = (P + SQUFS_QUANTA_PER_EXT - 1) / SQUFS_QUANTA_PER_EXT;
    for (uint32_t e = 0; e < payload_extents; ++e) {
        uint8_t merged[SQUFS_EXTENT_BYTES]{};
        uint32_t mask = 0;
        for (uint32_t q = 0; q < SQUFS_QUANTA_PER_EXT; ++q) {
            const uint32_t lin = e * SQUFS_QUANTA_PER_EXT + q;
            if (lin >= P) break;
            std::memcpy(merged + q * SQUFS_QUANTUM_BYTES, images[lin].data(),
                        SQUFS_QUANTUM_BYTES);
            mask |= 1u << q;
        }
    if (wal_.write_extent(data_off_ + static_cast<uint64_t>(run[e]) * SQUFS_EXTENT_BYTES,
                              merged, mask) != 0)
           return -EIO;
    }

    // Manifest quantum (last linear quantum of the run) + WAL_TYPE_SNAPSHOT
    // journal + anchor cell update: the snapshot becomes visible only with the
    // anchor store, so a crash leaves it either fully absent or fully present.
    SnapManifestV1 man{};
    std::memcpy(man.magic, SQUFS_SNAP_MANIFEST_MAGIC, 8);
    man.version = SQUFS_SNAP_VERSION;
    man.name_len = static_cast<uint32_t>(name.size());
    std::memcpy(man.name, name.data(), name.size());
    man.created_unix = now_seconds();
    man.wal_epoch = wal_.next_seq() - 1;
    man.bm_quanta = K;
    man.in_quanta = T;
    man.dir_quanta = D;
    man.payload_extent0 = run[0];
    man.payload_extents = run_extents;
    if (anchor.head_qidx != SQUFS_SNAP_NONE) {
        man.prev_qidx = anchor.head_qidx;
        man.prev_valid = 1;
    }
    man.payload_quanta = P;
    std::memcpy(images[P].data(), &man, sizeof(man));
    if (D > 0)
        std::memcpy(images[P].data() + sizeof(SnapManifestV1), ents.data(),
                    static_cast<size_t>(D) * sizeof(SnapDirEntV1));
    snap_seal_manifest_image(images[P].data());
    if (wal_.write_snapshot_q(snap_payload_abs(data_off_, run[0], P),
                              images[P].data()) != 0)
       return -EIO;

    SnapAnchorV1 next = anchor;
    next.seq += 1;
    next.head_qidx = static_cast<uint32_t>(data_base_q) +
                     run[0] * SQUFS_QUANTA_PER_EXT + P;
    next.snap_count += 1;
    next.volume_epoch = wal_.next_seq() - 1;
    if (snap_anchor_store(img_, anchor, next) != 0)return -EIO;

    if (cas && snap_cas_touch(*cas, img_, man, false) != 0)return -EIO;
    return 0;
}

int Fs::snapshot_rm(const std::string& name, CasStore* cas) {
    if (!img_.writable()) return -EROFS;
    if (!mounted_) return -EINVAL;

    SnapAnchorV1 anchor{};
    if (snap_anchor_load(img_, anchor) != 0) return -EIO;
    SnapRef ref;
    bool pred_is_anchor = true;
    uint32_t pred_qidx = SQUFS_SNAP_NONE;
    int rc = snap_chain_find(img_, anchor, name, ref, &pred_is_anchor, &pred_qidx);
    if (rc != 0) return rc;

    std::vector<uint8_t> image;
    if (snap_manifest_load(img_, ref.qidx, image) != 0) return -EIO;
    const SnapManifestV1* man = snap_manifest_ptr(image);

    if (cas && snap_cas_touch(*cas, img_, *man, true) != 0) return -EIO;

    // Unlink from the chain: rewrite the predecessor cell (the anchor itself
    // or the previous manifest, journaled as WAL_TYPE_SNAPSHOT) before freeing
    // extents — a crash in between leaks extents but never resurrects the
    // snapshot and never corrupts the chain.
    if (pred_is_anchor) {
        SnapAnchorV1 next = anchor;
        next.seq += 1;
        next.head_qidx = man->prev_valid ? man->prev_qidx : SQUFS_SNAP_NONE;
        next.snap_count = next.snap_count > 0 ? next.snap_count - 1 : 0;
        next.volume_epoch = wal_.next_seq() - 1;
        if (snap_anchor_store(img_, anchor, next) != 0) return -EIO;
    } else {
        std::vector<uint8_t> pimage;
        if (snap_manifest_load(img_, pred_qidx, pimage) != 0) return -EIO;
        SnapManifestV1* pm = reinterpret_cast<SnapManifestV1*>(pimage.data());
        pm->prev_qidx = man->prev_qidx;
        pm->prev_valid = man->prev_valid;
        snap_seal_manifest_image(pimage.data());
        if (wal_.write_snapshot_q(static_cast<uint64_t>(pred_qidx) * SQUFS_QUANTUM_BYTES,
                                  pimage.data()) != 0)
            return -EIO;
        SnapAnchorV1 next = anchor;
        next.seq += 1;
        next.snap_count = next.snap_count > 0 ? next.snap_count - 1 : 0;
        next.volume_epoch = wal_.next_seq() - 1;
        if (snap_anchor_store(img_, anchor, next) != 0) return -EIO;
    }
    return free_run(man->payload_extent0, man->payload_extents);
}

int Fs::snapshot_list(std::vector<SnapInfo>& out) const {
    out.clear();
    SnapAnchorV1 anchor{};
    if (snap_anchor_load(img_, anchor) != 0) return -EIO;
    std::vector<SnapRef> chain;
    if (snap_chain_list(img_, anchor, chain) != 0) return -EIO;
    for (const SnapRef& r : chain) {
        SnapInfo info;
        info.name = r.name;
        info.created_unix = r.created_unix;
        info.wal_epoch = r.wal_epoch;
        info.extent = r.qidx;
        out.push_back(std::move(info));
    }
    return 0;
}

int Fs::snapshot_rollback(const std::string& name, CasStore* cas) {
    if (!img_.writable()) return -EROFS;
    if (!mounted_) return -EINVAL;

    SnapAnchorV1 anchor{};
    if (snap_anchor_load(img_, anchor) != 0) return -EIO;
    std::vector<SnapRef> chain;
    if (snap_chain_list(img_, anchor, chain) != 0) return -EIO;
    size_t target_pos = chain.size();
    for (size_t i = 0; i < chain.size(); ++i) {
        if (chain[i].name == name) {
            target_pos = i;
            break;
        }
    }
    if (target_pos == chain.size()) return -ENOENT;
    const SnapRef& target = chain[target_pos];

    std::vector<uint8_t> image;
    if (snap_manifest_load(img_, target.qidx, image) != 0) return -EIO;
    const SnapManifestV1* man = snap_manifest_ptr(image);
    const uint32_t K = man->bm_quanta, T = man->in_quanta, D = man->dir_quanta;
    const uint32_t P = K + T + D;

    // Load + validate the payload images, then restore them to their live
    // targets in WAL_TYPE_META batches (<= 8 quanta per transaction): a crash
    // mid-rollback is completed by replay, never left half-applied.
    std::vector<std::array<uint8_t, SQUFS_QUANTUM_BYTES>> payload(P);
    for (uint32_t i = 0; i < P; ++i) {
        if (img_.read_at(snap_payload_abs(data_off_, man->payload_extent0, i),
                         payload[i].data(), SQUFS_QUANTUM_BYTES) != 0)
            return -EIO;
    }
    const SnapDirEntV1* entries = reinterpret_cast<const SnapDirEntV1*>(
        image.data() + sizeof(SnapManifestV1));
    for (uint32_t q = 0; q < K; ++q) {
        BitmapQuantumV1 bmq{};
        std::memcpy(&bmq, payload[q].data(), sizeof(bmq));
        if (!validate_bitmap_quantum(bmq) || bmq.quantum_index != q) return -EIO;
    }
    for (uint32_t q = 0; q < T; ++q) {
        const InodeV1* recs = reinterpret_cast<const InodeV1*>(payload[K + q].data());
        for (uint32_t s = 0; s < SQUFS_INODES_PER_QUANT; ++s)
            if (!validate_inode(recs[s])) return -EIO;
    }
    for (uint32_t j = 0; j < D; ++j) {
        DirQuantumV1 dqm{};
        std::memcpy(&dqm, payload[K + T + j].data(), sizeof(dqm));
    if (!validate_dir_quantum(dqm) || dqm.ino != entries[j].ino) return -EIO;
    }

    // Crash-safe restore order (ADR-116): the bitmap area is restored LAST.
    // Every intermediate state is then consistent — the current bitmap is a
    // superset of every extent the snapshot's inode table / directories
    // reference (nothing referenced was freed since the snapshot), so any mix
    // of "snapshot inode/dir quanta + not-yet-restored bitmap quanta" passes
    // the cross-reference checks, and a crash mid-rollback is completed by
    // replay into a valid fs (never a hybrid). The chain cut and the payload
    // frees of the newer snapshots go first: after the anchor store, the
    // truncated snapshots are unreachable, and freeing their runs before the
    // bitmap restore keeps the restored snapshot bitmap free of stale bits.
    if (target_pos > 0) {
        SnapAnchorV1 next = anchor;
        next.seq += 1;
        next.head_qidx = target.qidx;
        next.snap_count = static_cast<uint32_t>(chain.size() - target_pos);
        next.volume_epoch = wal_.next_seq() - 1;
    if (snap_anchor_store(img_, anchor, next) != 0) return -EIO;
        for (size_t i = 0; i < target_pos; ++i) {
            std::vector<uint8_t> newer;
    if (snap_manifest_load(img_, chain[i].qidx, newer) != 0) return -EIO;
            const SnapManifestV1* nm = snap_manifest_ptr(newer);
            if (cas && snap_cas_touch(*cas, img_, *nm, true) != 0) return -EIO;
            if (free_run(nm->payload_extent0, nm->payload_extents) != 0) return -EIO;
        }
    }

    std::vector<MetaTarget> batch;
    auto flush_batch = [&]() -> int {
        if (batch.empty()) return 0;
        const int rc = wal_.write_meta(batch.data(), static_cast<uint32_t>(batch.size()));
        batch.clear();
        return rc;
    };
    const uint64_t bm_base = meta_bitmap_base();
    const uint64_t in_base = meta_inode_base(layout_);
    // Inode table and directory quanta first, bitmap area strictly last.
    // Payload layout: [0,K) bitmap, [K,K+T) inode table, [K+T,P) dir images.
    for (uint32_t pass = 0; pass < 3; ++pass) {
        // pass 0: inode table images (payload [K, K+T)); pass 1: dir images
        // (payload [K+T, P)); pass 2: bitmap images (payload [0, K)).
        const uint32_t count = pass == 0 ? T : (pass == 1 ? D : K);
        for (uint32_t i = 0; i < count; ++i) {
            const uint32_t pidx = pass == 0 ? K + i : (pass == 1 ? K + T + i : i);
            uint64_t target_off;
            if (pass == 0) {
                target_off = in_base + static_cast<uint64_t>(i) * SQUFS_QUANTUM_BYTES;
            } else if (pass == 1) {
                target_off = static_cast<uint64_t>(entries[i].target_qidx) *
                             SQUFS_QUANTUM_BYTES;
            } else {
                target_off = bm_base + static_cast<uint64_t>(i) * SQUFS_QUANTUM_BYTES;
            }
            batch.push_back({target_off, payload[pidx].data()});
            if (batch.size() == SQUFS_QUANTA_PER_EXT)
                if (flush_batch() != 0) return -EIO;
        }
        if (flush_batch() != 0) return -EIO;
    }

    // The on-disk metadata is the snapshot's; refresh the in-memory view.
    dirs_.clear();
    if (load_meta() != 0) return -EIO;
    return erase_wal_slots();
}

int Fs::check() const {
    uint8_t image[SQUFS_QUANTUM_BYTES];
    for (uint32_t q = 0; q < bm_.quantum_count(); ++q) {
        if (bm_.export_quantum(q, image) != 0) return -EIO;
        BitmapQuantumV1 bmq{};
        std::memcpy(&bmq, image, sizeof(bmq));
        if (!validate_bitmap_quantum(bmq)) return -EIO;
    }
    for (uint32_t q = 0; q < itab_.quantum_count(); ++q) {
        if (itab_.export_quantum(q, image) != 0) return -EIO;
        const InodeV1* recs = reinterpret_cast<const InodeV1*>(image);
        for (uint32_t s = 0; s < SQUFS_INODES_PER_QUANT; ++s)
            if (!validate_inode(recs[s])) return -EIO;
    }
    for (const auto& kv : dirs_) {
        const Dir* dir = kv.second.get();
        for (uint32_t q = 0; q < dir->quantum_count(); ++q) {
            if (dir->export_quantum(q, image) != 0) return -EIO;
            DirQuantumV1 dqm{};
            std::memcpy(&dqm, image, sizeof(dqm));
            if (!validate_dir_quantum(dqm) || dqm.ino != kv.first) return -EIO;
        }
    }
    for (uint32_t i = 1; i < itab_.count(); ++i) {
        const InodeV1* ino = itab_.get(i);
        if (ino->state != 1) continue;
        if (ino->nlink == 0) return -EIO;
        for (uint32_t e = 0; e < ino->extent_count; ++e)
            if (ino->extents[e] >= ext_capacity_ || !bm_.get(ino->extents[e])) return -EIO;
    }
    const InodeV1* root = itab_.get(SQUFS_INO_ROOT);
    if (!root || root->state != 1 || (root->mode & S_IFMT) != S_IFDIR) return -EIO;
    return 0;
}

} // namespace squfs
