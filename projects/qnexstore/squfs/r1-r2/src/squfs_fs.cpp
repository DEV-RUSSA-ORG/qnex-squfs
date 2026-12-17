// SPDX-License-Identifier: GPL-3.0
#include "squfs_fs.h"
#include "squfs_meta.h"
#include <cerrno>
#include <ctime>
#include <cstring>
#include <deque>
#include <sys/stat.h>

namespace squfs {

static uint64_t now_seconds() { return static_cast<uint64_t>(::time(nullptr)); }

Fs::Fs(Image& img, WalEngine& wal) : img_(img), wal_(wal) {}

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
    if (!dir.can_insert(entry_bytes)) return -ENOSPC;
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

    Dir* src_dir = nullptr;
    Dir* dst_dir = nullptr;
    if (get_dir(rs.parent, src_dir) != 0) return -EINVAL;
    if (get_dir(rd.parent, dst_dir) != 0) return -EINVAL;

    uint32_t entry_bytes = dir_entry_total_bytes(static_cast<uint16_t>(rd.leaf.size()));
    if (rs.parent == rd.parent) {
        // One directory: the removed source entry frees at least as much space as
        // same-name entries occupy; a shorter/longer replacement is bounded by the
        // full quantum set, so growth is impossible after the removal.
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
