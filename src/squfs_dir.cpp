// SPDX-License-Identifier: GPL-3.0
#include "squfs_dir.h"
#include "squfs_crypto.h"
#include "squfs_image.h"
#include <cerrno>
#include <ctime>
#include <cstring>
#include <sys/stat.h>

namespace squfs {

bool valid_leaf_name(const std::string& name) {
    if (name.empty() || name.size() > SQUFS_MAX_NAME_LEN) return false;
    if (name == "." || name == "..") return false;
    if (name.find('/') != std::string::npos || name.find('\0') != std::string::npos) return false;
    return true;
}

static uint64_t now_seconds() { return static_cast<uint64_t>(::time(nullptr)); }

int Dir::load(Image& img, uint64_t data_offset, InodeTable* itab, Bitmap* bitmap, uint32_t ino) {
    const InodeV1* inode = itab ? itab->get(ino) : nullptr;
    if (!inode || inode->state != 1 || (inode->mode & S_IFMT) != S_IFDIR) return -EINVAL;
    ino_ = ino;
    itab_ = itab;
    bitmap_ = bitmap;
    data_offset_ = data_offset;
    extents_.clear();
    for (uint32_t e = 0; e < inode->extent_count; ++e) extents_.push_back(inode->extents[e]);
    quanta_used_.assign(static_cast<size_t>(extents_.size()) * SQUFS_QUANTA_PER_EXT, 0);
    quanta_entries_.resize(quanta_used_.size());
    quanta_unwritten_.assign(quanta_used_.size(), false);
    for (uint32_t e = 0; e < extents_.size(); ++e) {
        for (uint32_t q = 0; q < SQUFS_QUANTA_PER_EXT; ++q) {
            uint8_t image[SQUFS_QUANTUM_BYTES];
            uint64_t off = data_offset_ + static_cast<uint64_t>(extents_[e]) * SQUFS_EXTENT_BYTES +
                           static_cast<uint64_t>(q) * SQUFS_QUANTUM_BYTES;
            if (img.read_at(off, image, sizeof(image)) != 0) return -EIO;
            if (decode_quantum(image, e * SQUFS_QUANTA_PER_EXT + q) != 0) return -EIO;
        }
    }
    dirty_.clear();
    return 0;
}

int Dir::decode_quantum(const uint8_t image[SQUFS_QUANTUM_BYTES], uint32_t linear_q) {
    // An all-zero quantum is an unwritten (yet empty) quantum: fresh extents are
    // formatted lazily, only the quanta that actually hold entries are sealed.
    static const uint8_t zero_quantum[SQUFS_QUANTUM_BYTES]{};
    if (std::memcmp(image, zero_quantum, SQUFS_QUANTUM_BYTES) == 0) {
        quanta_entries_[linear_q].clear();
        quanta_used_[linear_q] = 0;
        quanta_unwritten_[linear_q] = true;
        return 0;
    }
    DirQuantumV1 q{};
    std::memcpy(&q, image, sizeof(q));
    if (!validate_dir_quantum(q)) return -EIO;
    if (q.ino != ino_) return -EIO;
    uint32_t off = 0;
    auto& vec = quanta_entries_[linear_q];
    vec.clear();
    while (off < q.used_bytes) {
        if (q.used_bytes - off < sizeof(DirEntryHeadV1)) return -EIO;
        DirEntryHeadV1 h{};
        std::memcpy(&h, q.entries + off, sizeof(h));
        if (h.name_len == 0 || q.used_bytes - off - sizeof(h) < h.name_len) return -EIO;
        DirEntryView e{};
        e.ino = h.ino;
        e.flags = h.flags;
        e.name.assign(reinterpret_cast<const char*>(q.entries + off + sizeof(h)), h.name_len);
        vec.push_back(std::move(e));
        off += dir_entry_total_bytes(h.name_len);
    }
    quanta_used_[linear_q] = q.used_bytes;
    return 0;
}

int Dir::seal_into(uint32_t linear_q, uint8_t out[SQUFS_QUANTUM_BYTES]) const {
    if (linear_q >= quanta_used_.size()) return -EINVAL;
    DirQuantumV1 q{};
    std::memcpy(q.magic, SQUFS_DIR_MAGIC, 8);
    q.version = SQUFS_VERSION;
    q.ino = ino_;
    uint32_t off = 0;
    for (const DirEntryView& e : quanta_entries_[linear_q]) {
        DirEntryHeadV1 h{};
        h.ino = e.ino;
        h.name_len = static_cast<uint16_t>(e.name.size());
        h.flags = static_cast<uint16_t>(e.flags);
        streebog256(e.name.data(), e.name.size(), h.name_hash);
        uint32_t total = dir_entry_total_bytes(h.name_len);
        if (off + total > SQUFS_DIR_ENTRIES_BYTES) return -EIO;
        std::memcpy(q.entries + off, &h, sizeof(h));
        std::memcpy(q.entries + off + sizeof(h), e.name.data(), e.name.size());
        off += total;
    }
    q.entry_count = static_cast<uint32_t>(quanta_entries_[linear_q].size());
    q.used_bytes = off;
    seal_dir_quantum(q);
    std::memcpy(out, &q, sizeof(q));
    return 0;
}

void Dir::touch_inode() {
    InodeV1* inode = itab_->get(ino_);
    if (!inode) return;
    uint64_t now = now_seconds();
    inode->mtime = now;
    inode->ctime = now;
    itab_->mark_dirty(ino_);
}

uint64_t Dir::free_bytes() const {
    uint64_t free_b = 0;
    for (uint32_t u : quanta_used_) free_b += SQUFS_DIR_ENTRIES_BYTES - u;
    return free_b;
}

bool Dir::can_insert(uint32_t entry_bytes) const {
    if (entry_bytes > SQUFS_DIR_ENTRIES_BYTES) return false;
    if (extents_.size() < SQUFS_MAX_EXTENTS_PER_INODE) return true;
    return free_bytes() >= entry_bytes;
}

bool Dir::would_allocate(uint32_t entry_bytes) const {
    if (entry_bytes > SQUFS_DIR_ENTRIES_BYTES) return false;
    for (uint32_t u : quanta_used_)
        if (u + entry_bytes <= SQUFS_DIR_ENTRIES_BYTES) return false;
    return extents_.size() < SQUFS_MAX_EXTENTS_PER_INODE;
}

int Dir::lookup(const std::string& name, uint32_t& ino) const {
    for (const auto& vec : quanta_entries_) {
        for (const DirEntryView& e : vec) {
            if (e.name == name) {
                ino = e.ino;
                return 0;
            }
        }
    }
    return -ENOENT;
}

int Dir::insert(const std::string& name, uint32_t ino, uint32_t flags) {
    if (!valid_leaf_name(name)) return -EINVAL;
    uint32_t existing = 0;
    if (lookup(name, existing) == 0) return -EEXIST;
    uint32_t entry_bytes = dir_entry_total_bytes(static_cast<uint16_t>(name.size()));

    uint32_t target = quanta_used_.size();
    for (uint32_t q = 0; q < quanta_used_.size(); ++q) {
        if (quanta_used_[q] + entry_bytes <= SQUFS_DIR_ENTRIES_BYTES) {
            target = q;
            break;
        }
    }
    if (target == quanta_used_.size()) {
        if (extents_.size() >= SQUFS_MAX_EXTENTS_PER_INODE) return -ENOSPC;
        uint64_t ext = 0;
        if (bitmap_->alloc(ext) != 0) return -ENOSPC;
        extents_.push_back(static_cast<uint32_t>(ext));
        quanta_used_.resize(quanta_used_.size() + SQUFS_QUANTA_PER_EXT, 0);
        quanta_entries_.resize(quanta_used_.size());
        // Fresh extent: all its quanta are still unwritten on disk; only the
        // target quantum below is sealed now.
        quanta_unwritten_.resize(quanta_used_.size(), true);
        InodeV1* inode = itab_->get(ino_);
        inode->extents[inode->extent_count] = static_cast<uint32_t>(ext);
        ++inode->extent_count;
        itab_->mark_dirty(ino_);
        // Only the target quantum is sealed now; the other seven stay unwritten
        // (all-zero) and are formatted lazily on their first insertion.
        target = static_cast<uint32_t>(extents_.size() - 1) * SQUFS_QUANTA_PER_EXT;
    }

    DirEntryView e{};
    e.ino = ino;
    e.flags = flags;
    e.name = name;
    quanta_entries_[target].push_back(std::move(e));
    quanta_used_[target] += entry_bytes;

    InodeV1* inode = itab_->get(ino_);
    inode->size += entry_bytes;

    uint8_t image[SQUFS_QUANTUM_BYTES];
    if (seal_into(target, image) != 0) return -EIO;
    quanta_unwritten_[target] = false;
    dirty_[target] = {};
    std::memcpy(dirty_[target].data(), image, sizeof(image));
    touch_inode();
    return 0;
}

int Dir::remove(const std::string& name, uint32_t* ino_out) {
    for (uint32_t q = 0; q < quanta_entries_.size(); ++q) {
        auto& vec = quanta_entries_[q];
        for (auto it = vec.begin(); it != vec.end(); ++it) {
            if (it->name == name) {
                uint32_t entry_bytes = dir_entry_total_bytes(static_cast<uint16_t>(it->name.size()));
                if (ino_out) *ino_out = it->ino;
                vec.erase(it);
                quanta_used_[q] -= entry_bytes;
                InodeV1* inode = itab_->get(ino_);
                inode->size -= entry_bytes;
                uint8_t image[SQUFS_QUANTUM_BYTES];
                if (seal_into(q, image) != 0) return -EIO;
                dirty_[q] = {};
                std::memcpy(dirty_[q].data(), image, sizeof(image));
                touch_inode();
                return 0;
            }
        }
    }
    return -ENOENT;
}

std::vector<DirEntryView> Dir::entries() const {
    std::vector<DirEntryView> out;
    for (const auto& vec : quanta_entries_)
        for (const DirEntryView& e : vec) out.push_back(e);
    return out;
}

int Dir::export_quantum(uint32_t linear_q, uint8_t out[SQUFS_QUANTUM_BYTES]) const {
    return seal_into(linear_q, out);
}

bool Dir::quantum_is_unwritten(uint32_t linear_q) const {
    return linear_q < quanta_unwritten_.size() && quanta_unwritten_[linear_q];
}

bool Dir::can_fit(uint32_t entry_bytes) const {
    if (entry_bytes > SQUFS_DIR_ENTRIES_BYTES) return false;
    for (uint32_t q = 0; q < quanta_used_.size(); ++q)
        if (SQUFS_DIR_ENTRIES_BYTES - quanta_used_[q] >= entry_bytes) return true;
    return extents_.size() < SQUFS_MAX_EXTENTS_PER_INODE;
}

bool Dir::would_fit_after_remove(const std::string& name, uint32_t new_entry_bytes) const {
    if (new_entry_bytes > SQUFS_DIR_ENTRIES_BYTES) return false;
    uint32_t src_q = UINT32_MAX;
    uint32_t src_bytes = 0;
    for (uint32_t q = 0; q < quanta_entries_.size(); ++q) {
        for (const DirEntryView& e : quanta_entries_[q]) {
            if (e.name == name) {
                src_q = q;
                src_bytes = dir_entry_total_bytes(static_cast<uint16_t>(e.name.size()));
            }
        }
    }
    if (src_q == UINT32_MAX) return false;
    for (uint32_t q = 0; q < quanta_used_.size(); ++q) {
        uint64_t room = SQUFS_DIR_ENTRIES_BYTES - quanta_used_[q];
        if (q == src_q) room += src_bytes;
        if (room >= new_entry_bytes) return true;
    }
    return extents_.size() < SQUFS_MAX_EXTENTS_PER_INODE; // growth always fits
}

} // namespace squfs
