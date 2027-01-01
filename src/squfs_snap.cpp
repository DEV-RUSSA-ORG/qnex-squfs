// SPDX-License-Identifier: GPL-3.0
#include "squfs_snap.h"
#include "squfs_crypto.h"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <set>
#include <sys/stat.h>

namespace squfs {

static void quantum_seal(uint8_t image[SQUFS_QUANTUM_BYTES], size_t hash_off) {
    std::memset(image + hash_off, 0, 32);
    streebog256(image, SQUFS_QUANTUM_BYTES, image + hash_off);
}

static bool quantum_validate(const uint8_t image[SQUFS_QUANTUM_BYTES], size_t hash_off) {
    uint8_t h[32];
    uint8_t* mutable_image = const_cast<uint8_t*>(image);
    uint8_t save[32];
    std::memcpy(save, mutable_image + hash_off, 32);
    std::memset(mutable_image + hash_off, 0, 32);
    streebog256(mutable_image, SQUFS_QUANTUM_BYTES, h);
    std::memcpy(mutable_image + hash_off, save, 32);
    return std::memcmp(h, image + hash_off, 32) == 0;
}

void snap_seal_manifest_image(uint8_t image[SQUFS_QUANTUM_BYTES]) {
    quantum_seal(image, offsetof(SnapManifestV1, streebog256));
}

bool snap_validate_manifest_image(const uint8_t image[SQUFS_QUANTUM_BYTES]) {
    const SnapManifestV1& m = *reinterpret_cast<const SnapManifestV1*>(image);
    if (std::memcmp(m.magic, SQUFS_SNAP_MANIFEST_MAGIC, 8) != 0) return false;
    if (m.version != SQUFS_SNAP_VERSION) return false;
    if (m.name_len == 0 || m.name_len > SQUFS_SNAP_MAX_NAME) return false;
    if (m.bm_quanta == 0 || m.in_quanta == 0) return false;
    if (m.dir_quanta > SQUFS_SNAP_MAX_DIR_QUANTA) return false;
    if (m.payload_quanta != m.bm_quanta + m.in_quanta + m.dir_quanta) return false;
    if (m.payload_extents == 0) return false;
    return quantum_validate(image, offsetof(SnapManifestV1, streebog256));
}

void snap_seal_anchor(SnapAnchorV1& a) {
    uint8_t* image = reinterpret_cast<uint8_t*>(&a);
    quantum_seal(image, offsetof(SnapAnchorV1, streebog256));
}

bool snap_validate_anchor(const SnapAnchorV1& a) {
    if (std::memcmp(a.magic, SQUFS_SNAP_ANCHOR_MAGIC, 8) != 0) return false;
    if (a.version != SQUFS_SNAP_VERSION) return false;
    return quantum_validate(reinterpret_cast<const uint8_t*>(&a), offsetof(SnapAnchorV1, streebog256));
}

static uint64_t anchor_slot_offset(uint32_t slot) {
    return slot == 0 ? SQUFS_SNAP_ANCHOR_A : SQUFS_SNAP_ANCHOR_B;
}

int snap_anchor_load(Image& img, SnapAnchorV1& out) {
    out = SnapAnchorV1{};
    out.head_qidx = SQUFS_SNAP_NONE;
    const SnapAnchorV1* best = nullptr;
    SnapAnchorV1 candidates[2];
    for (uint32_t s = 0; s < 2; ++s) {
        if (img.read_at(anchor_slot_offset(s), &candidates[s], sizeof(SnapAnchorV1)) != 0)
            return -EIO;
        if (snap_validate_anchor(candidates[s]) &&
            (!best || candidates[s].seq > best->seq))
            best = &candidates[s];
    }
    if (best) out = *best;
    return 0;
}

int snap_anchor_store(Image& img, const SnapAnchorV1& cur, const SnapAnchorV1& next,
                      uint32_t* slot_out) {
    SnapAnchorV1 sealed = next;
    // The "empty" template returned by snap_anchor_load carries no magic; every
    // stored image must be a fully formed anchor.
    std::memcpy(sealed.magic, SQUFS_SNAP_ANCHOR_MAGIC, 8);
    sealed.version = SQUFS_SNAP_VERSION;
    if (sealed.seq != cur.seq + 1) return -EINVAL;
    snap_seal_anchor(sealed);
    const uint32_t slot = sealed.seq & 1u; // seq 1 -> B, 2 -> A, alternating
    if (!img.writable()) return -EPERM;
    if (img.write_at(anchor_slot_offset(slot), &sealed, sizeof(sealed)) != 0) return -EIO;
    if (img.sync() != 0) return -EIO;
    if (slot_out) *slot_out = slot;
    return 0;
}

int snap_manifest_load(Image& img, uint32_t qidx, std::vector<uint8_t>& image_out) {
    if (qidx == SQUFS_SNAP_NONE) return -EINVAL;
    const uint64_t abs = static_cast<uint64_t>(qidx) * SQUFS_QUANTUM_BYTES;
    if (abs + SQUFS_QUANTUM_BYTES > img.info().sb.total_bytes) return -EINVAL;
    image_out.assign(SQUFS_QUANTUM_BYTES, 0);
    if (img.read_at(abs, image_out.data(), SQUFS_QUANTUM_BYTES) != 0) return -EIO;
    if (!snap_validate_manifest_image(image_out.data())) return -EIO;
    return 0;
}

static int chain_walk(Image& img, const SnapAnchorV1& anchor, const std::string* want,
                      std::vector<SnapRef>* list, SnapRef* found,
                      bool* pred_is_anchor, uint32_t* pred_qidx) {
    if (anchor.head_qidx == SQUFS_SNAP_NONE) return want ? -ENOENT : 0;
    std::set<uint32_t> visited;
    uint32_t qidx = anchor.head_qidx;
    uint32_t prev_qidx = SQUFS_SNAP_NONE;
    bool prev_is_anchor = true;
    const uint32_t guard_limit = anchor.snap_count + 8 < 1024 ? 1024 : anchor.snap_count + 8;
    for (uint32_t hops = 0; hops < guard_limit; ++hops) {
        if (qidx == SQUFS_SNAP_NONE) return want ? -ENOENT : 0;
        if (!visited.insert(qidx).second) return -EIO; // cycle
        std::vector<uint8_t> image;
        if (snap_manifest_load(img, qidx, image) != 0) return -EIO;
        const SnapManifestV1* m = snap_manifest_ptr(image);
        SnapRef ref;
        ref.qidx = qidx;
        ref.name.assign(m->name, m->name_len);
        ref.created_unix = m->created_unix;
        ref.wal_epoch = m->wal_epoch;
        if (list) list->push_back(ref);
        if (want && ref.name == *want) {
            if (found) *found = ref;
            if (pred_is_anchor) *pred_is_anchor = prev_is_anchor;
            if (pred_qidx) *pred_qidx = prev_qidx;
            return 0;
        }
        prev_qidx = qidx;
        prev_is_anchor = false;
        qidx = m->prev_valid ? m->prev_qidx : SQUFS_SNAP_NONE;
    }
    return -EIO;
}

int snap_chain_list(Image& img, const SnapAnchorV1& anchor, std::vector<SnapRef>& out) {
    return chain_walk(img, anchor, nullptr, &out, nullptr, nullptr, nullptr);
}

int snap_chain_find(Image& img, const SnapAnchorV1& anchor, const std::string& name,
                    SnapRef& out, bool* pred_is_anchor, uint32_t* pred_qidx) {
    return chain_walk(img, anchor, &name, nullptr, &out, pred_is_anchor, pred_qidx);
}

// ---------------------------------------------------------------------------
// SnapshotView
// ---------------------------------------------------------------------------

int SnapshotView::open(Image& img, const std::string& name) {
    const SuperblockV1& sb = img.info().sb;
    if (sb.meta.meta_rev != SQUFS_META_REV1) return -EINVAL;
    SnapAnchorV1 anchor{};
    if (snap_anchor_load(img, anchor) != 0) return -EIO;
    SnapRef ref;
    if (snap_chain_find(img, anchor, name, ref) != 0) return -ENOENT;
    if (snap_manifest_load(img, ref.qidx, manifest_image_) != 0) return -EIO;

    img_ = &img;
    data_offset_ = sb.data_offset;
    man_ = snap_manifest_ptr(manifest_image_);
    name_.assign(man_->name, man_->name_len);

    const uint32_t K = man_->bm_quanta, T = man_->in_quanta, D = man_->dir_quanta;
    const uint32_t P = K + T + D;
    payload_.resize(P);
    for (uint32_t i = 0; i < P; ++i) {
        if (img.read_at(snap_payload_abs(data_offset_, man_->payload_extent0, i),
                        payload_[i].data(), SQUFS_QUANTUM_BYTES) != 0)
            return -EIO;
    }
    // Every payload quantum is self-checksummed; validate before serving data.
    for (uint32_t q = 0; q < K; ++q) {
        BitmapQuantumV1 bmq{};
        std::memcpy(&bmq, payload_[q].data(), sizeof(bmq));
        if (!validate_bitmap_quantum(bmq) || bmq.quantum_index != q) return -EIO;
    }
    for (uint32_t q = 0; q < T; ++q) {
        const InodeV1* recs = reinterpret_cast<const InodeV1*>(payload_[K + q].data());
        for (uint32_t s = 0; s < SQUFS_INODES_PER_QUANT; ++s)
            if (!validate_inode(recs[s])) return -EIO;
    }
    const SnapDirEntV1* entries = reinterpret_cast<const SnapDirEntV1*>(
        manifest_image_.data() + sizeof(SnapManifestV1));
    for (uint32_t j = 0; j < D; ++j) {
        DirQuantumV1 dqm{};
        std::memcpy(&dqm, payload_[K + T + j].data(), sizeof(dqm));
        if (!validate_dir_quantum(dqm) || dqm.ino != entries[j].ino) return -EIO;
        dir_qidx_[entries[j].target_qidx] = K + T + j;
    }

    if (bm_.reset(sb.extent_count, K) != 0) return -EINVAL;
    for (uint32_t q = 0; q < K; ++q)
        if (bm_.import_quantum(q, payload_[q].data()) != 0) return -EIO;
    if (itab_.reset(sb.meta.inode_count, T) != 0) return -EINVAL;
    for (uint32_t q = 0; q < T; ++q)
        if (itab_.import_quantum(q, payload_[K + q].data()) != 0) return -EIO;

    const InodeV1* root = itab_.get(SQUFS_INO_ROOT);
    if (!root || root->state != 1 || (root->mode & S_IFMT) != S_IFDIR) return -EIO;
    return 0;
}

int SnapshotView::dir_entries(uint32_t ino, std::vector<DirEntryView>& out) const {
    const InodeV1* inode = itab_.get(ino);
    if (!inode || inode->state != 1 || (inode->mode & S_IFMT) != S_IFDIR) return -EINVAL;
    const uint64_t data_base_q = data_offset_ / SQUFS_QUANTUM_BYTES;
    out.clear();
    for (uint32_t e = 0; e < inode->extent_count; ++e) {
        for (uint32_t q = 0; q < SQUFS_QUANTA_PER_EXT; ++q) {
            const uint32_t target_qidx = static_cast<uint32_t>(data_base_q) +
                                         inode->extents[e] * SQUFS_QUANTA_PER_EXT + q;
            auto it = dir_qidx_.find(target_qidx);
            if (it == dir_qidx_.end()) continue; // unwritten at snapshot time
            const std::array<uint8_t, SQUFS_QUANTUM_BYTES>& image = payload_[it->second];
            DirQuantumV1 dqm{};
            std::memcpy(&dqm, image.data(), sizeof(dqm));
            if (!validate_dir_quantum(dqm) || dqm.ino != ino) return -EIO;
            uint32_t off = 0;
            while (off < dqm.used_bytes) {
                if (dqm.used_bytes - off < sizeof(DirEntryHeadV1)) return -EIO;
                DirEntryHeadV1 h{};
                std::memcpy(&h, dqm.entries + off, sizeof(h));
                if (h.name_len == 0 || dqm.used_bytes - off - sizeof(h) < h.name_len) return -EIO;
                DirEntryView v{};
                v.ino = h.ino;
                v.flags = h.flags;
                v.name.assign(reinterpret_cast<const char*>(dqm.entries + off + sizeof(h)), h.name_len);
                out.push_back(std::move(v));
                off += dir_entry_total_bytes(h.name_len);
            }
        }
    }
    return 0;
}

int SnapshotView::walk(const std::string& path, uint32_t& ino_out) const {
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
        ino_out = SQUFS_INO_ROOT;
        return 0;
    }
    std::vector<uint32_t> stack = {SQUFS_INO_ROOT};
    uint32_t cur = SQUFS_INO_ROOT;
    for (size_t i = 0; i < comps.size(); ++i) {
        const std::string& c = comps[i];
        if (c == "..") {
            if (stack.size() > 1) stack.pop_back();
            cur = stack.back();
            continue;
        }
        std::vector<DirEntryView> entries;
        if (dir_entries(cur, entries) != 0) return -ENOENT;
        uint32_t child = 0;
        bool hit = false;
        for (const DirEntryView& e : entries) {
            if (e.name == c) {
                child = e.ino;
                hit = true;
                break;
            }
        }
        if (!hit) return -ENOENT;
        if (i + 1 < comps.size()) {
            const InodeV1* ci = itab_.get(child);
            if (!ci || ci->state != 1 || (ci->mode & S_IFMT) != S_IFDIR) return -ENOTDIR;
        }
        stack.push_back(child);
        cur = child;
    }
    ino_out = cur;
    return 0;
}

int SnapshotView::ls(const std::string& path, std::vector<DirEntryView>& out) const {
    uint32_t ino = 0;
    if (walk(path, ino) != 0) return -ENOENT;
    return dir_entries(ino, out);
}

int SnapshotView::stat(const std::string& path, InodeV1& out) const {
    uint32_t ino = 0;
    if (walk(path, ino) != 0) return -ENOENT;
    const InodeV1* inode = itab_.get(ino);
    if (!inode || inode->state != 1) return -ENOENT;
    out = *inode;
    return 0;
}

int SnapshotView::read(const std::string& path, uint64_t offset, std::vector<uint8_t>& out) const {
    InodeV1 st{};
    if (stat(path, st) != 0) return -ENOENT;
    if ((st.mode & S_IFMT) != S_IFREG) return -EINVAL;
    if (offset >= st.size) {
        out.clear();
        return 0;
    }
    const uint64_t len = std::min<uint64_t>(out.size(), st.size - offset);
    uint64_t done = 0;
    while (done < len) {
        const uint64_t pos = offset + done;
        const uint32_t ext_idx = static_cast<uint32_t>(pos / SQUFS_EXTENT_BYTES);
        if (ext_idx >= st.extent_count) return -EIO;
        const uint64_t within = pos % SQUFS_EXTENT_BYTES;
        const uint64_t chunk = std::min<uint64_t>(len - done, SQUFS_EXTENT_BYTES - within);
        if (img_->read_at(data_offset_ + static_cast<uint64_t>(st.extents[ext_idx]) * SQUFS_EXTENT_BYTES +
                              within,
                          out.data() + done, static_cast<size_t>(chunk)) != 0)
            return -EIO;
        done += chunk;
    }
    out.resize(static_cast<size_t>(len));
    return 0;
}

} // namespace squfs
