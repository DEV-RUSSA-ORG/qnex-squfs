// SPDX-License-Identifier: GPL-3.0
#include "squfs_mtele.h"
#include "squfs_crypto.h"
#include "squfs_fs.h"
#include "squfs_image.h"
#include <gcrypt.h>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <map>

namespace squfs {

namespace {

void put_le16(uint8_t* p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
void put_le32(uint8_t* p, uint32_t v) {
    for (int i = 0; i < 4; ++i) p[i] = (v >> (8 * i)) & 0xff;
}
void put_le64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = (v >> (8 * i)) & 0xff;
}
uint16_t get_le16(const uint8_t* p) { return static_cast<uint16_t>(p[0] | (p[1] << 8)); }
uint32_t get_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t get_le64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

void seal_block(uint8_t* block, size_t trailer_off) {
    std::memset(block + trailer_off, 0, 32);
    streebog256(block, trailer_off, block + trailer_off);
}

bool check_block(const uint8_t* block, size_t trailer_off) {
    uint8_t sum[32];
    streebog256(block, trailer_off, sum);
    return std::memcmp(sum, block + trailer_off, 32) == 0;
}

/* ---------- export ---------- */

int export_walk(Fs& fs, Image& data, CasStore& cas, const std::string& dir,
                uint64_t data_off, MteleManifest& out, std::string& err,
                std::map<uint32_t, uint32_t>& link_groups, uint32_t& next_group) {
    std::vector<DirEntryView> ents;
    const int rc = fs.ls(dir, ents);
    if (rc != 0) {
        err = "mtele: ls " + dir + " failed (" + std::to_string(rc) + ")";
        return rc;
    }
    for (const DirEntryView& e : ents) {
        const std::string path = dir == "/" ? "/" + e.name : dir + "/" + e.name;
        InodeV1 st{};
        const int src = fs.stat(path, st);
        if (src != 0) {
            err = "mtele: stat " + path + " failed";
            return src;
        }
        MteleEntry me;
        me.path = path;
        me.mode = st.mode;
        me.uid = st.uid;
        me.gid = st.gid;
        me.size = st.size;
        me.mtime = st.mtime;
        me.nlink = st.nlink;
        me.is_dir = (e.flags & SQUFS_ENT_F_DIR) != 0;
        if (me.is_dir) {
            me.size = 0;
            out.entries.push_back(me);
            const int wr = export_walk(fs, data, cas, path, data_off, out, err, link_groups, next_group);
            if (wr != 0)
                return wr;
            continue;
        }
        if (st.nlink > 1) {
            auto it = link_groups.find(e.ino);
            if (it == link_groups.end()) {
                const uint32_t g = ++next_group;
                link_groups[e.ino] = g;
                me.link_group = g;
                me.link_rep = true;
            } else {
                me.link_group = it->second;
            }
        }
        const uint64_t nquanta = (st.size + SQUFS_QUANTUM_BYTES - 1) / SQUFS_QUANTUM_BYTES;
        me.quanta.reserve(static_cast<size_t>(nquanta));
        uint8_t qbuf[SQUFS_QUANTUM_BYTES];
        for (uint32_t qi = 0; qi < nquanta; ++qi) {
            const uint32_t ext = st.extents[qi / SQUFS_QUANTA_PER_EXT];
            const uint64_t aq = static_cast<uint64_t>(ext) * SQUFS_QUANTA_PER_EXT + (qi % SQUFS_QUANTA_PER_EXT);
            const int rrc = data.read_at(data_off + aq * SQUFS_QUANTUM_BYTES, qbuf, sizeof(qbuf));
            if (rrc != 0) {
                err = "mtele: read quantum " + std::to_string(qi) + " of " + path;
                return -EIO;
            }
            CasAddr addr;
            CasError ce = CasError::None;
            if (!cas.put(qbuf, sizeof(qbuf), addr, &ce)) {
                err = "mtele: cas put failed for " + path + " (" + std::to_string(static_cast<int>(ce)) + ")";
                return -EIO;
            }
            me.quanta.push_back(addr);
        }
        out.entries.push_back(std::move(me));
    }
    return 0;
}

/* ---------- serialization ----------
 * Block stream: manifest header (80B trailer at 48), then per entry:
 * entry header (128B, trailer at 96), path (8-padded), quantum addresses. */

constexpr size_t kManHdrBytes = 96;
constexpr size_t kEntryHdrBytes = 128;
constexpr size_t kEntryTrailerOff = 96;

} // namespace

int mtele_export(Fs& fs, Image& data, CasStore& cas, MteleManifest& out,
                 uint64_t gen, std::string& err) {
    if (!fs.mounted()) {
        err = "mtele: fs not mounted";
        return -EINVAL;
    }
    out.gen = gen;
    std::memset(out.data_digest, 0, 32);
    out.entries.clear();
    std::map<uint32_t, uint32_t> link_groups;
    uint32_t next_group = 0;
    const int rc = export_walk(fs, data, cas, "/", fs.data_offset(), out, err, link_groups, next_group);
    if (rc != 0)
        return rc;
    std::sort(out.entries.begin(), out.entries.end(),
              [](const MteleEntry& a, const MteleEntry& b) { return a.path < b.path; });

    /* data digest: Streebog over every file's size bytes in path order */
    gcry_md_hd_t hd;
    gcry_md_open(&hd, GCRY_MD_STRIBOG256, 0);
    for (const MteleEntry& me : out.entries) {
        if (me.is_dir)
            continue;
        uint64_t left = me.size;
        for (size_t qi = 0; qi < me.quanta.size() && left > 0; ++qi) {
            std::vector<uint8_t> content;
            if (!cas.get(me.quanta[qi], content) || content.size() != SQUFS_QUANTUM_BYTES) {
                gcry_md_close(hd);
                err = "mtele: cas render failed for " + me.path;
                return -EIO;
            }
            const size_t take = left < SQUFS_QUANTUM_BYTES ? static_cast<size_t>(left) : SQUFS_QUANTUM_BYTES;
            gcry_md_write(hd, content.data(), take);
            left -= take;
        }
    }
    uint8_t* d = gcry_md_read(hd, GCRY_MD_STRIBOG256);
    for (size_t i = 0; i < 32; ++i) out.data_digest[i] = d[31 - i];
    gcry_md_close(hd);
    return 0;
}

int mtele_serialize(std::vector<uint8_t>& out, const MteleManifest& m, std::string& err) {
    out.clear();
    /* manifest header */
    uint8_t hdr[kManHdrBytes];
    std::memset(hdr, 0, sizeof(hdr));
    std::memcpy(hdr, SQUFS_MTELE_MAGIC, 8);
    put_le32(hdr + 8, SQUFS_MTELE_SCHEMA);
    put_le64(hdr + 12, m.gen);
    put_le32(hdr + 20, static_cast<uint32_t>(m.entries.size()));
    std::memcpy(hdr + 24, m.data_digest, 32);
    /* reserved [56..64); trailer at 64 */
    seal_block(hdr, 64);
    out.insert(out.end(), hdr, hdr + sizeof(hdr));

    for (const MteleEntry& me : m.entries) {
        if (me.path.empty() || me.path[0] != '/' || me.path.size() > 65535) {
            err = "mtele: bad path in manifest";
            return -EINVAL;
        }
        const uint32_t pbytes = static_cast<uint32_t>((me.path.size() + 7) & ~static_cast<size_t>(7));
        uint8_t eh[kEntryHdrBytes];
        std::memset(eh, 0, sizeof(eh));
        put_le16(eh + 0, static_cast<uint16_t>(me.path.size()));
        eh[2] = static_cast<uint8_t>((me.is_dir ? 1 : 0) | (me.link_rep ? 2 : 0));
        put_le32(eh + 4, me.mode);
        put_le32(eh + 8, me.uid);
        put_le32(eh + 12, me.gid);
        put_le64(eh + 16, me.size);
        put_le64(eh + 24, me.mtime);
        put_le32(eh + 32, me.nlink);
        put_le32(eh + 36, me.link_group);
        put_le32(eh + 40, static_cast<uint32_t>(me.quanta.size()));
        put_le32(eh + 44, pbytes);
        /* [48..96) reserved; trailer at 96 */
        seal_block(eh, kEntryTrailerOff);
        out.insert(out.end(), eh, eh + sizeof(eh));
        const size_t poff = out.size();
        out.resize(poff + pbytes, 0);
        std::memcpy(out.data() + poff, me.path.data(), me.path.size());
        for (const CasAddr& a : me.quanta) {
            const size_t qoff = out.size();
            out.resize(qoff + 33, 0);
            out[qoff] = a.kind;
            std::memcpy(out.data() + qoff + 1, a.digest, 32);
        }
    }
    return 0;
}

int mtele_deserialize(MteleManifest& m, const uint8_t* buf, size_t len, std::string& err) {
    if (buf == nullptr || len < kManHdrBytes) {
        err = "mtele: short manifest";
        return -EBADMSG;
    }
    if (std::memcmp(buf, SQUFS_MTELE_MAGIC, 8) != 0) {
        err = "mtele: bad magic";
        return -EPROTOTYPE;
    }
    if (get_le32(buf + 8) != SQUFS_MTELE_SCHEMA) {
        err = "mtele: unknown schema";
        return -EOPNOTSUPP;
    }
    if (!check_block(buf, 64)) {
        err = "mtele: manifest header checksum";
        return -EBADMSG;
    }
    m.gen = get_le64(buf + 12);
    const uint32_t count = get_le32(buf + 20);
    std::memcpy(m.data_digest, buf + 24, 32);
    m.entries.clear();
    m.entries.reserve(count);
    size_t off = kManHdrBytes;
    for (uint32_t i = 0; i < count; ++i) {
        if (off + kEntryHdrBytes > len) {
            err = "mtele: truncated entry header";
            return -EBADMSG;
        }
        const uint8_t* eh = buf + off;
        off += kEntryHdrBytes;
        if (!check_block(eh, kEntryTrailerOff)) {
            err = "mtele: entry checksum";
            return -EBADMSG;
        }
        MteleEntry me;
        const uint32_t plen = get_le16(eh + 0);
        const uint8_t flags = eh[2];
        me.is_dir = (flags & 1) != 0;
        me.link_rep = (flags & 2) != 0;
        me.mode = get_le32(eh + 4);
        me.uid = get_le32(eh + 8);
        me.gid = get_le32(eh + 12);
        me.size = get_le64(eh + 16);
        me.mtime = get_le64(eh + 24);
        me.nlink = get_le32(eh + 32);
        me.link_group = get_le32(eh + 36);
        const uint32_t nquanta = get_le32(eh + 40);
        const uint32_t pbytes = get_le32(eh + 44);
        if (off + pbytes > len || pbytes < plen) {
            err = "mtele: truncated path";
            return -EBADMSG;
        }
        me.path.assign(reinterpret_cast<const char*>(buf + off), plen);
        off += pbytes;
        if (off + static_cast<size_t>(nquanta) * 33 > len) {
            err = "mtele: truncated quanta";
            return -EBADMSG;
        }
        me.quanta.resize(nquanta);
        for (uint32_t q = 0; q < nquanta; ++q) {
            me.quanta[q].kind = buf[off];
            std::memcpy(me.quanta[q].digest, buf + off + 1, 32);
            off += 33;
        }
        m.entries.push_back(std::move(me));
    }
    if (off != len) {
        err = "mtele: trailing bytes";
        return -EBADMSG;
    }
    return 0;
}

int mtele_import(Fs& fs, Image& data, CasStore& cas, const MteleManifest& m, std::string& err) {
    if (!fs.mounted()) {
        err = "mtele: fs not mounted";
        return -EINVAL;
    }
    const uint64_t data_off = fs.data_offset();
    /* dirs first, parents before children (paths sort that way) */
    std::vector<const MteleEntry*> dirs, files;
    for (const MteleEntry& me : m.entries) {
        if (me.is_dir) dirs.push_back(&me);
        else files.push_back(&me);
    }
    std::sort(dirs.begin(), dirs.end(), [](const MteleEntry* a, const MteleEntry* b) {
        return a->path.size() < b->path.size();
    });
    for (const MteleEntry* d : dirs) {
        if (d->path == "/")
            continue;
        const int rc = fs.mkdir(d->path, d->mode);
        if (rc != 0 && rc != -EEXIST) {
            err = "mtele: mkdir " + d->path + " (" + std::to_string(rc) + ")";
            return rc;
        }
    }
    std::map<uint32_t, std::string> group_rep;
    /* pass 1: representatives and standalone files */
    for (const MteleEntry* f : files) {
        if (f->link_group > 0 && !f->link_rep)
            continue;
        const int crc = fs.create(f->path, f->mode);
        if (crc != 0) {
            err = "mtele: create " + f->path + " (" + std::to_string(crc) + ")";
            return crc;
        }
        if (f->link_group > 0)
            group_rep[f->link_group] = f->path;
        const int trc = fs.truncate(f->path, f->size);
        if (trc != 0) {
            err = "mtele: truncate " + f->path + " (" + std::to_string(trc) + ")";
            return trc;
        }
        InodeV1 st{};
        if (fs.stat(f->path, st) != 0) {
            err = "mtele: stat-after-create " + f->path;
            return -EIO;
        }
        const uint64_t nquanta = (f->size + SQUFS_QUANTUM_BYTES - 1) / SQUFS_QUANTUM_BYTES;
        if (nquanta != f->quanta.size()) {
            err = "mtele: quantum count mismatch for " + f->path;
            return -EINVAL;
        }
        for (uint32_t qi = 0; qi < nquanta; ++qi) {
            std::vector<uint8_t> content;
            if (!cas.get(f->quanta[qi], content) || content.size() != SQUFS_QUANTUM_BYTES) {
                err = "mtele: cas render failed for " + f->path;
                return -EIO;
            }
            const uint32_t ext = st.extents[qi / SQUFS_QUANTA_PER_EXT];
            const uint64_t aq = static_cast<uint64_t>(ext) * SQUFS_QUANTA_PER_EXT + (qi % SQUFS_QUANTA_PER_EXT);
            const int wrc = data.write_at(data_off + aq * SQUFS_QUANTUM_BYTES, content.data(), content.size());
            if (wrc != 0) {
                err = "mtele: write quantum " + std::to_string(qi) + " of " + f->path;
                return -EIO;
            }
            /* byte-exact read-back of the full quantum */
            uint8_t back[SQUFS_QUANTUM_BYTES];
            if (data.read_at(data_off + aq * SQUFS_QUANTUM_BYTES, back, sizeof(back)) != 0 ||
                std::memcmp(back, content.data(), SQUFS_QUANTUM_BYTES) != 0) {
                err = "mtele: read-back mismatch for " + f->path + " quantum " + std::to_string(qi);
                return -EBADMSG;
            }
        }
    }
    /* pass 2: hardlink group members link to their representative */
    for (const MteleEntry* f : files) {
        if (f->link_group == 0 || f->link_rep)
            continue;
        const auto it = group_rep.find(f->link_group);
        if (it == group_rep.end()) {
            err = "mtele: link group " + std::to_string(f->link_group) + " has no representative";
            return -EINVAL;
        }
        const int rc = fs.link(it->second, f->path);
        if (rc != 0) {
            err = "mtele: link " + f->path + " (" + std::to_string(rc) + ")";
            return rc;
        }
    }
    return 0;
}

} // namespace squfs
