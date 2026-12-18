// SPDX-License-Identifier: GPL-3.0
// ЭТАП 4 (ADR-120): manifest teleportation E2E — export from instance A,
// transfer through CAS, import into instance B, byte-exact verification.
#include "squfs_mtele.h"
#include "squfs_cas.h"
#include "squfs_crypto.h"
#include "squfs_fs.h"
#include "squfs_image.h"
#include "squfs_wal.h"
#include "test_util.h"
#include <iostream>
#include <map>
#include <string>
#include <vector>

using namespace squfs;

namespace {

struct Inst {
    std::string img_path;
    std::string wal_path;
    Image img;
    Image raw;
    WalEngine* wal = nullptr;
    Fs* fs = nullptr;

    void open(const std::string& dir, const std::string& name, uint64_t bytes) {
        img_path = dir + "/" + name;
        std::string err;
        CHECK(Image::create(img_path, bytes, "mtele-" + name, err) == 0);
        CHECK(img.open_rw(img_path, err) == 0);
        CHECK(raw.open_rw(img_path, err) == 0);
        wal = new WalEngine(img);
        fs = new Fs(img, *wal);
        CHECK(fs->mount() == 0);
    }
    void close() {
        delete fs; fs = nullptr;
        delete wal; wal = nullptr;
        img.close();
        raw.close();
    }
};

void write_file_data(Inst& in, const std::string& path, uint32_t seed) {
    InodeV1 st{};
    CHECK(in.fs->stat(path, st) == 0);
    const uint64_t nquanta = (st.size + SQUFS_QUANTUM_BYTES - 1) / SQUFS_QUANTUM_BYTES;
    std::vector<uint8_t> buf(SQUFS_QUANTUM_BYTES);
    for (uint64_t qi = 0; qi < nquanta; ++qi) {
        fill_pattern(buf.data(), buf.size(), seed + static_cast<uint32_t>(qi));
        const uint32_t ext = st.extents[qi / SQUFS_QUANTA_PER_EXT];
        const uint64_t aq = static_cast<uint64_t>(ext) * SQUFS_QUANTA_PER_EXT + (qi % SQUFS_QUANTA_PER_EXT);
        CHECK(in.raw.write_at(in.fs->data_offset() + aq * SQUFS_QUANTUM_BYTES, buf.data(), buf.size()) == 0);
    }
}

std::vector<uint8_t> read_file_data(Inst& in, const std::string& path, uint64_t& size_out) {
    InodeV1 st{};
    CHECK(in.fs->stat(path, st) == 0);
    size_out = st.size;
    std::vector<uint8_t> out(static_cast<size_t>(st.size));
    uint64_t done = 0;
    const uint64_t nquanta = (st.size + SQUFS_QUANTUM_BYTES - 1) / SQUFS_QUANTUM_BYTES;
    for (uint64_t qi = 0; qi < nquanta; ++qi) {
        const uint32_t ext = st.extents[qi / SQUFS_QUANTA_PER_EXT];
        const uint64_t aq = static_cast<uint64_t>(ext) * SQUFS_QUANTA_PER_EXT + (qi % SQUFS_QUANTA_PER_EXT);
        const size_t take = st.size - done < SQUFS_QUANTUM_BYTES ? static_cast<size_t>(st.size - done)
                                                                 : SQUFS_QUANTUM_BYTES;
        CHECK(in.raw.read_at(in.fs->data_offset() + aq * SQUFS_QUANTUM_BYTES, out.data() + done, take) == 0);
        done += take;
    }
    return out;
}

uint64_t manifest_files_total(const MteleManifest& m) {
    uint64_t n = 0;
    for (const auto& e : m.entries)
        if (!e.is_dir) n++;
    return n;
}

} // namespace

int main() {
    crypto_init();
    const std::string dir = make_temp_dir("mtele");

    /* ---- instance A: build a namespace with data, links, zero regions ---- */
    Inst a;
    a.open(dir, "a.img", 16 * 1024 * 1024);
    CHECK(a.fs->mkdir("/a", 0755) == 0);
    CHECK(a.fs->mkdir("/a/b", 0755) == 0);
    CHECK(a.fs->create("/f1", 0644) == 0);
    CHECK(a.fs->truncate("/f1", 100000) == 0);
    CHECK(a.fs->create("/a/f2", 0600) == 0);
    CHECK(a.fs->truncate("/a/f2", 8192) == 0);
    CHECK(a.fs->create("/a/b/f3", 0644) == 0);
    CHECK(a.fs->truncate("/a/b/f3", 3 * SQUFS_EXTENT_BYTES) == 0);
    CHECK(a.fs->create("/fzero", 0644) == 0);
    CHECK(a.fs->truncate("/fzero", 20000) == 0);
    CHECK(a.fs->create("/fempty", 0644) == 0);
    write_file_data(a, "/f1", 11);
    write_file_data(a, "/a/f2", 22);
    write_file_data(a, "/a/b/f3", 33);
    /* /fzero stays all zeros (CAS zero-elision) */
    CHECK(a.fs->link("/f1", "/a/hard1") == 0);

    /* ---- export from A ---- */
    CasStore cas_src;
    MteleManifest man;
    std::string err;
    CHECK(mtele_export(*a.fs, a.raw, cas_src, man, 7, err) == 0);
    CHECK(man.gen == 7);
    CHECK(manifest_files_total(man) == 6); /* f1, f2, f3, fzero, fempty, hard1 */
    CHECK(man.entries.size() == 8);        /* 2 dirs + 6 files (root is implicit) */
    InodeV1 st_hard{};
    CHECK(a.fs->stat("/a/hard1", st_hard) == 0);
    CHECK(st_hard.nlink == 2);
    {
        const MteleEntry* rep = nullptr;
        const MteleEntry* member = nullptr;
        for (const auto& e : man.entries) {
            if (e.path == "/f1") member = &e;
            if (e.link_group != 0 && e.link_rep) rep = &e;
        }
        CHECK(rep != nullptr && member != nullptr);
        CHECK(rep->link_group != 0 && rep->link_group == member->link_group);
        CHECK(!member->link_rep);
        CHECK(rep->path == "/a/hard1"); /* first encountered in the walk */
    }
    /* zero-elision: /fzero quanta resolve to the zero stub */
    {
        const MteleEntry* fz = nullptr;
        for (const auto& e : man.entries)
            if (e.path == "/fzero") fz = &e;
        CHECK(fz != nullptr && fz->quanta.size() == 3);
        CHECK(fz->quanta[0] == CasStore::zero_addr_quantum());
        CHECK(cas_src.stored_bytes() < 100000 + 8192 + 3 * SQUFS_EXTENT_BYTES);
    }

    /* ---- serialize -> deserialize round-trip ---- */
    std::vector<uint8_t> wire;
    CHECK(mtele_serialize(wire, man, err) == 0);
    MteleManifest man2;
    CHECK(mtele_deserialize(man2, wire.data(), wire.size(), err) == 0);
    CHECK(man2.gen == man.gen && man2.entries.size() == man.entries.size());
    CHECK(std::memcmp(man2.data_digest, man.data_digest, 32) == 0);
    /* corruption is detected */
    std::vector<uint8_t> bad = wire;
    bad[40] ^= 1;
    MteleManifest tmp;
    CHECK(mtele_deserialize(tmp, bad.data(), bad.size(), err) == -EBADMSG);
    std::vector<uint8_t> trunc(wire.begin(), wire.begin() + wire.size() / 2);
    CHECK(mtele_deserialize(tmp, trunc.data(), trunc.size(), err) == -EBADMSG);

    /* ---- transfer payloads source CAS -> destination CAS (byte-exact) ---- */
    CasStore cas_dst;
    uint64_t moved = 0;
    for (const auto& e : man2.entries) {
        for (const auto& addr : e.quanta) {
            std::vector<uint8_t> content;
            CHECK(cas_src.get(addr, content));
            CasAddr out;
            CHECK(cas_dst.put(content.data(), content.size(), out));
            CHECK(out == addr); /* address = content identity on both sides */
            moved += content.size();
        }
    }
    CHECK(moved > 0);

    /* ---- import into instance B and verify byte-exact ---- */
    Inst b;
    b.open(dir, "b.img", 16 * 1024 * 1024);
    CHECK(mtele_import(*b.fs, b.raw, cas_dst, man2, err) == 0);

    const char* files[] = {"/f1", "/a/f2", "/a/b/f3", "/fzero", "/fempty"};
    uint64_t total_bytes = 0;
    for (const char* f : files) {
        uint64_t sa = 0, sb = 0;
        const std::vector<uint8_t> da = read_file_data(a, f, sa);
        const std::vector<uint8_t> db = read_file_data(b, f, sb);
        CHECK(sa == sb);
        CHECK(da == db); /* byte-exact across instances */
        total_bytes += sa;
    }
    std::cout << "ok: manifest teleport byte-exact across instances, " << total_bytes << " bytes\n";

    /* structure and link fidelity */
    InodeV1 stb{};
    CHECK(b.fs->stat("/a/hard1", stb) == 0);
    CHECK(stb.nlink == 2);
    InodeV1 stb1{};
    CHECK(b.fs->stat("/f1", stb1) == 0);
    CHECK(stb1.nlink == 2);
    {
        uint32_t ino_f1 = 0, ino_hard = 0;
        std::vector<DirEntryView> root_ents, a_ents;
        CHECK(b.fs->ls("/", root_ents) == 0);
        CHECK(b.fs->ls("/a", a_ents) == 0);
        for (const auto& e : root_ents)
            if (e.name == "f1") ino_f1 = e.ino;
        for (const auto& e : a_ents)
            if (e.name == "hard1") ino_hard = e.ino;
        CHECK(ino_f1 != 0 && ino_f1 == ino_hard); /* same inode through the link */
    }
    CHECK(b.fs->check() == 0);
    CHECK(a.fs->check() == 0);
    /* digest of B over its files equals the manifest digest */
    {
        MteleManifest mback;
        CHECK(mtele_export(*b.fs, b.raw, cas_dst, mback, 8, err) == 0);
        CHECK(std::memcmp(mback.data_digest, man.data_digest, 32) == 0);
        CHECK(mback.gen == 8);
    }
    b.close();
    a.close();

    /* negative: importing with a missing CAS address fails */
    {
        Inst c;
        c.open(dir, "c.img", 16 * 1024 * 1024);
        MteleManifest broken = man2;
        for (auto& e : broken.entries) {
            if (e.path == "/a/f2") {
                e.quanta[0].digest[0] ^= 0xff; /* unknown address */
            }
        }
        const int brc = mtele_import(*c.fs, c.raw, cas_dst, broken, err);
        if (brc != -EIO) std::cerr << "broken import rc=" << brc << " err=" << err << "\n";
        CHECK(brc == -EIO);
        c.close();
    }

    remove_tree(dir);
    std::cout << "MTELE-OK\n";
    return 0;
}
