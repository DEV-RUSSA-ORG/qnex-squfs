// SPDX-License-Identifier: GPL-3.0
// Increment R1-R2-04: unit tests for QNXDIR01 directories — quantum overflow,
// extent growth, Streebog-256 name hashes, checksum integrity, ENOSPC.
#include "squfs_bitmap.h"
#include "squfs_dir.h"
#include "squfs_image.h"
#include "squfs_inode.h"
#include "squfs_meta.h"
#include "test_util.h"
#include <cstring>
#include <iostream>
#include <sys/stat.h>

using namespace squfs;

namespace {

struct Env {
    Image img;
    Bitmap bm;
    InodeTable itab;
    std::string path;
    uint64_t data_off = 0;
    uint32_t ext_capacity = 0;

    void init(const std::string& p) {
        path = p;
        std::string err;
        CHECK(Image::create(path, 4 * 1024 * 1024, "dir-unit", err) == 0);
        CHECK(img.open_rw(path, err) == 0);
        data_off = img.info().sb.data_offset;
        ext_capacity = img.info().sb.extent_count;
        CHECK(bm.reset(ext_capacity) == 0);
        CHECK(itab.reset(256) == 0);
    }

    uint32_t make_dir() {
        uint32_t ino = 0;
        CHECK(itab.alloc(ino) == 0);
        InodeV1* d = itab.get(ino);
        d->mode = S_IFDIR | 0755;
        d->nlink = 1;
        itab.mark_dirty(ino);
        return ino;
    }

    // Persist all dirty dir quanta straight to the image, then reload a fresh Dir.
    void persist_and_reload(Dir& dir, Dir& out) {
        const std::vector<uint32_t>& extents = dir.extents();
        for (const auto& kv : dir.dirty_images()) {
            uint64_t off = data_off +
                           static_cast<uint64_t>(extents[kv.first / SQUFS_QUANTA_PER_EXT]) * SQUFS_EXTENT_BYTES +
                           static_cast<uint64_t>(kv.first % SQUFS_QUANTA_PER_EXT) * SQUFS_QUANTUM_BYTES;
            CHECK(img.write_at(off, kv.second.data(), SQUFS_QUANTUM_BYTES) == 0);
        }
        CHECK(img.sync() == 0);
        CHECK(out.load(img, data_off, &itab, &bm, dir.ino()) == 0);
    }
};

std::string big_name(uint32_t i) {
    // 255-byte names: entry = 40 + 255 -> 296 bytes, 27 per quantum, 216 per extent.
    std::string n = "n" + std::to_string(i);
    n.resize(255, '_');
    return n;
}

void test_basic(Env& env) {
    uint32_t dino = env.make_dir();
    Dir d;
    CHECK(d.load(env.img, env.data_off, &env.itab, &env.bm, dino) == 0);
    CHECK(d.extents().empty()); // empty dir owns no extents yet

    CHECK(d.insert("alpha", 11, SQUFS_ENT_F_REG) == 0);
    CHECK(d.insert("beta", 12, SQUFS_ENT_F_REG) == 0);
    uint32_t found = 0;
    CHECK(d.lookup("alpha", found) == 0 && found == 11);
    CHECK(d.lookup("beta", found) == 0 && found == 12);
    CHECK(d.lookup("gamma", found) == -ENOENT);
    CHECK(d.insert("alpha", 99, SQUFS_ENT_F_REG) == -EEXIST);
    CHECK(d.insert(".", 1, SQUFS_ENT_F_DIR) == -EINVAL);
    CHECK(d.insert("..", 1, SQUFS_ENT_F_DIR) == -EINVAL);
    CHECK(d.insert("", 1, SQUFS_ENT_F_REG) == -EINVAL);
    CHECK(std::string(256, 'x').size() > SQUFS_MAX_NAME_LEN);
    CHECK(d.insert(std::string(256, 'x'), 1, SQUFS_ENT_F_REG) == -EINVAL);
    CHECK(d.insert("bad/name", 1, SQUFS_ENT_F_REG) == -EINVAL);

    uint32_t ino = 0;
    CHECK(d.remove("beta", &ino) == 0 && ino == 12);
    CHECK(d.remove("beta") == -ENOENT);
    CHECK(d.insert("beta", 13, SQUFS_ENT_F_REG) == 0);
    CHECK(d.lookup("beta", found) == 0 && found == 13);

    const InodeV1* inode = env.itab.get(dino);
    uint64_t expect = 0;
    for (const auto& e : d.entries())
        expect += dir_entry_total_bytes(static_cast<uint16_t>(e.name.size()));
    CHECK(inode->size == expect);
    CHECK(d.entries().size() == 2); // alpha + beta

    // All dirty quantum images must carry valid checksums.
    for (const auto& kv : d.dirty_images()) {
        DirQuantumV1 q{};
        std::memcpy(&q, kv.second.data(), sizeof(q));
        CHECK(validate_dir_quantum(q));
        CHECK(q.ino == dino);
    }
    std::cout << "ok: insert/lookup/remove, name validation, EEXIST/ENOENT/EINVAL, size accounting\n";
}

void test_quantum_spill_within_extent(Env& env) {
    uint32_t dino = env.make_dir();
    Dir d;
    CHECK(d.load(env.img, env.data_off, &env.itab, &env.bm, dino) == 0);
    // 27 entries of 296 bytes fill quantum 0 exactly; the 28th must spill into
    // quantum 1 of the SAME extent (no new extent yet).
    for (uint32_t i = 0; i < 27; ++i) CHECK(d.insert(big_name(i), 100 + i, SQUFS_ENT_F_REG) == 0);
    CHECK(d.extents().size() == 1);
    CHECK(d.insert(big_name(27), 200, SQUFS_ENT_F_REG) == 0);
    CHECK(d.extents().size() == 1);
    CHECK(d.quantum_count() == 8);

    Dir reloaded;
    env.persist_and_reload(d, reloaded);
    uint32_t ino = 0;
    CHECK(reloaded.lookup(big_name(0), ino) == 0 && ino == 100);
    CHECK(reloaded.lookup(big_name(26), ino) == 0 && ino == 126);
    CHECK(reloaded.lookup(big_name(27), ino) == 0 && ino == 200);
    CHECK(reloaded.entries().size() == 28);

    // Stored names are indexed by their Streebog-256 hash: decode the on-disk
    // entry from the reloaded dir's export and compare the stored hash.
    uint8_t image[SQUFS_QUANTUM_BYTES];
    CHECK(reloaded.export_quantum(1, image) == 0);
    DirQuantumV1 q{};
    std::memcpy(&q, image, sizeof(q));
    CHECK(validate_dir_quantum(q));
    CHECK(q.entry_count == 1);
    DirEntryHeadV1 h{};
    std::memcpy(&h, q.entries, sizeof(h));
    uint8_t expect_hash[32];
    streebog256(big_name(27).data(), big_name(27).size(), expect_hash);
    CHECK(std::memcmp(h.name_hash, expect_hash, 32) == 0);
    CHECK(h.name_len == 255);
    CHECK(std::memcmp(q.entries + sizeof(h), big_name(27).data(), 255) == 0);
    std::cout << "ok: quantum overflow spills within the extent; Streebog-256 name hash stored + name bytes\n";
}

void test_extent_growth(Env& env) {
    uint32_t dino = env.make_dir();
    Dir d;
    CHECK(d.load(env.img, env.data_off, &env.itab, &env.bm, dino) == 0);
    // 216 big entries fill the first extent; the next insert allocates extent #2.
    for (uint32_t i = 0; i < 216; ++i) CHECK(d.insert(big_name(i), i + 1, SQUFS_ENT_F_REG) == 0);
    CHECK(d.extents().size() == 1);
    CHECK(d.insert(big_name(216), 777, SQUFS_ENT_F_REG) == 0);
    CHECK(d.extents().size() == 2);
    CHECK(d.quantum_count() == 16);
    CHECK(env.bm.get(d.extents()[0]) && env.bm.get(d.extents()[1]));
    CHECK(d.extents()[0] != d.extents()[1]);

    Dir reloaded;
    env.persist_and_reload(d, reloaded);
    CHECK(reloaded.entries().size() == 217);
    uint32_t ino = 0;
    CHECK(reloaded.lookup(big_name(216), ino) == 0 && ino == 777);

    // Remove half, reinsert: first-fit reuses freed quantum space, no new extents.
    for (uint32_t i = 0; i < 216; i += 2) CHECK(d.remove(big_name(i)) == 0);
    uint32_t extents_before = d.extents().size();
    for (uint32_t i = 0; i < 108; ++i) CHECK(d.insert(big_name(1000 + i), i + 1, SQUFS_ENT_F_REG) == 0);
    CHECK(d.extents().size() == extents_before);
    Dir reloaded2;
    env.persist_and_reload(d, reloaded2);
    CHECK(reloaded2.entries().size() == 217 - 108 + 108);
    CHECK(reloaded2.lookup(big_name(1000), ino) == 0 && ino == 1);
    std::cout << "ok: extent growth on overflow, bitmap allocation, remove/reinsert space reuse\n";
}

void test_extent_cap_enospc(Env& env) {
    uint32_t dino = env.make_dir();
    Dir d;
    CHECK(d.load(env.img, env.data_off, &env.itab, &env.bm, dino) == 0);
    // 8 extents * 216 entries of 296 bytes: the 1729th entry hits the rev1 cap.
    for (uint32_t i = 0; i < 1728; ++i) CHECK(d.insert(big_name(i), i + 1, SQUFS_ENT_F_REG) == 0);
    CHECK(d.extents().size() == 8);
    CHECK(d.insert(big_name(1728), 1, SQUFS_ENT_F_REG) == -ENOSPC);
    std::cout << "ok: directory extent cap (8 x 64 KiB) returns -ENOSPC\n";
}

void test_corruption_detected(Env& env) {
    uint32_t dino = env.make_dir();
    Dir d;
    CHECK(d.load(env.img, env.data_off, &env.itab, &env.bm, dino) == 0);
    CHECK(d.insert("file-a", 55, SQUFS_ENT_F_REG) == 0);
    const std::vector<uint32_t>& extents = d.extents();
    uint64_t off = env.data_off + static_cast<uint64_t>(extents[0]) * SQUFS_EXTENT_BYTES;
    uint8_t image[SQUFS_QUANTUM_BYTES];
    CHECK(d.export_quantum(0, image) == 0);
    CHECK(env.img.write_at(off, image, SQUFS_QUANTUM_BYTES) == 0);
    CHECK(env.img.sync() == 0);

    uint8_t flip = 0x40;
    pwrite_raw(env.path, off + SQUFS_DIR_HEADER_BYTES, &flip, 1);

    Dir broken;
    CHECK(broken.load(env.img, env.data_off, &env.itab, &env.bm, dino) == -EIO);
    std::cout << "ok: corrupted directory quantum rejected on load (-EIO)\n";
}

} // namespace

int main() {
    std::string dir = make_temp_dir("dirunit");
    std::string path = dir + "/d.img";
    Env env;
    env.init(path);

    test_basic(env);
    test_quantum_spill_within_extent(env);
    test_extent_growth(env);
    test_extent_cap_enospc(env);
    test_corruption_detected(env);

    remove_tree(dir);
    std::cout << "test_dir: ALL PASS\n";
    return 0;
}
