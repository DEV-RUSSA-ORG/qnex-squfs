// SPDX-License-Identifier: GPL-3.0
// test_tier — SQUFS extent tiering (Stage 3, task c): hot/warm/cold layers on
// IBackend stores, LRU-age migration batched to the NVMe/SATA stripe width,
// LTO-style offline stubs (data "moved out" to a sequential stub archive,
// extent becomes metadata-only) and the CRC-verified recall interface.
// Covers: migration hot->warm->cold with stripe-aligned batches, stub+recall
// integrity, sidecar meta save/load across pool restarts, promotion-on-write.
#include "squfs_backend.h"
#include "squfs_tier.h"
#include "test_util.h"

#include <cerrno>
#include <cstring>
#include <iostream>
#include <map>
#include <string>
#include <vector>

using namespace squfs;

namespace {

constexpr uint64_t EXT = 64 * 1024;      // extent granularity (canon geometry)
constexpr uint64_t STRIPE = 128 * 1024;  // NVMe stripe: batch = 2 extents
constexpr uint32_t N_EXT = 10;
constexpr uint64_t HOT_CAP = 4, WARM_CAP = 4;

std::vector<uint8_t> pattern(uint64_t ext) {
    std::vector<uint8_t> buf(EXT);
    fill_pattern(buf.data(), buf.size(), uint32_t(0xC0FFEE + ext));
    return buf;
}

void pwrite_flip(const std::string& path, uint64_t off) {
    int fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
    CHECK(fd >= 0);
    uint8_t b = 0;
    CHECK(::pread(fd, &b, 1, static_cast<off_t>(off)) == 1);
    b ^= 0xFF;
    CHECK(::pwrite(fd, &b, 1, static_cast<off_t>(off)) == 1);
    ::close(fd);
}

struct PoolSet {
    std::unique_ptr<IBackend> hot;
    std::unique_ptr<IBackend> warm;
    std::unique_ptr<TierPool> pool;
};

PoolSet make_pool(const std::string& dir, uint64_t hot_cap = HOT_CAP, uint64_t warm_cap = WARM_CAP) {
    PoolSet s;
    std::string err;
    s.hot = make_file_backend(dir + "/hot.img", false, &err);
    CHECK(s.hot != nullptr);
    s.warm = make_file_backend(dir + "/warm.img", false, &err);
    CHECK(s.warm != nullptr);
    TierPoolOptions opts;
    opts.extent_bytes = EXT;
    opts.stripe_bytes = STRIPE;
    opts.hot_capacity_extents = hot_cap;
    opts.warm_capacity_extents = warm_cap;
    opts.archive_path = dir + "/lto-archive.bin";
    s.pool = std::make_unique<TierPool>(s.hot.get(), s.warm.get(), opts, &err);
    CHECK(s.pool != nullptr);
    CHECK(s.pool->batch_extents() == STRIPE / EXT);
    return s;
}

} // namespace

int main() {
    const std::string dir = make_temp_dir("tier");

    // ---- populate 10 extents, verify resident HOT ----
    std::map<uint64_t, std::vector<uint8_t>> golden;
    {
        auto s = make_pool(dir);
        for (uint64_t e = 0; e < N_EXT; ++e) {
            golden[e] = pattern(e);
            CHECK(s.pool->write(e, golden[e].data()) == (ssize_t)EXT);
        }
        CHECK(s.pool->resident_count(Tier::HOT) == N_EXT);
        CHECK(s.pool->resident_count(Tier::WARM) == 0);
        // read back byte-exact
        std::vector<uint8_t> got(EXT);
        for (uint64_t e = 0; e < N_EXT; ++e) {
            CHECK(s.pool->read(e, got.data()) == (ssize_t)EXT);
            CHECK(got == golden[e]);
        }
        std::cout << "ok: 10 extents written and read byte-exact on HOT\n";
    }

    // ---- LRU-age migration: touch 0..1 hot, leave 2..9 cold; migrate ----
    {
        auto s = make_pool(dir);   // same files: pool reads existing extents? No: recs_
        // NOTE: a fresh pool has no records; re-write through it for temperature.
        for (uint64_t e = 0; e < N_EXT; ++e) CHECK(s.pool->write(e, golden[e].data()) == (ssize_t)EXT);
        // temperature shaping: extents 0 and 1 become the hottest
        std::vector<uint8_t> scratch(EXT);
        CHECK(s.pool->read(1, scratch.data()) == (ssize_t)EXT);
        CHECK(s.pool->read(0, scratch.data()) == (ssize_t)EXT);
        CHECK(s.pool->read(1, scratch.data()) == (ssize_t)EXT);

        // migration pass: hot 10 -> cap 4 in batches of 2 (stripe-aligned), and
        // in the same pass warm 6 -> cap 4, coldest 2 stubbed to the offline
        // archive; the next pass has nothing to move.
        int total = 0, pass = 0;
        for (;;) {
            int moved = s.pool->migrate();
            CHECK(moved >= 0);
            CHECK(moved == 0 || moved % s.pool->batch_extents() == 0);  // stripe batches
            if (moved == 0) break;
            total += moved;
            CHECK(++pass <= 4);
        }
        CHECK(total == 8);                      // 6 hot->warm + 2 warm->cold stub
        CHECK(s.pool->resident_count(Tier::HOT) == HOT_CAP);
        CHECK(s.pool->resident_count(Tier::WARM) == WARM_CAP);
        std::cout << "ok: LRU-age migration hot->warm->cold, " << total
                  << " extents moved in stripe-aligned batches\n";

        // distribution: hottest four {0,1,8,9} stay HOT; {4..7} WARM; {2,3} STUB
        const TierExtRec* r0 = s.pool->stat(0);
        const TierExtRec* r1 = s.pool->stat(1);
        CHECK(r0 && r1);
        CHECK(r0->tier == Tier::HOT && r1->tier == Tier::HOT);
        CHECK(s.pool->stat(2)->loc == ExtentLoc::STUB);
        CHECK(s.pool->stat(3)->loc == ExtentLoc::STUB);
        CHECK(s.pool->stat(2)->tier == Tier::COLD);

        // offline stubs: two coldest warm extents are STUB now
        int stubs = 0;
        uint64_t stub_ext = 0;
        for (uint64_t e = 0; e < N_EXT; ++e) {
            const TierExtRec* r = s.pool->stat(e);
            if (r->loc == ExtentLoc::STUB) { ++stubs; stub_ext = e; }
        }
        CHECK(stubs == 2);
        // stub read without recall -> -ENODATA; write -> -ENODATA
        std::vector<uint8_t> got(EXT);
        CHECK(s.pool->read(stub_ext, got.data()) == -ENODATA);
        CHECK(s.pool->write(stub_ext, got.data()) == -ENODATA);
        // warm extent reads online, byte-exact
        bool saw_warm = false;
        for (uint64_t e = 0; e < N_EXT; ++e) {
            const TierExtRec* r = s.pool->stat(e);
            if (r->tier == Tier::WARM && r->loc == ExtentLoc::RESIDENT) {
                saw_warm = true;
                CHECK(s.pool->read(e, got.data()) == (ssize_t)EXT);
                CHECK(got == golden[e]);
            }
        }
        CHECK(saw_warm);

        // recall: stub -> HOT, CRC-verified, byte-exact
        CHECK(s.pool->recall(stub_ext) == 0);
        const TierExtRec* rs = s.pool->stat(stub_ext);
        CHECK(rs->tier == Tier::HOT && rs->loc == ExtentLoc::RESIDENT);
        CHECK(s.pool->read(stub_ext, got.data()) == (ssize_t)EXT);
        CHECK(got == golden[stub_ext]);
        std::cout << "ok: offline stub read/write rejected (-ENODATA), recall CRC-verified byte-exact\n";

        // meta sidecar survives a pool restart (archive index included)
        CHECK(s.pool->save_meta(dir + "/tier.meta") == 0);
        const uint64_t hot_before = s.pool->resident_count(Tier::HOT);
        auto s2 = make_pool(dir);
        CHECK(s2.pool->load_meta(dir + "/tier.meta") == 0);
        CHECK(s2.pool->resident_count(Tier::HOT) == hot_before);
        // recalled extent still readable through the reloaded pool
        std::vector<uint8_t> got2(EXT);
        CHECK(s2.pool->read(stub_ext, got2.data()) == (ssize_t)EXT);
        CHECK(got2 == golden[stub_ext]);
        // a still-stubbed extent: known, offline, recallable after restart
        uint64_t other_stub = 0; int stubn = 0;
        for (uint64_t e = 0; e < N_EXT; ++e) {
            const TierExtRec* r = s2.pool->stat(e);
            if (r && r->loc == ExtentLoc::STUB) { other_stub = e; ++stubn; }
        }
        CHECK(stubn == 1);
        CHECK(s2.pool->read(other_stub, got2.data()) == -ENODATA);
        CHECK(s2.pool->recall(other_stub) == 0);
        CHECK(s2.pool->read(other_stub, got2.data()) == (ssize_t)EXT);
        CHECK(got2 == golden[other_stub]);
        std::cout << "ok: sidecar meta save/load across restart, stubs recallable (archive index intact)\n";
    }

    // ---- integrity: corrupt archive bytes -> recall refuses (-EBADMSG) ----
    {
        const std::string dir2 = make_temp_dir("tier-integrity");
        auto s = make_pool(dir2);
        std::vector<uint8_t> buf = pattern(42);
        CHECK(s.pool->write(42, buf.data()) == (ssize_t)EXT);
        CHECK(s.pool->stub_out(42) == 0);
        // flip one byte inside the archived record data (offset 21 + 100)
        pwrite_flip(dir2 + "/lto-archive.bin", 21 + 100);
        CHECK(s.pool->recall(42) == -EBADMSG);
        std::cout << "ok: archive corruption detected by recall (-EBADMSG)\n";
        remove_tree(dir2);
    }

    // ---- explicit stub_out + manual batching invariant ----
    {
        const std::string dir3 = make_temp_dir("tier-stub");
        auto s = make_pool(dir3, 8, 8);
        for (uint64_t e = 0; e < 6; ++e) CHECK(s.pool->write(e, golden[e].data()) == (ssize_t)EXT);
        CHECK(s.pool->migrate() == 0);          // under capacity: nothing moves
        CHECK(s.pool->stub_out(5) == 0);
        CHECK(s.pool->stat(5)->tier == Tier::COLD);
        CHECK(s.pool->migrate() == 0);          // stub does not count as resident warm
        CHECK(s.pool->recall(5) == 0);
        std::vector<uint8_t> got(EXT);
        CHECK(s.pool->read(5, got.data()) == (ssize_t)EXT);
        CHECK(got == golden[5]);
        remove_tree(dir3);
        std::cout << "ok: explicit stub_out/migrate invariants (resident-only accounting)\n";
    }

    remove_tree(dir);
    std::cout << "TEST-TIER-SUMMARY: ALL PASS\n";
    return 0;
}
