// SPDX-License-Identifier: GPL-3.0
// QNEXQMEM GF(2) core tests: golden roundtrip, exhaustive plane-loss sweep
// (0..4 of 9), permutation differential self-check vs an independent
// reimplementation, qtafs chaos golden vector, QMEMSNP1 snapshot recovery,
// teleport ownership handoff, НХ-030 serialization (I-22 port).
#include "squfs_qmem.h"
#include "squfs_crypto.h"
#include "test_util.h"
#include <cerrno>
#include <cstring>
#include <iostream>
#include <vector>

using namespace squfs;
using namespace squfs::qmem;

// Independent re-execution of the qtafs permutation algorithm
// (QubitBackend::perm_init, seed 20261215) for the differential check.
static void ref_perm(uint16_t out[PERM_BITS]) {
    uint64_t s = 20261215ULL;
    auto rnd = [&]() { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s; };
    for (int i = 0; i < PERM_BITS; ++i) out[i] = (uint16_t)i;
    for (int i = PERM_BITS - 1; i > 0; --i) {
        size_t j = (size_t)(rnd() % (uint64_t)(i + 1));
        uint16_t t = out[i]; out[i] = out[j]; out[j] = t;
    }
}

static void ref_pair(const uint16_t perm[PERM_BITS], const uint8_t h1[DUPLET_BYTES],
                     uint8_t twin[DUPLET_BYTES]) {
    std::memset(twin, 0, DUPLET_BYTES);
    for (int i = 0; i < PERM_BITS; ++i) {
        uint8_t bit = (uint8_t)((h1[i >> 3] >> (i & 7)) & 1);
        if (bit) twin[perm[i] >> 3] |= (uint8_t)(1u << (perm[i] & 7));
    }
}

static void ref_unpair(const uint16_t perm[PERM_BITS], const uint8_t twin[DUPLET_BYTES],
                       uint8_t h1[DUPLET_BYTES]) {
    std::memset(h1, 0, DUPLET_BYTES);
    for (int i = 0; i < PERM_BITS; ++i) {
        uint8_t bit = (uint8_t)((twin[perm[i] >> 3] >> (perm[i] & 7)) & 1);
        if (bit) h1[i >> 3] |= (uint8_t)(1u << (i & 7));
    }
}

static int popcount9(int mask) {
    int n = 0;
    for (int p = 0; p < PLANES; ++p) n += (mask >> p) & 1;
    return n;
}

// Build a QMEMSNP1 image by hand so a lane can be given arbitrary per-plane
// states the public fault-injection API cannot express (e.g. split twins).
static void craft_snapshot(const std::string& path, int banks,
                           const std::vector<Duplet>& recs, uint64_t epoch, uint64_t owner) {
    CHECK(recs.size() == (size_t)banks * PLANES * LANES);
    const size_t hdr = 64, rec_sz = sizeof(Duplet), footer = 32;
    std::vector<uint8_t> img(hdr + recs.size() * rec_sz + footer, 0);
    static const uint8_t magic[8] = {'Q','M','E','M','S','N','P','1'};
    std::memcpy(img.data(), magic, 8);
    auto le32 = [&](size_t o, uint32_t v) {
        img[o] = (uint8_t)v; img[o + 1] = (uint8_t)(v >> 8); img[o + 2] = (uint8_t)(v >> 16); img[o + 3] = (uint8_t)(v >> 24);
    };
    auto le64 = [&](size_t o, uint64_t v) { for (int i = 0; i < 8; ++i) img[o + i] = (uint8_t)(v >> (8 * i)); };
    le32(8, (uint32_t)banks); le32(12, LANES); le32(16, PLANES); le32(20, (uint32_t)rec_sz);
    le32(24, 1); le64(28, epoch); le64(36, owner);
    uint8_t* w = img.data() + hdr;
    for (const Duplet& d : recs) {
        std::memcpy(w, d.h1, DUPLET_BYTES);
        std::memcpy(w + 64, d.twin, DUPLET_BYTES);
        le64((size_t)(w - img.data()) + 128, d.owner);
        w[136] = d.alive;
        w += rec_sz;
    }
    streebog256(img.data(), img.size() - footer, img.data() + img.size() - footer);
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0);
    CHECK(::write(fd, img.data(), img.size()) == (ssize_t)img.size());
    ::close(fd);
}

int main() {
    crypto_init();
    std::string dir = make_temp_dir("qmem");

    // ---- 1. Permutation differential self-check (golden seed 20261215) ----
    {
        Qmem q(1);
        uint16_t ref[PERM_BITS];
        ref_perm(ref);
        CHECK(std::memcmp(ref, q.perm(), PERM_BITS * sizeof(uint16_t)) == 0);
        for (int i = 0; i < PERM_BITS; ++i) CHECK(q.inv_perm()[q.perm()[i]] == i);
        std::cout << "ok: permutation P(seed 20261215) matches independent reimplementation\n";

        for (uint32_t seed : {1u, 42u, 0xdeadbeefu}) {
            uint8_t h1[DUPLET_BYTES], twin[DUPLET_BYTES], back[DUPLET_BYTES], rtwin[DUPLET_BYTES];
            fill_pattern(h1, sizeof(h1), seed);
            q.pair(h1, twin);
            ref_pair(ref, h1, rtwin);
            CHECK(std::memcmp(twin, rtwin, DUPLET_BYTES) == 0);
            q.unpair(twin, back);
            CHECK(std::memcmp(back, h1, DUPLET_BYTES) == 0);
            ref_unpair(ref, twin, back);
            CHECK(std::memcmp(back, h1, DUPLET_BYTES) == 0);
        }
        std::cout << "ok: GF(2) pair/unpair differential vs reference, roundtrip intact\n";
    }

    // ---- 2. Golden roundtrip: fixed inputs -> pair -> 9 planes -> fetch ----
    {
        struct Case { const char* name; uint8_t h1[DUPLET_BYTES]; };
        Case cases[3];
        std::memset(cases[0].h1, 0x00, DUPLET_BYTES);                    cases[0].name = "zeros";
        std::memset(cases[1].h1, 0xFF, DUPLET_BYTES);                    cases[1].name = "ones";
        for (int i = 0; i < DUPLET_BYTES; ++i) cases[2].h1[i] = (uint8_t)(i * 31 + 7);
        cases[2].name = "qtafs-i31";
        for (auto& c : cases) {
            Qmem q(1);
            int slots = q.store(c.h1, DUPLET_BYTES, 0x1);
            CHECK(slots == 1);
            for (int p = 0; p < PLANES; ++p) {
                uint8_t got[DUPLET_BYTES];
                CHECK(q.read_lane_from(p, 0, got) == 0);
                CHECK(std::memcmp(got, c.h1, DUPLET_BYTES) == 0);
            }
            uint8_t got[DUPLET_BYTES];
            CHECK(q.fetch(got, sizeof(got)) == (int)sizeof(got));
            CHECK(std::memcmp(got, c.h1, DUPLET_BYTES) == 0);
            CHECK(q.verify() == 0);
        }
        std::cout << "ok: golden roundtrip (zeros / ones / qtafs-i31) through 9 planes\n";
    }

    // ---- 3. Exhaustive plane-loss sweep: every combo of 0..4 planes ----
    {
        const int lanes_under_test = 3;
        uint8_t payloads[3][lanes_under_test * DUPLET_BYTES];
        for (int t = 0; t < 3; ++t) fill_pattern(payloads[t], sizeof(payloads[t]), 1000u + t);
        int combos = 0;
        for (int t = 0; t < 3; ++t) {
            for (int k = 0; k <= 4; ++k) {
                for (int mask = 0; mask < (1 << PLANES); ++mask) {
                    if (popcount9(mask) != k) continue;
                    ++combos;
                    Qmem q(1);
                    CHECK(q.store(payloads[t], sizeof(payloads[t]), 0xA5) == lanes_under_test);
                    for (int lane = 0; lane < lanes_under_test; ++lane)
                        for (int p = 0; p < PLANES; ++p)
                            if ((mask >> p) & 1) CHECK(q.corrupt(p, lane) == 0);
                    // quorum read without heal already reconstructs
                    for (int lane = 0; lane < lanes_under_test; ++lane) {
                        uint8_t got[DUPLET_BYTES];
                        CHECK(q.read_lane(lane, got) == 0);
                        CHECK(std::memcmp(got, payloads[t] + lane * DUPLET_BYTES, DUPLET_BYTES) == 0);
                    }
                    int healed = q.heal();
                    CHECK(healed == (k > 0 ? lanes_under_test : 0));
                    CHECK(q.verify() == 0);
                    uint8_t got[sizeof(payloads[t])];
                    CHECK(q.fetch(got, sizeof(got)) == (int)sizeof(got));
                    CHECK(std::memcmp(got, payloads[t], sizeof(got)) == 0);
                }
            }
        }
        CHECK(combos == 3 * 256);  // C(9,0..4) = 256 combos per payload
        std::cout << "ok: plane-loss sweep 3x256 combos (0..4 of 9 planes), heal restores byte-exact\n";
    }

    // ---- 3b. Exotic quorum paths via crafted snapshot ----
    {
        // Lane 0: planes 0-4 hold identical h1 with alive=0, only plane 0's
        // twin is correct, planes 1-4 twins split, planes 5-8 garbage.
        // Step 1 (live pair) fails, step 2 (twin quorum) fails, step 3
        // (h1 quorum + one matching recomputed twin) must recover.
        std::vector<Duplet> recs(1 * PLANES * LANES);
        for (auto& d : recs) { d.owner = 0x1; d.alive = 1; }
        uint8_t data[DUPLET_BYTES];
        fill_pattern(data, sizeof(data), 777);
        uint16_t ref[PERM_BITS];
        ref_perm(ref);
        uint8_t good_twin[DUPLET_BYTES];
        ref_pair(ref, data, good_twin);
        for (int p = 0; p < PLANES; ++p) {
            Duplet& d = recs[p * LANES];
            if (p < 5) {
                std::memcpy(d.h1, data, DUPLET_BYTES);
                d.alive = 0;
                if (p == 0) std::memcpy(d.twin, good_twin, DUPLET_BYTES);
                else { std::memcpy(d.twin, good_twin, DUPLET_BYTES); d.twin[p] ^= (uint8_t)(0xA0 | p); }
            } else {
                std::memcpy(d.h1, data, DUPLET_BYTES);
                d.h1[0] ^= (uint8_t)(0x50 | p);
                std::memcpy(d.twin, good_twin, DUPLET_BYTES);
                d.twin[1] ^= (uint8_t)(0x60 | p);
                d.alive = 0;
            }
        }
        std::string path = dir + "/craft.snp";
        craft_snapshot(path, 1, recs, 1, 0x1);
        Qmem q(1);
        CHECK(q.snapshot_load(path) == 0);
        uint8_t got[DUPLET_BYTES];
        CHECK(q.read_lane(0, got) == 0);
        CHECK(std::memcmp(got, data, DUPLET_BYTES) == 0);
        CHECK(q.heal() == 1);
        CHECK(q.verify() == 0);
        std::cout << "ok: h1-quorum fallback path reconstructs split-twin lane\n";
    }

    // ---- 4. qtafs chaos golden vector ----
    {
        Qmem q(2);
        const size_t total = (size_t)q.capacity_lanes() * DUPLET_BYTES;  // 65536
        std::vector<uint8_t> data(total), back(total, 0);
        for (size_t i = 0; i < total; ++i) data[i] = (uint8_t)((i * 31 + (i >> 8) * 17 + 7) & 0xff);
        int slots = q.store(data.data(), data.size(), 0x1);
        CHECK(slots == q.capacity_lanes());
        int v0 = q.verify();
        CHECK(v0 == 0);
        CHECK(q.corrupt(2, 10) == 0);
        CHECK(q.corrupt(5, 100) == 0);
        CHECK(q.corrupt(8, 500) == 0);
        CHECK(q.corrupt_both(777) == 0);
        int v1 = q.verify();
        int healed = q.heal();
        int v2 = q.verify();
        CHECK(q.fetch(back.data(), back.size()) == (int)back.size());
        bool intact = std::memcmp(back.data(), data.data(), total) == 0;
        CHECK(v1 == 12);     // 3 single-plane + 9 corrupt_both duplets
        CHECK(healed == 4);  // lanes 10, 100, 500, 777
        CHECK(v2 == 0);
        CHECK(intact);
        std::cout << "ok: qtafs chaos verify_before=" << v0 << " corrupted=" << v1
                  << " healed=" << healed << " after=" << v2 << " fetch=DATA-INTACT\n";
    }

    // ---- 5. QMEMSNP1 snapshot: save -> destroy -> load -> equality ----
    {
        Qmem q(1);
        std::vector<uint8_t> data(8192);
        fill_pattern(data.data(), data.size(), 4242);
        CHECK(q.store(data.data(), data.size(), 0x77) == 128);
        std::string path = dir + "/q.snp";
        CHECK(q.snapshot_save(path) == 0);
        uint8_t before[8192];
        CHECK(q.fetch(before, sizeof(before)) == (int)sizeof(before));

        // banks mismatch must be rejected on a clean file
        Qmem big(2);
        CHECK(big.snapshot_load(path) == -1);
        std::cout << "ok: snapshot banks mismatch rejected\n";

        for (int lane : {5, 17, 300, 511}) CHECK(q.corrupt_both(lane) == 0);
        CHECK(q.corrupt(0, 100) == 0);
        CHECK(q.verify() > 0);

        Qmem r(1);
        CHECK(r.snapshot_load(path) == 0);
        CHECK(r.verify() == 0);
        uint8_t after[8192];
        CHECK(r.fetch(after, sizeof(after)) == (int)sizeof(after));
        CHECK(std::memcmp(before, after, sizeof(before)) == 0);
        CHECK(r.owner() == q.owner());  // instance owner, changed only by teleport
        CHECK(r.epoch() == q.epoch());

        // tampered record must be rejected by the Streebog footer
        uint8_t flip = 0x01;
        pwrite_raw(path, 128, &flip, 1);  // first byte of record 0 twin
        Qmem t(1);
        CHECK(t.snapshot_load(path) == -1);
        std::cout << "ok: QMEMSNP1 snapshot recovery restores byte-exact state, tamper rejected\n";
    }

    // ---- 6. Teleport ownership handoff (epoch bump, no network) ----
    {
        Qmem q(1);
        uint8_t data[DUPLET_BYTES];
        fill_pattern(data, sizeof(data), 99);
        CHECK(q.store(data, sizeof(data), 0x1) == 1);
        uint64_t epoch0 = q.epoch();
        CHECK(q.teleport(0, 0x2, 0) == 0);
        CHECK(q.owner() == 0x2);
        CHECK(q.epoch() == epoch0 + 1);
        CHECK(q.verify() == 0);
        uint8_t got[DUPLET_BYTES];
        CHECK(q.fetch(got, sizeof(got)) == (int)sizeof(got));
        CHECK(std::memcmp(got, data, DUPLET_BYTES) == 0);
        std::cout << "ok: teleport handoff new_owner=0x2 epoch=" << q.epoch() << ", data intact\n";
    }

    // ---- 7. НХ-030 serialization (I-22 port): QPG1/QDP1, no layout mixing ----
    {
        Page p{};
        for (int i = 0; i < 8; ++i) {
            uint64_t bits = 0x3FF0000000000000ULL + (uint64_t)i * 0x0004000000000000ULL;
            std::memcpy(&p.coeffs[i], &bits, 8);
        }
        p.trit_mask = 0x1ABC;
        p.flags = 0x5;
        p.entropy_seed = 0xDEADBEEF;
        p.timestamp_ns = 0x1122334455667788ULL;
        p.sequence_id = 0xA5A5A5A5A5A5A5A5ULL;
        uint8_t buf[PAGE_SER_SIZE];
        CHECK(Qmem::serialize_page(buf, p) == PAGE_SER_SIZE);
        Page p2{};
        CHECK(Qmem::deserialize_page(p2, buf) == 0);
        CHECK(std::memcmp(&p, &p2, sizeof(Page)) == 0);

        DupletWord d{}, d2{};
        for (int i = 0; i < 3; ++i) {
            d.chain[i] = 0x0102030405060708ULL * (i + 1);
            d.cochain[i] = 0x8F8E8D8C8B8A8988ULL - i;
        }
        CHECK(Qmem::serialize_duplet(buf, d) == DUPLET_SER_SIZE);
        CHECK(Qmem::deserialize_duplet(d2, buf) == 0);
        CHECK(std::memcmp(&d, &d2, sizeof(DupletWord)) == 0);

        uint8_t pbuf[PAGE_SER_SIZE];
        Qmem::serialize_page(pbuf, p);
        CHECK(Qmem::deserialize_duplet(d2, pbuf) == -EPROTOTYPE);
        Qmem::serialize_duplet(buf, d);
        Page tmp{};
        CHECK(Qmem::deserialize_page(tmp, buf) == -EPROTOTYPE);
        uint8_t bad_schema[PAGE_SER_SIZE];
        std::memcpy(bad_schema, pbuf, sizeof(pbuf));
        bad_schema[4] = 0x7f;
        CHECK(Qmem::deserialize_page(tmp, bad_schema) == -EOPNOTSUPP);
        std::cout << "ok: НХ-030 serialization roundtrip (QPG1 96B, QDP1 72B), cross-decode rejected\n";
    }

    remove_tree(dir);
    std::cout << "QMEM-GF2: ALL PASS\n";
    return 0;
}
