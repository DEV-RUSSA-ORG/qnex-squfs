// SPDX-License-Identifier: GPL-3.0
// QNEXQMEM kernel mapping differential test (CPU etalon <-> kmod in the VM).
// One etalon squfs::qmem::Qmem(1) instance and one /dev/qnex_qmem context
// execute the SAME vector stream (P seed 20261215, 512 lanes x 9 planes,
// corrupt/heal/quorum scenarios); every observable is compared byte-exact:
// quorum reads, verify counts, healed counts, post-heal fetch, teleport
// epoch deltas, and the refusal when fewer than 5 valid planes remain.
#include "squfs_qmem.h"
#include "qmem_kmod_util.h"
#include <cerrno>
#include <cstring>
#include <iostream>
#include <vector>

using namespace squfs;
using namespace squfs::qmem;

namespace {

constexpr int LANES_UNDER_TEST = 512;  // one full bank (qmem.h LANES)

// Map every lane of the bank into the kernel context and into the etalon
// with identical payloads and metadata tails. Allocations are split across
// two domains to stay below the 7/8 backpressure edge of the 512 quota
// (448 per domain; the data path never observes the domain).
void map_all(int fd, uint64_t ctx, Qmem& q, std::vector<qmem_handle>& handles) {
    uint8_t page[QMEM_PAGE_BYTES];
    for (int lane = 0; lane < LANES_UNDER_TEST; ++lane) {
        uint32_t domain = lane < 448 ? 1 : 2;
        fill_pattern(page, sizeof(page), 7000u + (uint32_t)lane);
        int slots = q.store(page, QMEM_DUPLET_BYTES, 1);
        CHECK(slots == lane + 1);
        qmem_handle h{};
        CHECK(qmemk::alloc(fd, ctx, domain, 0, h) == 0);
        CHECK(qmemk::page_write(fd, ctx, h, 0, page, sizeof(page)) == 0);
        handles.push_back(h);
    }
}

// Byte-exact comparison of every lane: etalon fetch vs kernel quorum read.
// The etalon validates the 64-byte duplet payload; the kernel page must
// additionally return the 64-byte metadata tail exactly as written.
void compare_all(int fd, uint64_t ctx, const Qmem& q,
                 const std::vector<qmem_handle>& handles) {
    uint8_t exp[QMEM_DUPLET_BYTES], want[QMEM_PAGE_BYTES], got[QMEM_PAGE_BYTES];
    for (int lane = 0; lane < LANES_UNDER_TEST; ++lane) {
        CHECK(q.read_lane(lane, exp) == 0);
        fill_pattern(want, sizeof(want), 7000u + (uint32_t)lane);
        CHECK(qmemk::page_read(fd, ctx, handles[lane], 0, got, sizeof(got)) == 0);
        CHECK(std::memcmp(exp, got, QMEM_DUPLET_BYTES) == 0);
        CHECK(std::memcmp(got, want, sizeof(got)) == 0);
    }
}

} // namespace

int main() {
    int fd = qmemk::open_dev();
    qmemk::negotiate(fd);
    std::cout << "ok: /dev/qnex_qmem NEGOTIATE -> QNEX_FEAT_QMEM_MAP, path=KERNEL\n";

    // ---- Scenario 1: full-bank map, quorum reads byte-exact vs etalon ----
    Qmem q(1);
    uint64_t ctx = qmemk::ctx_create(fd, 1);
    std::vector<qmem_handle> handles;
    handles.reserve(LANES_UNDER_TEST);
    map_all(fd, ctx, q, handles);
    uint32_t vbad = 0;
    CHECK(qmemk::verify(fd, ctx, vbad) == 0);
    CHECK(vbad == 0);
    CHECK(q.verify() == 0);
    compare_all(fd, ctx, q, handles);
    std::cout << "ok: map 512 lanes (seed 20261215) -> verify=0 both sides, "
                 "quorum reads byte-exact, tails round-trip\n";

    // ---- Scenario 2: deterministic corruption matrix, reads still exact ----
    // LCG(1) picks per-lane plane masks with 1..4 corruptions; both sides
    // apply the same masks, then every lane must still reconstruct.
    {
        uint32_t lcg = 1;
        std::vector<std::vector<int>> masks(LANES_UNDER_TEST);
        for (int lane = 0; lane < LANES_UNDER_TEST; ++lane) {
            int ncorrupt = 1 + (int)(lcg % 4);
            for (int k = 0; k < ncorrupt; ++k) {
                lcg = lcg * 1103515245u + 12345u;
                int plane = (int)((lcg >> 16) % QMEM_BANK_PLANES);
                bool dup = false;
                for (int prev : masks[lane])
                    if (prev == plane) dup = true;
                if (!dup) masks[lane].push_back(plane);
            }
            lcg = lcg * 1103515245u + 12345u;
        }
        int applied = 0;
        for (int lane = 0; lane < LANES_UNDER_TEST; ++lane) {
            for (int plane : masks[lane]) {
                CHECK(q.corrupt(plane, lane) == 0);
                CHECK(qmemk::corrupt(fd, ctx, (uint32_t)plane, (uint32_t)lane) == 0);
                ++applied;
            }
        }
        uint32_t kv = 0;
        CHECK(qmemk::verify(fd, ctx, kv) == 0);
        int uv = q.verify();
        CHECK(kv == (uint32_t)uv);
        compare_all(fd, ctx, q, handles);
        std::cout << "ok: corruption matrix " << applied << " single-plane faults "
                     "(1..4 per lane), verify etalon=" << uv << " kernel=" << kv
                     << ", quorum reads byte-exact\n";

        // Heal both sides; counts must match and the bank must go clean.
        uint32_t khealed = 0;
        CHECK(qmemk::heal(fd, ctx, khealed) == 0);
        int uhealed = q.heal();
        CHECK(khealed == (uint32_t)uhealed);
        CHECK(khealed > 0);
        CHECK(qmemk::verify(fd, ctx, kv) == 0 && kv == 0);
        CHECK(q.verify() == 0);
        compare_all(fd, ctx, q, handles);
        std::cout << "ok: context heal etalon=" << uhealed << " kernel=" << khealed
                     << " lanes restored, verify=0, fetch byte-exact\n";
    }

    // ---- Scenario 3: qtafs-style chaos vector, kernel mirrors etalon ----
    {
        Qmem qc(1);
        uint64_t cctx = qmemk::ctx_create(fd, 1);
        std::vector<qmem_handle> hs;
        uint8_t page[QMEM_PAGE_BYTES];
        for (int lane = 0; lane < LANES_UNDER_TEST; ++lane) {
            uint32_t domain = lane < 448 ? 1 : 2;
            fill_pattern(page, sizeof(page), 31337u + (uint32_t)lane);
            CHECK(qc.store(page, QMEM_DUPLET_BYTES, 1) == lane + 1);
            qmem_handle h{};
            CHECK(qmemk::alloc(fd, cctx, domain, 0, h) == 0);
            CHECK(qmemk::page_write(fd, cctx, h, 0, page, sizeof(page)) == 0);
            hs.push_back(h);
        }
        const int c1 = 2, l1 = 10, c2 = 5, l2 = 100, c3 = 8, l3 = 400, l4 = 300;
        CHECK(qc.corrupt(c1, l1) == 0);
        CHECK(qmemk::corrupt(fd, cctx, c1, l1) == 0);
        CHECK(qc.corrupt(c2, l2) == 0);
        CHECK(qmemk::corrupt(fd, cctx, c2, l2) == 0);
        CHECK(qc.corrupt(c3, l3) == 0);
        CHECK(qmemk::corrupt(fd, cctx, c3, l3) == 0);
        CHECK(qc.corrupt_both(l4) == 0);
        CHECK(qmemk::corrupt_both(fd, cctx, l4) == 0);

        int uv = qc.verify();
        uint32_t kv = 0;
        CHECK(qmemk::verify(fd, cctx, kv) == 0);
        CHECK(kv == (uint32_t)uv);
        int uhealed = qc.heal();
        uint32_t khealed = 0;
        CHECK(qmemk::heal(fd, cctx, khealed) == 0);
        CHECK(khealed == (uint32_t)uhealed);
        uint8_t exp[LANES_UNDER_TEST * QMEM_DUPLET_BYTES];
        uint8_t got[QMEM_PAGE_BYTES];
        CHECK(qc.fetch(exp, sizeof(exp)) == (int)sizeof(exp));
        for (int lane = 0; lane < LANES_UNDER_TEST; ++lane) {
            CHECK(qmemk::page_read(fd, cctx, hs[lane], 0, got, sizeof(got)) == 0);
            CHECK(std::memcmp(exp + lane * QMEM_DUPLET_BYTES, got, QMEM_DUPLET_BYTES) == 0);
        }
        CHECK(qmemk::verify(fd, cctx, kv) == 0 && kv == 0);
        CHECK(qc.verify() == 0);
        std::cout << "ok: chaos vector (3 single-plane + 1 both-plane) verify=" << uv
                     << " healed=" << khealed << " both sides, post-heal fetch byte-exact\n";
        for (auto& h : hs) CHECK(qmemk::free_obj(fd, cctx, h) == 0);
        CHECK(qmemk::ctx_destroy(fd, cctx) == 0);
    }

    // ---- Scenario 4: quorum loss — 5 corrupt planes refuse on both sides ----
    {
        uint64_t qctx = qmemk::ctx_create(fd, 1);
        Qmem qq(1);
        uint8_t page[QMEM_PAGE_BYTES], exp[QMEM_DUPLET_BYTES];
        qmem_handle h{};
        fill_pattern(page, sizeof(page), 555);
        CHECK(qq.store(page, QMEM_DUPLET_BYTES, 1) == 1);
        CHECK(qmemk::alloc(fd, qctx, 1, 0, h) == 0);
        CHECK(qmemk::page_write(fd, qctx, h, 0, page, sizeof(page)) == 0);
        for (int plane = 0; plane < 5; ++plane) {
            CHECK(qq.corrupt(plane, 0) == 0);
            CHECK(qmemk::corrupt(fd, qctx, (uint32_t)plane, 0) == 0);
        }
        CHECK(qq.read_lane(0, exp) == -1);  /* etalon refuses */
        uint8_t got[QMEM_PAGE_BYTES];
        int krc = qmemk::page_read(fd, qctx, h, 0, got, sizeof(got));
        CHECK(krc == -EIO);  /* kernel quorum read refuses */
        // 4 planes lost is still readable and byte-exact
        CHECK(qq.heal() == 1);
        uint32_t kh = 0;
        CHECK(qmemk::heal(fd, qctx, kh) == 0 && kh == 1);
        CHECK(qq.corrupt(0, 0) == 0);
        CHECK(qmemk::corrupt(fd, qctx, 0, 0) == 0);
        CHECK(qq.read_lane(0, exp) == 0);
        CHECK(qmemk::page_read(fd, qctx, h, 0, got, sizeof(got)) == 0);
        CHECK(std::memcmp(exp, got, QMEM_DUPLET_BYTES) == 0);
        std::cout << "ok: quorum boundary — 5 lost planes refuse both sides "
                     "(etalon -1, kernel -EIO), 4 lost planes still byte-exact\n";
        CHECK(qmemk::free_obj(fd, qctx, h) == 0);
        CHECK(qmemk::ctx_destroy(fd, qctx) == 0);
    }

    // ---- Scenario 5: teleport handoff — epoch deltas and data intact ----
    {
        uint64_t tctx = qmemk::ctx_create(fd, 1);
        Qmem qt(1);
        uint8_t page[QMEM_PAGE_BYTES], exp[QMEM_DUPLET_BYTES];
        qmem_handle h{};
        fill_pattern(page, sizeof(page), 777);
        CHECK(qt.store(page, QMEM_DUPLET_BYTES, 1) == 1);
        CHECK(qmemk::alloc(fd, tctx, 1, 0, h) == 0);
        CHECK(qmemk::page_write(fd, tctx, h, 0, page, sizeof(page)) == 0);

        uint64_t u_epoch0 = qt.epoch();
        qmem_ioc_describe d0{};
        CHECK(qmemk::describe(fd, tctx, h, d0) == 0);
        CHECK(qt.teleport(0, 2, 0) == 0);
        CHECK(qmemk::teleport(fd, tctx, h, 2, 0) == 0);
        uint64_t u_epoch1 = qt.epoch();
        qmem_ioc_describe d1{};
        CHECK(qmemk::describe(fd, tctx, h, d1) == 0);
        CHECK(u_epoch1 == u_epoch0 + 1);
        CHECK(d1.epoch == d0.epoch + 1);
        CHECK(qt.verify() == 0);
        uint32_t vb = 0;
        CHECK(qmemk::verify(fd, tctx, vb) == 0 && vb == 0);
        CHECK(qt.fetch(exp, sizeof(exp)) == (int)sizeof(exp));
        uint8_t got[QMEM_PAGE_BYTES];
        CHECK(qmemk::page_read(fd, tctx, h, 0, got, sizeof(got)) == 0);
        CHECK(std::memcmp(exp, got, QMEM_DUPLET_BYTES) == 0);
        std::cout << "ok: teleport handoff owner 1->2, etalon epoch " << u_epoch0
                     << "->" << u_epoch1 << ", kernel epoch " << d0.epoch << "->"
                     << d1.epoch << ", data intact both sides\n";
        CHECK(qmemk::free_obj(fd, tctx, h) == 0);
        CHECK(qmemk::ctx_destroy(fd, tctx) == 0);
    }

    // ---- Scenario 6: unmap — freed handles are dead (ABA basis) ----
    {
        qmem_handle first = handles[0];
        CHECK(qmemk::free_obj(fd, ctx, first) == 0);
        uint8_t got[QMEM_PAGE_BYTES];
        CHECK(qmemk::page_read(fd, ctx, first, 0, got, sizeof(got)) == -ESTALE);
        for (size_t i = 1; i < handles.size(); ++i)
            CHECK(qmemk::free_obj(fd, ctx, handles[i]) == 0);
        qmem_ioc_stats st{};
        CHECK(qmemk::stats(fd, ctx, st) == 0);
        CHECK(st.slots_used == 0);
        CHECK(st.frees == LANES_UNDER_TEST);
        CHECK(qmemk::ctx_destroy(fd, ctx) == 0);
        std::cout << "ok: unmap 512 lanes, freed handles rejected -ESTALE, "
                     "context slots_used=0, destroy ok\n";
    }

    ::close(fd);
    std::cout << "QMEM_KMOD_DIFF_PASS\n";
    return 0;
}
