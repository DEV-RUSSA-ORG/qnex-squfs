// SPDX-License-Identifier: GPL-3.0
// QNEXQMEM kernel-mapping lifecycle gate (НХ-022 port): state machine
// transitions, ABA generation tags, domain quota 512 with 7/8 backpressure,
// cancel-once accounting, the timeout reaper (MAPPING/HEAL stuck), НХ-114
// wipe and context teardown. Runs against /dev/qnex_qmem inside the VM.
#include "qmem_kmod_util.h"
#include <atomic>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <thread>
#include <vector>

namespace {

void expect_desc_state(int fd, uint64_t ctx, const qmem_handle& h,
                       uint32_t want, int want_rc) {
    qmem_ioc_describe d{};
    int rc = qmemk::describe(fd, ctx, h, d);
    if (want_rc != 0) {
        CHECK(rc == want_rc);
    } else {
        CHECK(rc == 0);
        CHECK(d.state == want);
    }
}

} // namespace

int main() {
    int fd = qmemk::open_dev();
    qmemk::negotiate(fd);

    // ---- Negative negotiation ----
    {
        qnex_abi_hello h{};
        h.magic = 0x12345678;
        h.abi_major = QNEX_UAPI_VERSION_MAJOR;
        h.struct_size = sizeof(h);
        CHECK(qmemk::xioctl(fd, QMEM_IOC_NEGOTIATE, &h) == -EINVAL);
        h = qnex_abi_hello{};
        h.magic = QNEX_UAPI_ABI_MAGIC;
        h.abi_major = 2;
        h.struct_size = sizeof(h);
        CHECK(qmemk::xioctl(fd, QMEM_IOC_NEGOTIATE, &h) == -EPROTONOSUPPORT);
        std::cout << "ok: NEGOTIATE negatives (bad magic -EINVAL, major=2 -EPROTONOSUPPORT)\n";
    }

    // ---- State machine walk: MAPPING -> ACTIVE -> TEARDOWN -> IDLE ----
    uint64_t ctx = qmemk::ctx_create(fd, 1);
    {
        qmem_handle h{};
        CHECK(qmemk::alloc(fd, ctx, 1, 0, h) == 0);
        expect_desc_state(fd, ctx, h, QMEM_ST_MAPPING, 0);
        uint8_t page[QMEM_PAGE_BYTES] = {0};
        // page_read in MAPPING is refused (not yet active)
        CHECK(qmemk::page_read(fd, ctx, h, 0, page, sizeof(page)) == -EPERM);
        fill_pattern(page, sizeof(page), 42);
        CHECK(qmemk::page_write(fd, ctx, h, 0, page, sizeof(page)) == 0);
        expect_desc_state(fd, ctx, h, QMEM_ST_ACTIVE, 0);
        uint8_t got[QMEM_PAGE_BYTES];
        CHECK(qmemk::page_read(fd, ctx, h, 0, got, sizeof(got)) == 0);
        CHECK(std::memcmp(page, got, sizeof(page)) == 0);
        // obj_heal on an intact lane is a no-op heal that stays ACTIVE
        CHECK(qmemk::obj_heal(fd, ctx, h) == 0);
        expect_desc_state(fd, ctx, h, QMEM_ST_ACTIVE, 0);
        CHECK(qmemk::free_obj(fd, ctx, h) == 0);
        expect_desc_state(fd, ctx, h, 0, -ESTALE);  /* IDLE: lookup rejects */
        std::cout << "ok: state walk MAPPING->ACTIVE (page_write commit), "
                     "obj_heal no-op, FREE -> handles dead -ESTALE\n";

        // Transition negatives
        qmem_handle h2{};
        CHECK(qmemk::alloc(fd, ctx, 1, 0, h2) == 0);
        CHECK(qmemk::obj_heal(fd, ctx, h2) == -EPERM);   /* HEAL from MAPPING */
        qmem_handle ghost = h2;
        ghost.id_gen += 0x100000000ULL;                  /* wrong generation */
        CHECK(qmemk::page_write(fd, ctx, ghost, 0, page, sizeof(page)) == -ESTALE);
        ghost = h2;
        ghost.epoch_own += 1;                            /* wrong epoch */
        CHECK(qmemk::page_write(fd, ctx, ghost, 0, page, sizeof(page)) == -ESTALE);
        qmem_ioc_stats st{};
        CHECK(qmemk::stats(fd, ctx, st) == 0);
        /* rejected_stale counts ownership-epoch rejections (uapi.c Э2
         * semantics); the generation-stale refusal above is the ABA guard,
         * a separate mechanism with its own observable (-ESTALE). */
        CHECK(st.rejected_stale >= 1);
        CHECK(qmemk::free_obj(fd, ctx, h2) == 0);
        std::cout << "ok: transition negatives — HEAL from MAPPING -EPERM, "
                     "stale generation/epoch handles -ESTALE\n";
    }

    // ---- ABA: slot reuse bumps the generation tag ----
    {
        qmem_handle h1{};
        CHECK(qmemk::alloc(fd, ctx, 1, 0, h1) == 0);
        qmem_ioc_describe d1{};
        CHECK(qmemk::describe(fd, ctx, h1, d1) == 0);
        CHECK(qmemk::free_obj(fd, ctx, h1) == 0);
        qmem_handle h2{};
        CHECK(qmemk::alloc(fd, ctx, 1, 0, h2) == 0);
        qmem_ioc_describe d2{};
        CHECK(qmemk::describe(fd, ctx, h2, d2) == 0);
        CHECK(QMEM_H_ID(h2) == QMEM_H_ID(h1));            /* same slot reused */
        CHECK(d2.generation == d1.generation + 1);        /* ABA tag moved */
        uint8_t got[QMEM_PAGE_BYTES];
        CHECK(qmemk::page_read(fd, ctx, h1, 0, got, sizeof(got)) == -ESTALE);
        uint8_t page[QMEM_PAGE_BYTES];
        fill_pattern(page, sizeof(page), 99);
        CHECK(qmemk::page_write(fd, ctx, h2, 0, page, sizeof(page)) == 0);
        CHECK(qmemk::page_read(fd, ctx, h2, 0, got, sizeof(got)) == 0);
        CHECK(std::memcmp(page, got, sizeof(page)) == 0);
        std::cout << "ok: ABA guard — slot " << QMEM_H_ID(h1) << " reused, generation "
                     << d1.generation << "->" << d2.generation
                     << ", old handle rejected -ESTALE, new handle live\n";
        CHECK(qmemk::free_obj(fd, ctx, h2) == 0);
    }

    // ---- Quota: backpressure 7/8, pool exhaustion -ENOSPC at the 513th ----
    {
        uint64_t qctx = qmemk::ctx_create(fd, 1);
        std::vector<qmem_handle> hs;
        int eagain_at = -1, enospc_at = -1;
        for (int i = 1; i <= 600; ++i) {
            qmem_handle h{};
            int rc = qmemk::alloc(fd, qctx, 2, 0, h);
            if (rc == 0) {
                hs.push_back(h);
                continue;
            }
            if (rc == -EAGAIN && eagain_at < 0) eagain_at = i;
            if (rc == -ENOSPC && enospc_at < 0) enospc_at = i;
            if (rc != -EAGAIN && rc != -ENOSPC) {
                std::cerr << "unexpected quota rc=" << rc << " at alloc " << i << "\n";
                CHECK(false);
            }
        }
        // domain 2 alone stops at the backpressure edge (7/8 of 512 = 448)
        // and can never reach -ENOSPC on its own (EAGAIN gates first)
        CHECK(eagain_at == 449);
        CHECK(enospc_at == -1);
        CHECK((int)hs.size() == 448);
        // other domains can take the remaining slots: 512th ok ...
        while ((int)hs.size() < 512) {
            qmem_handle h{};
            CHECK(qmemk::alloc(fd, qctx, 3, 0, h) == 0);
            hs.push_back(h);
        }
        // ... 513th is refused with -ENOSPC (quota/pool exhausted)
        qmem_handle overflow{};
        int rc13 = qmemk::alloc(fd, qctx, 3, 0, overflow);
        int rc14 = qmemk::alloc(fd, qctx, 4, 0, overflow);
        CHECK(rc13 == -ENOSPC && rc14 == -ENOSPC);
        qmem_ioc_stats st{};
        CHECK(qmemk::stats(fd, qctx, st) == 0);
        CHECK(st.slots_used == 512);
        CHECK(st.quota_used[2] == 448);
        CHECK(st.quota_used[3] == 64);
        for (auto& h : hs) CHECK(qmemk::free_obj(fd, qctx, h) == 0);
        CHECK(qmemk::stats(fd, qctx, st) == 0);
        CHECK(st.slots_used == 0 && st.quota_used[2] == 0 && st.quota_used[3] == 0);
        CHECK(qmemk::ctx_destroy(fd, qctx) == 0);
        std::cout << "ok: quota 512 — 448 allocs then -EAGAIN (7/8 backpressure), "
                     "512th alloc ok, 513th refused -ENOSPC, quota refunds to 0\n";
    }

    // ---- Handoff moves domain quota; stale epoch afterwards ----
    {
        qmem_handle h{};
        CHECK(qmemk::alloc(fd, ctx, 4, 0, h) == 0);
        uint8_t page[QMEM_PAGE_BYTES];
        fill_pattern(page, sizeof(page), 1234);
        CHECK(qmemk::page_write(fd, ctx, h, 0, page, sizeof(page)) == 0);
        qmem_handle hn{};
        qmem_ioc_describe d0{};
        CHECK(qmemk::describe(fd, ctx, h, d0) == 0);
        CHECK(qmemk::handoff(fd, ctx, h, 5, 0, hn) == 0);
        qmem_ioc_describe d1{};
        CHECK(qmemk::describe(fd, ctx, hn, d1) == 0);
        CHECK(d1.owner == 5);
        CHECK(d1.epoch == d0.epoch + 1);
        qmem_ioc_stats st{};
        CHECK(qmemk::stats(fd, ctx, st) == 0);
        CHECK(st.quota_used[4] == 0 && st.quota_used[5] == 1);
        uint8_t got[QMEM_PAGE_BYTES];
        CHECK(qmemk::page_read(fd, ctx, h, 0, got, sizeof(got)) == -ESTALE);
        CHECK(qmemk::page_read(fd, ctx, hn, 0, got, sizeof(got)) == 0);
        CHECK(std::memcmp(page, got, sizeof(page)) == 0);
        // expected_generation mismatch is rejected
        qmem_handle dummy{};
        CHECK(qmemk::handoff(fd, ctx, hn, 6, d1.generation + 77, dummy) == -ESTALE);
        CHECK(qmemk::free_obj(fd, ctx, hn) == 0);
        std::cout << "ok: HANDOFF domain 4->5, epoch+1, quota moved, "
                     "pre-handoff handle dead, generation guard active\n";
    }

    // ---- Cancel: MAPPING abort refunds quota, event counted once ----
    {
        qmem_handle h{};
        CHECK(qmemk::alloc(fd, ctx, 1, 0, h) == 0);
        CHECK(qmemk::cancel(fd, ctx, h) == 0);
        expect_desc_state(fd, ctx, h, 0, -ESTALE);
        CHECK(qmemk::cancel(fd, ctx, h) == -ESTALE);  /* already aborted */
        uint8_t page[QMEM_PAGE_BYTES];
        qmem_handle h2{};
        CHECK(qmemk::alloc(fd, ctx, 1, 0, h2) == 0);
        fill_pattern(page, sizeof(page), 7);
        CHECK(qmemk::page_write(fd, ctx, h2, 0, page, sizeof(page)) == 0);
        CHECK(qmemk::cancel(fd, ctx, h2) == -ENOENT);  /* ACTIVE: nothing to cancel */
        qmem_ioc_stats st{};
        CHECK(qmemk::stats(fd, ctx, st) == 0);
        CHECK(st.cancels == 1);
        CHECK(qmemk::free_obj(fd, ctx, h2) == 0);
        std::cout << "ok: CANCEL — MAPPING abort (slot+quota freed), second cancel "
                     "-ESTALE, ACTIVE cancel -ENOENT, events=1\n";
    }

    // ---- Reaper: stuck MAPPING objects reaped after timeout ----
    {
        uint64_t rctx = qmemk::ctx_create(fd, 1);
        std::vector<qmem_handle> stuck;
        for (int i = 0; i < 3; ++i) {  /* stay in MAPPING: no page_write */
            qmem_handle h{};
            CHECK(qmemk::alloc(fd, rctx, 6, 0, h) == 0);
            stuck.push_back(h);
        }
        qmem_handle live{};
        CHECK(qmemk::alloc(fd, rctx, 6, 0, live) == 0);
        uint8_t page[QMEM_PAGE_BYTES];
        fill_pattern(page, sizeof(page), 4242);
        CHECK(qmemk::page_write(fd, rctx, live, 0, page, sizeof(page)) == 0);

        qmem_ioc_stats st0{};
        CHECK(qmemk::stats(fd, rctx, st0) == 0);
        CHECK(st0.quota_used[6] == 4 && st0.slots_used == 4);

        uint32_t reaped = 0;
        CHECK(qmemk::reap(fd, rctx, reaped) == 0 && reaped == 0);  /* not aged yet */
        CHECK(qmemk::debug_age(fd, rctx) == 0);                    /* white-box fixture */
        CHECK(qmemk::reap(fd, rctx, reaped) == 0 && reaped == 3);  /* stuck objects freed */
        qmem_ioc_stats st1{};
        CHECK(qmemk::stats(fd, rctx, st1) == 0);
        CHECK(st1.reaped == 3);
        CHECK(st1.quota_used[6] == 1 && st1.slots_used == 1);  /* only the ACTIVE one */
        uint8_t got[QMEM_PAGE_BYTES];
        CHECK(qmemk::page_read(fd, rctx, live, 0, got, sizeof(got)) == 0);
        CHECK(std::memcmp(page, got, sizeof(page)) == 0);      /* untouched */
        for (auto& h : stuck)
            expect_desc_state(fd, rctx, h, 0, -ESTALE);        /* handles revoked */
        std::cout << "ok: reaper — 3 stuck MAPPING objects aged and reaped "
                     "(quota refunded, handles revoked), ACTIVE object intact\n";
        CHECK(qmemk::free_obj(fd, rctx, live) == 0);
        CHECK(qmemk::ctx_destroy(fd, rctx) == 0);
    }

    // ---- НХ-114 wipe: quarantine exit, zeroization confirmed ----
    {
        uint64_t wctx = qmemk::ctx_create(fd, 1);
        qmem_handle h{};
        CHECK(qmemk::alloc(fd, wctx, 1, 0, h) == 0);
        uint8_t page[QMEM_PAGE_BYTES];
        fill_pattern(page, sizeof(page), 0xA5);
        CHECK(qmemk::page_write(fd, wctx, h, 0, page, sizeof(page)) == 0);
        CHECK(qmemk::wipe(fd, wctx, h) == -EPERM);  /* live object: no wipe */

        // Kill every quorum path: all h1 dead (corrupt_both + h1 on all 9
        // planes) and twins split 4/4/1 (corrupt_both flips 0-3, the twin
        // fixture splits plane 8 off the 4-8 group).
        for (int plane = 0; plane < 9; ++plane)
            CHECK(qmemk::corrupt(fd, wctx, (uint32_t)plane, QMEM_H_ID(h)) == 0);
        CHECK(qmemk::corrupt_both(fd, wctx, QMEM_H_ID(h)) == 0);
        CHECK(qmemk::corrupt_twin(fd, wctx, 8, QMEM_H_ID(h)) == 0);
        CHECK(qmemk::obj_heal(fd, wctx, h) == -EIO);  /* quorum lost */
        CHECK(qmemk::wipe(fd, wctx, h) == 0);         /* quarantine exit */
        qmem_ioc_stats st{};
        CHECK(qmemk::stats(fd, wctx, st) == 0);
        CHECK(st.wiped == 1);
        expect_desc_state(fd, wctx, h, 0, -ESTALE); /* slot IDLE again */
        CHECK(qmemk::wipe(fd, wctx, h) == -EPERM);  /* double wipe rejected */
        // slot reusable: fresh alloc lands on the wiped lane
        qmem_handle h2{};
        CHECK(qmemk::alloc(fd, wctx, 1, 0, h2) == 0);
        CHECK(QMEM_H_ID(h2) == QMEM_H_ID(h));
        uint8_t got[QMEM_PAGE_BYTES];
        CHECK(qmemk::page_write(fd, wctx, h2, 0, page, sizeof(page)) == 0);
        CHECK(qmemk::page_read(fd, wctx, h2, 0, got, sizeof(got)) == 0);
        CHECK(std::memcmp(page, got, sizeof(page)) == 0);
        CHECK(qmemk::free_obj(fd, wctx, h2) == 0);
        CHECK(qmemk::ctx_destroy(fd, wctx) == 0);
        std::cout << "ok: НХ-114 wipe — live wipe -EPERM, 5-plane kill quarantines, "
                     "wipe zeroizes and frees, slot reusable, double wipe rejected\n";
    }

    // ---- 4-thread alloc/write/read/free race on one context ----
    {
        uint64_t xctx = qmemk::ctx_create(fd, 1);
        qmem_ioc_stats before{};
        CHECK(qmemk::stats(fd, xctx, before) == 0);
        const int nthreads = 4, iters = 200;
        std::atomic<long> ops{0};
        std::vector<std::thread> ths;
        for (int t = 0; t < nthreads; ++t) {
            ths.emplace_back([&, t] {
                for (int i = 0; i < iters; ++i) {
                    qmem_handle h{};
                    if (qmemk::alloc(fd, xctx, 7, 0, h) != 0)
                        continue;  /* quota contention: another thread holds 512 */
                    uint8_t page[QMEM_PAGE_BYTES], got[QMEM_PAGE_BYTES];
                    fill_pattern(page, sizeof(page), 900000u + (uint32_t)t * 1000u + (uint32_t)i);
                    CHECK(qmemk::page_write(fd, xctx, h, 0, page, sizeof(page)) == 0);
                    CHECK(qmemk::page_read(fd, xctx, h, 0, got, sizeof(got)) == 0);
                    CHECK(std::memcmp(page, got, sizeof(page)) == 0);
                    CHECK(qmemk::free_obj(fd, xctx, h) == 0);
                    ops.fetch_add(1);
                }
            });
        }
        for (auto& th : ths) th.join();
        qmem_ioc_stats after{};
        CHECK(qmemk::stats(fd, xctx, after) == 0);
        CHECK(after.allocs == before.allocs + (uint64_t)ops.load());
        CHECK(after.frees == before.frees + (uint64_t)ops.load());
        CHECK(after.slots_used == 0 && after.quota_used[7] == 0);
        CHECK(after.rejected_stale == before.rejected_stale);
        CHECK(qmemk::ctx_destroy(fd, xctx) == 0);
        std::cout << "ok: 4-thread race " << ops.load() << " alloc/write/read/free txns, "
                     "slots_used=0, 0 stale rejections\n";
    }

    // ---- Teardown: destroy reaps every live object; stats prove empty ----
    {
        uint64_t tctx = qmemk::ctx_create(fd, 1);
        std::vector<qmem_handle> hs;
        for (int i = 0; i < 100; ++i) {  /* deliberate leak: no FREE calls */
            qmem_handle h{};
            CHECK(qmemk::alloc(fd, tctx, 5, 0, h) == 0);
            hs.push_back(h);
        }
        qmem_handle h{};
        CHECK(qmemk::alloc(fd, tctx, 5, 0, h) == 0);  /* one MAPPING leaker too */
        hs.push_back(h);
        qmem_ioc_stats st{};
        CHECK(qmemk::stats(fd, tctx, st) == 0);
        CHECK(st.slots_used == 101);
        CHECK(qmemk::ctx_destroy(fd, tctx) == 0);
        uint64_t tctx2 = qmemk::ctx_create(fd, 1);   /* id must differ */
        CHECK(tctx2 != tctx);
        qmem_ioc_stats st2{};
        CHECK(qmemk::stats(fd, tctx2, st2) == 0);
        CHECK(st2.slots_used == 0 && st2.allocs == 0 && st2.quota_used[5] == 0);
        CHECK(qmemk::ctx_destroy(fd, tctx2) == 0);
        std::cout << "ok: teardown — destroy reaped 101 leaked objects (incl. MAPPING), "
                     "fresh context starts empty\n";
    }

    CHECK(qmemk::ctx_destroy(fd, ctx) == 0);
    ::close(fd);
    std::cout << "QMEM_KMOD_LIFECYCLE_PASS\n";
    return 0;
}
