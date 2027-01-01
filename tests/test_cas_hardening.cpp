// SPDX-License-Identifier: GPL-3.0
// CAS hardening tests (архитектурный комитет, догоняющая волна к ADR-113):
//   1. false positives: digest collision -> CAS_COLLISION, content intact
//   2. snapshot_pin/snapshot_unpin vs dec-ref and GC, full cycle
//   3. concurrent dedup: 8 threads x put; 10k mixed ops; GC race invariants
//   4. restartable GC: phase restart, sweep idempotence, fault injection
#include "squfs_cas.h"
#include "squfs_crypto.h"
#include "test_util.h"
#include <atomic>
#include <cstring>
#include <iostream>
#include <thread>
#include <vector>

using namespace squfs;

static uint64_t sm64_next(uint64_t& s) {
    uint64_t z = (s += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void fill_random(uint8_t* buf, size_t len, uint64_t& state) {
    size_t i = 0;
    while (i + 8 <= len) {
        uint64_t v = sm64_next(state);
        std::memcpy(buf + i, &v, 8);
        i += 8;
    }
    if (i < len) {
        uint64_t v = sm64_next(state);
        std::memcpy(buf + i, &v, len - i);
    }
}

static void expect_bytes(const std::vector<uint8_t>& got, const uint8_t* want, size_t len, const char* what) {
    if (got.size() != len || std::memcmp(got.data(), want, len) != 0) {
        std::fprintf(stderr, "CHECK FAILED byte-exact: %s\n", what);
        std::exit(1);
    }
}

// --- check 1: false positives -------------------------------------------------

static uint8_t g_mock_digest[32];
static void mock_digest_fn(const uint8_t*, size_t, uint8_t out[32]) {
    std::memcpy(out, g_mock_digest, 32);
}

static void test_collision() {
    CasStore store;
    for (size_t i = 0; i < 32; ++i) g_mock_digest[i] = static_cast<uint8_t>(0xa0 + i);
    store.set_digest_fn(mock_digest_fn);

    std::vector<uint8_t> qA(SQUFS_QUANTUM_BYTES), qB(SQUFS_QUANTUM_BYTES);
    uint64_t st = 0xCA5A1001ULL;
    fill_random(qA.data(), qA.size(), st);
    fill_random(qB.data(), qB.size(), st);
    qB[0] ^= 0xff; // guarantee distinct content

    CasAddr a, b;
    CasError err = CasError::None;
    CHECK(store.put(qA.data(), qA.size(), a, &err));
    CHECK(err == CasError::None);
    CHECK(!store.put(qB.data(), qB.size(), b, &err));
    CHECK(err == CasError::Collision);
    CHECK(b.kind == 0 && b.digest[0] == 0); // out untouched on refusal
    CHECK(store.stats().collisions == 1);
    CHECK(store.entry_count() == 1);
    CHECK(store.ref_count(a) == 1); // existing entry untouched

    std::vector<uint8_t> out;
    CHECK(store.get(a, out));
    expect_bytes(out, qA.data(), qA.size(), "collision: original content intact");

    // refused data is not lost: second attempt fails the same way, then the
    // real digest makes it a normal store; both quanta stay reachable.
    CHECK(!store.put(qB.data(), qB.size(), b, &err) && err == CasError::Collision);
    CHECK(store.stats().collisions == 2);
    store.set_digest_fn(nullptr);
    CHECK(store.put(qB.data(), qB.size(), b, &err));
    CHECK(err == CasError::None);
    CHECK(store.entry_count() == 2);
    CHECK(store.get(b, out));
    expect_bytes(out, qB.data(), qB.size(), "collision: refused quantum stored after digest restore");

    // collision gate covers operator-represented entries too (render + compare)
    CasStore ops;
    for (size_t i = 0; i < 32; ++i) g_mock_digest[i] = static_cast<uint8_t>(0x55 ^ i);
    ops.set_digest_fn(mock_digest_fn);
    std::vector<uint8_t> c1(SQUFS_QUANTUM_BYTES, 0x11), c2(SQUFS_QUANTUM_BYTES, 0x22);
    CasAddr o1, o2;
    CHECK(ops.put(c1.data(), c1.size(), o1, &err));
    CHECK(o1.kind == static_cast<uint8_t>(CasKind::OpConst));
    CHECK(!ops.put(c2.data(), c2.size(), o2, &err));
    CHECK(err == CasError::Collision && ops.stats().collisions == 1);
    CHECK(ops.get(o1, out));
    expect_bytes(out, c1.data(), c1.size(), "collision gate over operator entry");
    ops.set_digest_fn(nullptr);

    std::cout << "ok: CAS_COLLISION gate refuses digest hit with different content, nothing lost\n";
}

// --- check 2: snapshot pinning -------------------------------------------------

static void test_snapshot() {
    CasStore store;
    std::vector<uint8_t> qA(SQUFS_QUANTUM_BYTES), qB(SQUFS_QUANTUM_BYTES);
    uint64_t st = 0xCA5A1002ULL;
    fill_random(qA.data(), qA.size(), st);
    fill_random(qB.data(), qB.size(), st);
    CasAddr a, b;
    CHECK(store.put(qA.data(), qA.size(), a));
    CHECK(store.put(qB.data(), qB.size(), b));

    CHECK(store.snapshot_pin({a, b}));
    CHECK(store.dec_ref(a) && store.dec_ref(a) && store.dec_ref(a));
    CHECK(store.ref_count(a) == 1); // floor: dec-ref never drops below pin

    store.gc_reset_marks(); // everything unreachable
    CHECK(store.gc_sweep() == 0); // pinned entries survive regardless of marks
    CHECK(store.contains(a) && store.contains(b));
    std::vector<uint8_t> out;
    CHECK(store.get(a, out));
    expect_bytes(out, qA.data(), qA.size(), "snapshot read after dec-ref and GC");
    CHECK(store.get(b, out));
    expect_bytes(out, qB.data(), qB.size(), "snapshot read after dec-ref and GC (b)");

    CHECK(store.snapshot_unpin({a, b}));
    store.gc_reset_marks();
    CHECK(store.gc_sweep() == 2); // unmarked after unpin: GC takes them
    CHECK(!store.contains(a) && !store.contains(b));
    CHECK(store.entry_count() == 0);

    // after unpin the floor is gone: dec-ref to 0 makes it a GC candidate
    CasAddr c;
    CHECK(store.put(qA.data(), qA.size(), c));
    CHECK(store.snapshot_pin({c}));
    CHECK(store.snapshot_unpin({c}));
    CHECK(store.dec_ref(c));
    CHECK(store.ref_count(c) == 0);
    store.gc_reset_marks();
    CHECK(store.gc_sweep() == 1);
    CHECK(!store.contains(c));

    std::cout << "ok: snapshot_pin/unpin full cycle: GC-proof reads, floor dec-ref, release after unpin\n";
}

// --- check 3: concurrent dedup -------------------------------------------------

static void test_concurrent_put() {
    CasStore store;
    std::vector<uint8_t> q(SQUFS_QUANTUM_BYTES);
    uint64_t st = 0xCA5A1003ULL;
    fill_random(q.data(), q.size(), st);

    constexpr int kThreads = 8;
    std::vector<CasAddr> addrs(kThreads);
    std::vector<std::thread> ts;
    std::atomic<int> ready{0};
    std::atomic<bool> go{false};
    for (int t = 0; t < kThreads; ++t) {
        ts.emplace_back([&, t] {
            ready.fetch_add(1);
            while (!go.load()) std::this_thread::yield();
            CHECK(store.put(q.data(), q.size(), addrs[t]));
        });
    }
    while (ready.load() != kThreads) std::this_thread::yield();
    go.store(true);
    for (auto& th : ts) th.join();

    for (int t = 1; t < kThreads; ++t) CHECK(addrs[t] == addrs[0]);
    CHECK(store.ref_count(addrs[0]) == static_cast<uint64_t>(kThreads));
    CHECK(store.entry_count() == 1);
    CHECK(store.stored_bytes() == SQUFS_QUANTUM_BYTES);
    std::vector<uint8_t> out;
    CHECK(store.get(addrs[0], out));
    expect_bytes(out, q.data(), q.size(), "concurrent put: exactly one entry, ref=8");
    std::cout << "ok: concurrent put 8 threads -> one address, ref=8, data intact\n";
}

static void test_mixed_stress() {
    CasStore store;
    constexpr size_t kPool = 64, kThreads = 8, kIters = 1250; // 10 000 worker ops
    std::vector<std::vector<uint8_t>> pool(kPool, std::vector<uint8_t>(SQUFS_QUANTUM_BYTES));
    uint64_t st = 0xCA5A1004ULL;
    std::vector<CasAddr> pool_addr(kPool);
    for (size_t i = 0; i < kPool; ++i) {
        fill_random(pool[i].data(), pool[i].size(), st);
        CHECK(store.put(pool[i].data(), pool[i].size(), pool_addr[i]));
    }
    CHECK(store.snapshot_pin(pool_addr)); // floor=1: dec-ref and GC cannot kill the pool

    std::atomic<bool> stop_gc{false};
    std::thread gc_thr([&] {
        while (!stop_gc.load()) {
            store.gc_reset_marks();
            for (const auto& a : pool_addr) store.gc_mark(a);
            store.gc_sweep();
        }
    });

    std::vector<std::thread> ts;
    for (size_t t = 0; t < kThreads; ++t) {
        ts.emplace_back([&, t] {
            uint64_t s = 0xCA5A5000ULL + t;
            std::vector<uint8_t> fresh(SQUFS_QUANTUM_BYTES);
            for (size_t i = 0; i < kIters; ++i) {
                const size_t p = static_cast<size_t>(sm64_next(s) % kPool);
                switch (sm64_next(s) % 6) {
                    case 0: { CasAddr tmp; CHECK(store.put(pool[p].data(), pool[p].size(), tmp)); break; }
                    case 1: CHECK(store.inc_ref(pool_addr[p])); break;
                    case 2: CHECK(store.dec_ref(pool_addr[p])); break;
                    case 3: {
                        std::vector<uint8_t> out;
                        CHECK(store.get(pool_addr[p], out));
                        expect_bytes(out, pool[p].data(), pool[p].size(), "mixed stress get");
                        CHECK(store.contains(pool_addr[p]));
                        break;
                    }
                    case 4: {
                        fill_random(fresh.data(), fresh.size(), s);
                        CasAddr tmp;
                        CHECK(store.put(fresh.data(), fresh.size(), tmp)); // may be swept later
                        break;
                    }
                    default:
                        CHECK(store.ref_count(pool_addr[p]) >= 1);
                        break;
                }
            }
        });
    }
    for (auto& th : ts) th.join();
    stop_gc.store(true);
    gc_thr.join();

    // invariants after join: the pinned pool is fully readable and alive
    for (size_t i = 0; i < kPool; ++i) {
        CHECK(store.contains(pool_addr[i]));
        CHECK(store.ref_count(pool_addr[i]) >= 1);
        std::vector<uint8_t> out;
        CHECK(store.get(pool_addr[i], out));
        expect_bytes(out, pool[i].data(), pool[i].size(), "mixed stress pool invariant");
    }
    CHECK(store.entry_count() >= kPool);

    // final GC: only the marked pool survives; everything else was swept
    CHECK(store.snapshot_unpin(pool_addr));
    store.gc_reset_marks();
    for (const auto& a : pool_addr) CHECK(store.gc_mark(a));
    store.gc_sweep(); // debris count is racy (concurrent GC already ran), the invariant is the live set
    CHECK(store.entry_count() == kPool);
    CHECK(store.gc_sweep() == 0); // idempotent
    std::cout << "ok: mixed stress 8x" << kIters << " ops + concurrent GC: invariants hold\n";
}

static void test_put_vs_gc() {
    // A live (marked, ref>0) address is never swept, even under repeated sweeps.
    CasStore store;
    std::vector<uint8_t> q(SQUFS_QUANTUM_BYTES);
    uint64_t st = 0xCA5A1005ULL;
    fill_random(q.data(), q.size(), st);
    CasAddr a;
    CHECK(store.put(q.data(), q.size(), a));
    CHECK(store.inc_ref(a)); // ref=2
    CHECK(store.gc_mark(a));
    for (int i = 0; i < 50; ++i) CHECK(store.gc_sweep() == 0);
    CHECK(store.contains(a));
    CHECK(store.ref_count(a) == 2);
    std::vector<uint8_t> out;
    CHECK(store.get(a, out));
    expect_bytes(out, q.data(), q.size(), "put-vs-GC: marked ref>0 survives repeated sweeps");

    // real race: one thread pins new quanta while another cycles GC. Between
    // put and pin a concurrent sweep may claim the fresh entry (unmarked,
    // ref=1), so pin retries with a re-put; once pinned, GC cannot remove it.
    CasStore race;
    std::atomic<bool> stop{false};
    std::vector<CasAddr> live(300);
    std::vector<std::vector<uint8_t>> live_data(300, std::vector<uint8_t>(SQUFS_QUANTUM_BYTES));
    std::thread collector([&] {
        uint64_t s = 0xCA5A6000ULL;
        for (size_t i = 0; i < live.size(); ++i) {
            fill_random(live_data[i].data(), live_data[i].size(), s);
            CHECK(race.put(live_data[i].data(), live_data[i].size(), live[i]));
            bool pinned = false;
            for (int attempt = 0; attempt < 1000 && !pinned; ++attempt) {
                if (race.snapshot_pin({live[i]})) { pinned = true; break; }
                CHECK(race.put(live_data[i].data(), live_data[i].size(), live[i]));
            }
            CHECK(pinned);
        }
        stop.store(true);
    });
    std::thread reaper([&] {
        while (!stop.load()) {
            race.gc_reset_marks();
            race.gc_sweep();
        }
    });
    collector.join();
    reaper.join();
    for (size_t i = 0; i < live.size(); ++i) {
        CHECK(race.contains(live[i]));
        std::vector<uint8_t> out2;
        CHECK(race.get(live[i], out2));
        expect_bytes(out2, live_data[i].data(), live_data[i].size(), "put-vs-GC race: pinned survivor");
    }
    CHECK(race.entry_count() == live.size());
    std::cout << "ok: put-vs-GC race: GC never removes pinned/ref>0 addresses\n";
}

// --- check 4: restartable GC ----------------------------------------------------

static void test_gc_restart() {
    CasStore store;
    std::vector<uint8_t> qA(SQUFS_QUANTUM_BYTES), qB(SQUFS_QUANTUM_BYTES), qC(SQUFS_QUANTUM_BYTES);
    uint64_t st = 0xCA5A1006ULL;
    fill_random(qA.data(), qA.size(), st);
    fill_random(qB.data(), qB.size(), st);
    fill_random(qC.data(), qC.size(), st);
    CasAddr a, b, c;
    CHECK(store.put(qA.data(), qA.size(), a));
    CHECK(store.put(qB.data(), qB.size(), b));
    CHECK(store.put(qC.data(), qC.size(), c));

    store.gc_reset_marks();
    CHECK(store.gc_phase() == GcPhase::Marking);
    CHECK(store.gc_mark(a));
    // simulated crash between mark and sweep: restart must reopen a fresh cycle
    store.gc_restart();
    CHECK(store.gc_phase() == GcPhase::Marking);
    CHECK(store.gc_mark(a) && store.gc_mark(b));
    CHECK(store.gc_sweep() == 1); // only c is unreachable
    CHECK(store.gc_phase() == GcPhase::Idle);
    CHECK(store.contains(a) && store.contains(b) && !store.contains(c));
    std::vector<uint8_t> out;
    CHECK(store.get(a, out));
    expect_bytes(out, qA.data(), qA.size(), "GC restart: live data intact (a)");
    CHECK(store.get(b, out));
    expect_bytes(out, qB.data(), qB.size(), "GC restart: live data intact (b)");
    std::cout << "ok: GC restart after mid-cycle crash reopens mark, live data intact\n";
}

static void test_gc_fault_injection() {
    CasStore store;
    std::vector<std::vector<uint8_t>> data(5, std::vector<uint8_t>(SQUFS_QUANTUM_BYTES));
    std::vector<CasAddr> addr(5);
    uint64_t st = 0xCA5A1007ULL;
    for (size_t i = 0; i < 5; ++i) {
        fill_random(data[i].data(), data[i].size(), st);
        CHECK(store.put(data[i].data(), data[i].size(), addr[i]));
    }
    // live: 0 and 1; dead: 2, 3, 4
    store.gc_reset_marks();
    CHECK(store.gc_mark(addr[0]) && store.gc_mark(addr[1]));

    // idempotence: a second sweep frees nothing (slot state, no double free)
    store.set_sweep_fault_hook([](uint64_t freed) { return freed < 2; }); // abort after 2 frees
    CHECK(store.gc_sweep() == 2);
    CHECK(store.gc_phase() == GcPhase::Sweeping);
    store.set_sweep_fault_hook(nullptr);

    // survivors intact mid-cycle
    std::vector<uint8_t> out;
    for (size_t i = 0; i < 2; ++i) {
        CHECK(store.get(addr[i], out));
        expect_bytes(out, data[i].data(), data[i].size(), "GC fault: survivor intact mid-cycle");
    }
    // resumable sweep finishes the remaining dead entry; then fully idempotent
    CHECK(store.gc_sweep() == 1);
    CHECK(store.gc_phase() == GcPhase::Idle);
    CHECK(store.gc_sweep() == 0);
    CHECK(store.entry_count() == 2);
    for (size_t i = 0; i < 2; ++i) {
        CHECK(store.contains(addr[i]));
        CHECK(store.get(addr[i], out));
        expect_bytes(out, data[i].data(), data[i].size(), "GC fault: survivor intact after resume");
    }
    for (size_t i = 2; i < 5; ++i) CHECK(!store.contains(addr[i]));
    std::cout << "ok: GC fault injection: aborted sweep resumable, double-free impossible\n";
}

int main() {
    crypto_init();
    test_collision();
    test_snapshot();
    test_concurrent_put();
    test_mixed_stress();
    test_put_vs_gc();
    test_gc_restart();
    test_gc_fault_injection();
    std::cout << "ALL CAS HARDENING TESTS PASSED\n";
    return 0;
}
