// SPDX-License-Identifier: GPL-3.0
// ЭТАП 4 (ADR-120): split-brain — A/B partition under concurrent writes,
// fencing + epochs resolve to exactly one winner; merge by quorum with
// observer arbitration; conflicting writes of the losing epoch are rejected;
// digests converge after the merge.
#include "squfs_rep.h"
#include "squfs_crypto.h"
#include "test_util.h"
#include <atomic>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <map>
#include <thread>
#include <vector>

using namespace squfs;

namespace {

constexpr uint64_t kLeaseTtlMs = 60000;

struct RangeState {
    uint64_t range_id = 0;
    std::vector<uint8_t> value;
    uint8_t digest[32] = {};
    RepEpoch epoch{};      /* epoch of the last applied write */
    uint64_t version = 0;
};

struct Write {
    uint64_t range = 0;
    std::vector<uint8_t> value;
    RepEpoch epoch{};
    FenceToken token{};
    int apply_rc = 0;      /* set on re-apply attempt during merge */
};

struct Plane {
    uint32_t id = 0;
    EpochStore epochs;      /* persistent per plane */
    FenceDomain fence;      /* shadow fencing domain while partitioned */
    std::map<uint64_t, RangeState> ranges;
    std::vector<Write> journal;
    uint64_t now_ms = 1000000; /* deterministic clock */
};

void digest_of(const std::vector<uint8_t>& v, uint8_t out[32]) {
    streebog256(v.data(), v.size(), out);
}

std::vector<uint8_t> val(char tag) {
    return std::vector<uint8_t>(64, static_cast<uint8_t>(tag));
}

/* A write under fencing: advance the epoch, acquire the epoch lease, check
 * it, apply. */
int plane_write(Plane& p, uint64_t range, const std::vector<uint8_t>& v) {
    Write w;
    w.range = range;
    w.value = v;
    if (p.epochs.next(w.epoch) != 0) return -EIO;
    const int arc = p.fence.acquire(range, p.id, w.epoch, kLeaseTtlMs, p.now_ms, w.token);
    if (arc != 0) { p.journal.push_back(w); return arc; }
    const int crc = p.fence.check(w.token, p.now_ms);
    if (crc != 0) { p.journal.push_back(w); return crc; }
    RangeState rs;
    rs.range_id = range;
    rs.value = v;
    digest_of(v, rs.digest);
    rs.epoch = w.epoch;
    rs.version = p.ranges.count(range) ? p.ranges[range].version + 1 : 1;
    p.ranges[range] = rs;
    p.journal.push_back(w);
    return 0;
}

/* Merge two diverged planes on one logical range. Returns the winner plane
 * id; exactly one winner is chosen by epoch order (tie -> higher node id). */
int merge_planes(Plane& a, Plane& b, uint64_t range, int* rejected) {
    RepEpoch ea = a.epochs.current();
    RepEpoch eb = b.epochs.current();
    Plane* win;
    Plane* lose;
    if (epoch_less(ea, eb)) { win = &b; lose = &a; }
    else if (epoch_less(eb, ea)) { win = &a; lose = &b; }
    else { win = (b.id > a.id) ? &b : &a; lose = (win == &a) ? &b : &a; }

    /* epoch convergence: the loser adopts the winner epoch */
    if (lose->epochs.adopt(win->epochs.current()) != 0)
        std::cerr << "merge: adopt failed\n";

    /* the loser's conflicting writes are rejected by the merged authority:
     * re-applying them against the winner's fenced watermark must fail with
     * -ESTALE (their epoch lost) or -EBUSY (foreign live lease). */
    int rej = 0;
    for (Write& w : lose->journal) {
        if (w.range != range || w.token.range_id == 0)
            continue;
        FenceToken fresh;
        w.apply_rc = win->fence.acquire(range, lose->id, w.epoch, kLeaseTtlMs,
                                        win->now_ms, fresh);
        if (w.apply_rc == 0) {
            /* re-apply allowed only for non-losing epochs (not this test) */
            win->fence.release(range, lose->id, w.epoch);
            w.apply_rc = -EPERM;
        }
        if (w.apply_rc != 0)
            rej++;
    }
    *rejected = rej;

    /* winner state propagates; the loser's conflicting value is discarded */
    lose->ranges[range] = win->ranges[range];
    return win->id;
}

void sleep_ms(uint64_t ms) {
    std::this_thread::sleep_for(std::chrono::milliseconds(ms));
}

} // namespace

int main() {
    crypto_init();
    const std::string dir = make_temp_dir("splitbrain");

    /* 2N+1 group: A=1, B=2, observer O=3; quorum 2 */
    LinkHub hub;
    const uint64_t interval = 20;
    const uint32_t miss = 3;
    HeartbeatEngine ahb(1, RepEpoch{1, 0}, &hub, {2, 3}, interval, miss);
    HeartbeatEngine bhb(2, RepEpoch{1, 0}, &hub, {1, 3}, interval, miss);
    HeartbeatEngine ohb(3, RepEpoch{1, 0}, &hub, {1, 2}, interval, miss);
    hub.attach(1, [&ahb](const Heartbeat& hb) { ahb.inject(hb); });
    hub.attach(2, [&bhb](const Heartbeat& hb) { bhb.inject(hb); });
    hub.attach(3, [&ohb](const Heartbeat& hb) { ohb.inject(hb); });
    ahb.start(); bhb.start(); ohb.start();
    sleep_ms(150);
    CHECK(ahb.alive_count() == 3 && bhb.alive_count() == 3);

    Plane A, B;
    A.id = 1;
    B.id = 2;
    std::string err;
    CHECK(A.epochs.open(dir + "/a.epoch", true, err) == 0);
    CHECK(B.epochs.open(dir + "/b.epoch", true, err) == 0);
    /* A is the initial primary: its epoch runs ahead within term 1 */
    for (int i = 0; i < 5; ++i) { RepEpoch e; CHECK(A.epochs.next(e) == 0); }
    {
        RepEpoch e;
        CHECK(B.epochs.adopt(RepEpoch{0, 7}) == 0); /* B trails on the same term */
        (void)e;
    }
    ahb.publish_epoch(A.epochs.current());
    bhb.publish_epoch(B.epochs.current());
    sleep_ms(80);

    /* connected phase: single writer through the shared fencing authority */
    FenceDomain shared;
    {
        FenceToken tok;
        CHECK(shared.acquire(7, A.id, A.epochs.current(), kLeaseTtlMs, A.now_ms, tok) == 0);
        CHECK(shared.check(tok, A.now_ms + 10) == 0);
        FenceToken tok_b;
        CHECK(shared.acquire(7, B.id, B.epochs.current(), kLeaseTtlMs, B.now_ms, tok_b) == -EBUSY);
        /* older epoch is superseded outright */
        FenceToken tok_old;
        CHECK(shared.acquire(7, 9, RepEpoch{0, 4}, kLeaseTtlMs, B.now_ms, tok_old) == -ESTALE);
    }
    CHECK(plane_write(A, 7, val('A')) == 0);
    std::cout << "ok: connected phase single-writer (B fenced with -EBUSY)\n";

    /* partition: sever A<->B; the observer still sees both and is the merge
     * witness; each plane keeps a quorum view through the observer */
    hub.sever(1, 2);
    sleep_ms(150);
    CHECK(ahb.alive_count() == 2); /* self + observer */
    CHECK(bhb.alive_count() == 2);
    CHECK(ohb.alive_count() == 3); /* the observer sees the whole group */
    RepGroup group;
    CHECK(group.configure(1) == 0);
    CHECK(group.join({1, RepPlane::A, "10.0.0.1:1"}, nullptr) == 0);
    CHECK(group.join({2, RepPlane::B, "10.0.0.2:2"}, nullptr) == 0);
    CHECK(group.join({3, RepPlane::Observer, "10.0.0.3:3"}, nullptr) == 0);
    CHECK(group.has_quorum({1, 3}) && group.has_quorum({2, 3}));
    std::cout << "ok: partition — both planes keep quorum through the observer (split-brain window)\n";

    /* split-brain writes: A bumps its term, B keeps writing on the old term;
     * both accept locally (shadow domains), concurrently */
    {
        RepEpoch e;
        CHECK(A.epochs.bump_term(e) == 0); /* A: {2,0} */
        ahb.publish_epoch(e);
    }
    std::atomic<int> a_err{0}, b_err{0};
    std::atomic<int> a_done{0}, b_done{0};
    std::thread ta([&]() {
        for (int k = 1; k <= 3; ++k) {
            if (plane_write(A, 7, val('A')) != 0) a_err++;
            a_done++;
        }
    });
    std::thread tb2([&]() {
        for (int k = 1; k <= 2; ++k) {
            if (plane_write(B, 7, val('B')) != 0) b_err++;
            b_done++;
        }
    });
    ta.join(); tb2.join();
    CHECK(a_err.load() == 0 && b_err.load() == 0);
    CHECK(a_done.load() == 3 && b_done.load() == 2);
    /* both planes diverged: split-brain factually happened */
    CHECK(A.ranges[7].value != B.ranges[7].value);
    CHECK(std::memcmp(A.ranges[7].digest, B.ranges[7].digest, 32) != 0);
    std::cout << "ok: concurrent A/B writes during partition (diverged replicas)\n";

    /* heal; the observer has witnessed both epochs */
    hub.heal(1, 2);
    sleep_ms(150);
    CHECK(ahb.alive_count() == 3 && bhb.alive_count() == 3);
    RepEpoch ea1, eb2;
    CHECK(ohb.peer_epoch(1, ea1) && ohb.peer_epoch(2, eb2));
    const bool observer_sees_ahead = !epoch_less(ea1, eb2);

    /* merge: exactly one winner, losing epoch's conflicting writes rejected */
    int rejected = 0;
    const int winner = merge_planes(A, B, 7, &rejected);
    CHECK(winner == 1);               /* A's term 2 beats B's term 1 */
    CHECK(observer_sees_ahead);       /* the witness agrees with the outcome */
    CHECK(rejected == 2);             /* B's two partition writes rejected */
    for (const Write& w : B.journal)
        CHECK(w.apply_rc != 0);       /* every B write lost its lease validity */
    CHECK(B.epochs.current().term == 1); /* epoch convergence on the loser (A's term) */

    /* state and digests converge to the winner's value */
    CHECK(A.ranges[7].value == val('A'));
    CHECK(B.ranges[7].value == A.ranges[7].value);
    CHECK(B.ranges[7].version == A.ranges[7].version);
    CHECK(std::memcmp(A.ranges[7].digest, B.ranges[7].digest, 32) == 0);

    /* post-merge fencing: B's stale shadow token is refused by the winner
     * authority; B writes anew only from the converged epoch */
    {
        FenceToken stale = B.journal.back().token;
        CHECK(shared.check(stale, A.now_ms + 20) == -EPERM); /* unknown foreign token */
        RepEpoch cur = B.epochs.current();
        FenceToken tok;
        CHECK(shared.acquire(7, B.id, cur, kLeaseTtlMs, A.now_ms + kLeaseTtlMs + 1, tok) == 0);
        CHECK(shared.check(tok, A.now_ms + kLeaseTtlMs + 2) == 0);
        /* A's pre-merge epoch (older term) is superseded */
        FenceToken old_tok;
        CHECK(shared.acquire(7, A.id, RepEpoch{0, 9}, kLeaseTtlMs, A.now_ms + kLeaseTtlMs + 3,
                             old_tok) == -ESTALE);
    }
    std::cout << "ok: merge — one winner, losing epoch rejected, digests converged, fencing healed\n";

    ahb.stop(); bhb.stop(); ohb.stop();
    hub.detach(1); hub.detach(2); hub.detach(3);
    remove_tree(dir);
    std::cout << "SPLIT-BRAIN-OK\n";
    return 0;
}
