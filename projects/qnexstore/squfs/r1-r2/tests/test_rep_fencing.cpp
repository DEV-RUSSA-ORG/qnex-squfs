// SPDX-License-Identifier: GPL-3.0
// ЭТАП 4 (ADR-120): 2N+1 membership, persistent epochs, lease fencing,
// heartbeats with split detection.
#include "squfs_rep.h"
#include "test_util.h"
#include <iostream>
#include <thread>

using namespace squfs;

static void sleep_ms(uint64_t ms) {
    std::this_thread::sleep_for(std::chrono::milliseconds(ms));
}

static void test_epoch_store() {
    const std::string dir = make_temp_dir("rep-epoch");
    const std::string path = dir + "/epoch.bin";
    std::string err;

    EpochStore es;
    CHECK(es.open(path, true, err) == 0);
    CHECK(es.current().term == 0 && es.current().counter == 0);

    RepEpoch e;
    CHECK(es.next(e) == 0);
    CHECK(e.term == 0 && e.counter == 1);
    CHECK(es.next(e) == 0);
    CHECK(e.counter == 2);
    CHECK(es.bump_term(e) == 0);
    CHECK(e.term == 1 && e.counter == 0);
    CHECK(es.next(e) == 0 && e.term == 1 && e.counter == 1);

    /* reopen: persistence + monotonicity across restart */
    EpochStore es2;
    CHECK(es2.open(path, false, err) == 0);
    CHECK(es2.current().term == 1 && es2.current().counter == 1);

    /* adopt a foreign higher epoch (merge); refuse regression; tolerate equal */
    RepEpoch hi{3, 7};
    CHECK(es2.adopt(hi) == 0);
    CHECK(es2.current().term == 3 && es2.current().counter == 7);
    RepEpoch lo{1, 99};
    CHECK(es2.adopt(lo) == -ESTALE);
    CHECK(es2.current().term == 3 && es2.current().counter == 7);
    CHECK(es2.adopt(hi) == 0);
    CHECK(es2.bump_term(e) == 0 && e.term == 4 && e.counter == 0);

    /* corruption is refused, never silently re-initialised */
    pwrite_raw(path, 12, "\xff\xff\xff\xff", 4);
    EpochStore es3;
    CHECK(es3.open(path, false, err) == -EBADMSG);
    CHECK(es3.open(dir + "/missing.bin", false, err) != 0);
    remove_tree(dir);
    std::cout << "ok: epoch store persist/monotonic/adopt/corruption-refused\n";
}

static void test_membership() {
    RepGroup g;
    CHECK(g.configure(0) == -EINVAL);
    CHECK(g.configure(2) == 0); /* 2n+1 = 5 */
    uint64_t me = 0;
    CHECK(g.join({1, RepPlane::A, "10.0.0.1:4701"}, &me) == 0);
    CHECK(me == 1);
    CHECK(g.join({2, RepPlane::A, "10.0.0.2:4701"}, &me) == 0);
    CHECK(g.join({3, RepPlane::B, "10.0.0.3:4701"}, &me) == 0);
    CHECK(g.join({4, RepPlane::B, "10.0.0.4:4701"}, &me) == 0);
    CHECK(g.size() == 4 && g.quorum() == 3);
    std::string err;
    CHECK(g.validate(err) == -EINVAL); /* incomplete group */

    CHECK(g.join({1, RepPlane::B, "10.0.0.9:4701"}, nullptr) == -EEXIST);
    CHECK(g.join({9, RepPlane::Observer, "10.0.0.1:4701"}, nullptr) == -EADDRINUSE);
    CHECK(g.join({5, RepPlane::Observer, "10.0.0.5:4701"}, &me) == 0);
    CHECK(me == 5);
    CHECK(g.join({6, RepPlane::Observer, "10.0.0.6:4701"}, nullptr) == -ENOSPC);
    CHECK(g.validate(err) == 0);
    CHECK(g.members_of(RepPlane::Observer).size() == 1);
    CHECK(g.members_of(RepPlane::A).size() == 2);

    /* quorum arithmetic */
    CHECK(!g.has_quorum({1, 2}));
    CHECK(!g.has_quorum({1, 2, 9})); /* 9 is not a member */
    CHECK(g.has_quorum({1, 2, 3}));
    CHECK(g.has_quorum({1, 2, 3, 4, 5}));

    /* leave: epoch bump, monotonic */
    const uint64_t before = g.membership_epoch();
    CHECK(g.leave(4, &me) == 0);
    CHECK(me == before + 1);
    CHECK(g.size() == 4);
    CHECK(g.leave(4, nullptr) == -ENOENT);
    CHECK(g.validate(err) == -EINVAL); /* 4 != 5: group must re-form as 2n+1 */
    std::cout << "ok: 2N+1 membership join/leave/quorum/validate\n";
}

static void test_fencing() {
    FenceDomain fd;
    const uint64_t R = 77;
    FenceToken tok_a{};
    RepEpoch eA{1, 3}, eA_old{1, 2}, eB{1, 4};

    CHECK(fd.acquire(0, 1, eA, 100, 1000, tok_a) == -EINVAL);

    /* A takes the range; writes pass while the lease stands */
    CHECK(fd.acquire(R, 1, eA, 100, 1000, tok_a) == 0);
    CHECK(fd.check(tok_a, 1050) == 0);

    /* foreign epoch with an older (superseded) epoch is rejected outright */
    FenceToken tok_b{};
    CHECK(fd.acquire(R, 2, eA_old, 100, 1050, tok_b) == -ESTALE);

    /* foreign epoch, same term, while the lease is live: fenced (-EBUSY) */
    CHECK(fd.acquire(R, 2, eB, 100, 1050, tok_b) == -EBUSY);

    /* expiry: the owner's writes are refused once the lease lapses */
    CHECK(fd.check(tok_a, 1101) == -EPERM);

    /* after expiry a different epoch may take over; the old token dies */
    CHECK(fd.acquire(R, 2, eB, 100, 1200, tok_b) == 0);
    CHECK(fd.check(tok_a, 1250) == -EPERM);
    CHECK(fd.check(tok_b, 1250) == 0);

    /* newer term fences out the older epoch even without waiting for expiry */
    RepEpoch eB2{2, 0};
    FenceToken tok_b2{};
    CHECK(fd.acquire(R, 2, eB2, 100, 1300, tok_b2) == 0); /* same node extends */
    CHECK(fd.check(tok_b2, 1350) == 0);
    CHECK(fd.check(tok_b, 1350) == -EPERM); /* stale token */
    FenceToken tok_a2{};
    CHECK(fd.acquire(R, 1, eA, 100, 1400, tok_a2) == -ESTALE); /* superseded */

    RepEpoch wm;
    CHECK(fd.fenced_epoch(R, wm) && wm.term == 2 && wm.counter == 0);
    RepEpoch wm_none;
    CHECK(!fd.fenced_epoch(12345, wm_none));

    /* release by the holder only */
    CHECK(fd.release(R, 1, eA) == -EPERM);
    CHECK(fd.release(R, 2, eB2) == 0);
    CHECK(fd.check(tok_b2, 1400) == -EPERM); /* released: nobody may write */
    FenceToken tok_c{};
    CHECK(fd.acquire(R, 3, RepEpoch{2, 1}, 100, 1500, tok_c) == 0);
    CHECK(fd.check(tok_c, 1550) == 0);
    std::cout << "ok: fencing lease acquire/check/expire/foreign-epoch/supersede\n";
}

static void test_heartbeats_split() {
    LinkHub hub;
    const uint64_t interval = 20;
    const uint32_t miss = 3;
    RepEpoch e0{7, 0};

    HeartbeatEngine a(1, e0, &hub, {2, 3}, interval, miss);
    HeartbeatEngine b(2, e0, &hub, {1, 3}, interval, miss);
    HeartbeatEngine c(3, e0, &hub, {1, 2}, interval, miss);
    hub.attach(1, [&a](const Heartbeat& hb) { a.inject(hb); });
    hub.attach(2, [&b](const Heartbeat& hb) { b.inject(hb); });
    hub.attach(3, [&c](const Heartbeat& hb) { c.inject(hb); });

    a.start(); b.start(); c.start();
    sleep_ms(160);
    CHECK(a.alive_count() == 3 && b.alive_count() == 3 && c.alive_count() == 3);
    CHECK(a.received(2) > 0 && a.received(3) > 0);
    CHECK(a.emitted() > 0);
    RepEpoch ep{8, 1};
    a.publish_epoch(ep);
    sleep_ms(60);
    CHECK(b.received(1) > 0); /* beats still flow */

    /* partition A away from B and C: A loses quorum, {B,C} keep it */
    hub.sever(1, 2);
    hub.sever(1, 3);
    sleep_ms(160);
    CHECK(a.alive_count() == 1);
    CHECK(b.alive_count() == 2);
    CHECK(c.alive_count() == 2);
    CHECK(!a.peer_alive(2) && !a.peer_alive(3));
    CHECK(b.peer_alive(3) && c.peer_alive(2));

    /* heal: full mesh again */
    hub.heal(1, 2);
    hub.heal(1, 3);
    sleep_ms(160);
    CHECK(a.alive_count() == 3 && b.alive_count() == 3 && c.alive_count() == 3);

    a.stop(); b.stop(); c.stop();
    hub.detach(1); hub.detach(2); hub.detach(3);
    std::cout << "ok: heartbeats + split detection (partition/quorum/heal)\n";
}

int main() {
    crypto_init();
    test_epoch_store();
    test_membership();
    test_fencing();
    test_heartbeats_split();
    std::cout << "REP-OK\n";
    return 0;
}
