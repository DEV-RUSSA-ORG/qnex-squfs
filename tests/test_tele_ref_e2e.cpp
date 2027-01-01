// SPDX-License-Identifier: GPL-3.0
// ЭТАП 4 (ADR-120): reference teleportation E2E — two nodes, QTR1 link over
// the PQC transport (PQBC session), quantum transfer, byte-exact verify,
// M-norm report. Node A builds the reference, node B reconstructs.
#include "squfs_pqc.h"
#include "squfs_torus.h"
#include "squfs_crypto.h"
#include "test_util.h"
#include <atomic>
#include <csignal>
#include <cstring>
#include <iostream>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace squfs;

namespace {
struct SigInit {
    SigInit() { std::signal(SIGPIPE, SIG_IGN); }
};
SigInit g_sig;

struct NodeResult {
    int rc = -1;
    uint64_t norm_err_ppm = 0;
    uint64_t epoch = 0;
    uint32_t n = 0;
    std::string err;
};
} // namespace

/* Node B: accept the PQC session, receive QTR1 links until the peer goes
 * quiet, reconstruct every batch. */
static void node_b(int fd, const uint8_t nonce_r[32], std::vector<NodeResult>& out) {
    PqcSession sess;
    std::string err;
    if (pqc_beacon_responder(fd, 2, nonce_r, sess, 5000, err) != 0) {
        NodeResult r;
        r.err = "beacon: " + err;
        out.push_back(r);
        return;
    }
    const double state[SQUFS_TORUS_MAX_DIM] = {0.3, -0.4, 0.5, 0.2, -0.1, 0.6, 0.0, 0.25};
    for (;;) {
        uint8_t frame[64 * 1024];
        size_t got = 0;
        NodeResult r;
        r.rc = pqc_transport_recv(sess, fd, frame, sizeof(frame), got, 400);
        if (r.rc != 0)
            break; /* peer done */
        TeleRef ref;
        r.rc = teleref_deserialize(ref, frame, got);
        if (r.rc != 0) { r.err = "deserialize"; out.push_back(r); return; }
        std::vector<uint8_t> expected(static_cast<size_t>(ref.n) * SQUFS_TELE_PAGE_SIZE);
        std::vector<uint8_t> reconstructed(static_cast<size_t>(ref.n) * SQUFS_TELE_PAGE_SIZE);
        for (uint32_t i = 0; i < ref.n; ++i)
            tele_gen_probe_page(expected.data() + static_cast<size_t>(i) * SQUFS_TELE_PAGE_SIZE,
                                SQUFS_TELE_PAGE_SIZE);
        r.epoch = 1000;
        r.rc = tele_ref_reconstruct(reconstructed.data(), expected.data(),
                                    SQUFS_TELE_PAGE_SIZE, ref.n, state, ref,
                                    &r.norm_err_ppm, &r.epoch);
        r.n = ref.n;
        out.push_back(r);
    }
}

int main() {
    crypto_init();
    uint8_t nonce_i[32], nonce_r[32];
    for (int i = 0; i < 32; ++i) { nonce_i[i] = i; nonce_r[i] = 0x20 + i; }

    int fds[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);

    std::vector<NodeResult> bres;
    std::thread tb([&]() { node_b(fds[1], nonce_r, bres); });

    /* Node A: build the reference over the PQC session and send the QTR1 link */
    PqcSession sa;
    std::string err;
    CHECK(pqc_beacon_initiator(fds[0], 1, nonce_i, sa, 5000, err) == 0);

    Torus t;
    uint32_t dims[SQUFS_TORUS_MAX_DIM] = {16, 16, 16, 0, 0, 0, 0, 0};
    CHECK(torus_configure(t, 3, dims) == 0);
    const uint32_t n = 16;
    const int32_t matrix[SQUFS_TORUS_MAX_DIM] = {65536, 0, 0, 0, 0, 0, 0, 0};
    const double state[SQUFS_TORUS_MAX_DIM] = {0.3, -0.4, 0.5, 0.2, -0.1, 0.6, 0.0, 0.25};
    const uint64_t salt = 0x514e4558ULL;
    uint32_t base_coord[SQUFS_TORUS_MAX_DIM] = {1, 2, 3, 0, 0, 0, 0, 0};

    std::vector<uint8_t> pages(static_cast<size_t>(n) * SQUFS_TELE_PAGE_SIZE);
    for (uint32_t i = 0; i < n; ++i)
        tele_gen_probe_page(pages.data() + static_cast<size_t>(i) * SQUFS_TELE_PAGE_SIZE,
                            SQUFS_TELE_PAGE_SIZE);

    TeleRef ref;
    uint64_t norm_a = 0, epoch_a = 5000;
    CHECK(tele_ref_build(ref, &norm_a, &epoch_a, t, pages.data(), SQUFS_TELE_PAGE_SIZE, n,
                         base_coord, matrix, salt, state) == 0);
    CHECK(norm_a <= 2);
    /* golden SP^n for this exact scenario (test_torus_tele/cli tele-selftest) */
    CHECK(ref.spn_acc == 0xdd2330b437206047ULL);

    uint8_t link[SQUFS_TELEREF_SIZE];
    CHECK(teleref_serialize(link, sizeof(link), ref) == SQUFS_TELEREF_SIZE);
    CHECK(pqc_transport_send(sa, fds[0], link, sizeof(link), 5000) == 0);

    /* a second, larger batch through the same session (n=1000) */
    {
        const uint32_t n2 = 1000;
        uint32_t c0[SQUFS_TORUS_MAX_DIM] = {0, 0, 0, 0, 0, 0, 0, 0};
        std::vector<uint8_t> pages2(static_cast<size_t>(n2) * SQUFS_TELE_PAGE_SIZE);
        for (uint32_t i = 0; i < n2; ++i)
            tele_gen_probe_page(pages2.data() + static_cast<size_t>(i) * SQUFS_TELE_PAGE_SIZE,
                                SQUFS_TELE_PAGE_SIZE);
        TeleRef ref2;
        uint64_t norm2 = 0;
        CHECK(tele_ref_build(ref2, &norm2, nullptr, t, pages2.data(), SQUFS_TELE_PAGE_SIZE, n2,
                             c0, matrix, salt, state) == 0);
        CHECK(ref2.spn_acc == 0x55b952e18b5f04b5ULL); /* golden n=1000 */
        uint8_t link2[SQUFS_TELEREF_SIZE];
        CHECK(teleref_serialize(link2, sizeof(link2), ref2) == SQUFS_TELEREF_SIZE);
        CHECK(pqc_transport_send(sa, fds[0], link2, sizeof(link2), 5000) == 0);
    }
    tb.join();
    close(fds[0]); close(fds[1]);

    CHECK(bres.size() == 2);
    for (const NodeResult& r : bres) {
        CHECK(r.rc == 0);
        CHECK(r.norm_err_ppm <= 2);
        CHECK(r.epoch == 1001); /* one handoff per batch on node B */
    }
    CHECK(bres[0].n == n);
    CHECK(bres[1].n == 1000);
    CHECK(epoch_a == 5001); /* one handoff per batch on node A */

    std::cout << "TELE-REF-E2E-OK bytes=" << (static_cast<size_t>(n) * SQUFS_TELE_PAGE_SIZE)
              << " quanta=" << n
              << " build_m_norm_err_ppm=" << norm_a
              << " reconstruct_m_norm_err_ppm=" << bres[0].norm_err_ppm
              << " batches=" << bres.size()
              << " epoch_a=" << epoch_a << " epoch_b=" << bres[0].epoch << "\n";
    std::cout << "TELE-REF-RESULT status=PASS link=QTR1 transport=PQBC\n";
    return 0;
}
