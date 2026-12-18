// SPDX-License-Identifier: GPL-3.0
// ЭТАП 4 (ADR-120): PQC layer — SQKEM golden KAT, beacon handshake over a
// stream, transport wrapper integrity/replay, corruption rejections.
#include "squfs_pqc.h"
#include "squfs_crypto.h"
#include "squfs_net.h"
#include "squfs_torus.h"
#include "test_util.h"
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <csignal>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace squfs;
struct SigInit {
    SigInit() { std::signal(SIGPIPE, SIG_IGN); }
};
static SigInit g_sig_init;

/* ---- minimal reader for tests/diff/qtafs-golden.json ---- */
static std::string slurp(const char* path) {
    std::ifstream in(path);
    CHECK(in.good());
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

static size_t find_section(const std::string& j, const char* name) {
    const std::string key = std::string("\"") + name + "\"";
    const size_t pos = j.find(key);
    CHECK(pos != std::string::npos);
    return pos;
}

static std::string json_str(const std::string& j, size_t from, const char* key) {
    const std::string k = std::string("\"") + key + "\"";
    const size_t pos = j.find(k, from);
    CHECK(pos != std::string::npos);
    const size_t colon = j.find(':', pos + k.size());
    CHECK(colon != std::string::npos);
    const size_t q1 = j.find('"', colon + 1);
    CHECK(q1 != std::string::npos);
    const size_t q2 = j.find('"', q1 + 1);
    CHECK(q2 != std::string::npos);
    return j.substr(q1 + 1, q2 - q1 - 1);
}

static std::vector<uint8_t> unhex(const std::string& h) {
    CHECK(h.size() % 2 == 0);
    std::vector<uint8_t> out(h.size() / 2);
    for (size_t i = 0; i < out.size(); ++i)
        out[i] = static_cast<uint8_t>(std::strtoul(h.substr(2 * i, 2).c_str(), nullptr, 16));
    return out;
}

static std::string streebog_hex(const uint8_t* d, size_t n) {
    uint8_t h[32];
    streebog256(d, n, h);
    return hex_encode(h, 32);
}

static void test_kem_golden() {
    const std::string golden = slurp("tests/diff/qtafs-golden.json");
    const size_t sec = find_section(golden, "pqc");
    const size_t kem = find_section(golden, "kem");
    const std::vector<uint8_t> seed_kg = unhex(json_str(golden, kem, "seed_keygen_hex"));
    const std::vector<uint8_t> seed_enc = unhex(json_str(golden, kem, "seed_encaps_hex"));
    CHECK(seed_kg.size() == 32 && seed_enc.size() == 32);

    uint8_t pk[SQUFS_PQC_PK_BYTES], sk[SQUFS_PQC_SK_BYTES];
    CHECK(sqkem_keygen(seed_kg.data(), pk, sk) == 0);
    CHECK(streebog_hex(pk, sizeof(pk)) == json_str(golden, kem, "pk_streebog256"));
    CHECK(streebog_hex(sk, sizeof(sk)) == json_str(golden, kem, "sk_streebog256"));

    uint8_t ct[SQUFS_PQC_CT_BYTES], ss[32], ss_dec[32];
    CHECK(sqkem_encaps(pk, seed_enc.data(), ct, ss) == 0);
    CHECK(streebog_hex(ct, sizeof(ct)) == json_str(golden, kem, "ct_streebog256"));
    CHECK(hex_encode(ss, 32) == json_str(golden, kem, "ss_hex"));
    CHECK(sqkem_decaps(sk, ct, ss_dec) == 0);
    CHECK(std::memcmp(ss, ss_dec, 32) == 0);

    /* corrupted ciphertext: a single-byte tamper that flips a decoded bit
     * (position/mask from the golden reference) yields a different secret;
     * an LSB flip of C1 is absorbed by the rounding decoder (documented in
     * the golden file as ct_flip0_changes_ss=false) */
    uint8_t ss_bad[32];
    const long tamper_pos = std::strtol(json_str(golden, kem, "ct_tamper_pos").c_str(), nullptr, 10);
    const unsigned tamper_mask = std::strtoul(json_str(golden, kem, "ct_tamper_mask").c_str(), nullptr, 16);
    ct[tamper_pos] ^= static_cast<uint8_t>(tamper_mask);
    CHECK(sqkem_decaps(sk, ct, ss_bad) == 0);
    CHECK(streebog_hex(ss_bad, 32) == json_str(golden, kem, "ct_tamper_decaps_ss_streebog256"));
    CHECK(std::memcmp(ss_bad, ss, 32) != 0);
    (void)sec;
    std::cout << "ok: SQKEM golden KAT (pk/sk/ct/ss, tamper mismatch)\n";
}

static void test_kem_roundtrip() {
    uint64_t rs = 0x51d1a11ce00u;
    for (int i = 0; i < 200; ++i) {
        uint8_t seed[32], eseed[32];
        for (int k = 0; k < 32; ++k) {
            seed[k] = static_cast<uint8_t>(splitmix64(rs));
            eseed[k] = static_cast<uint8_t>(splitmix64(rs));
        }
        uint8_t pk[SQUFS_PQC_PK_BYTES], sk[SQUFS_PQC_SK_BYTES];
        uint8_t ct[SQUFS_PQC_CT_BYTES], s1[32], s2[32];
        CHECK(sqkem_keygen(seed, pk, sk) == 0);
        CHECK(sqkem_encaps(pk, eseed, ct, s1) == 0);
        CHECK(sqkem_decaps(sk, ct, s2) == 0);
        CHECK(std::memcmp(s1, s2, 32) == 0);
    }
    std::cout << "ok: SQKEM roundtrip 200 seeded keypairs\n";
}

struct BeaconResult {
    int rc = -1;
    PqcSession sess;
    std::string err;
};

static void run_beacon_pair(int i_fd, int r_fd,
                            const uint8_t nonce_i[32], const uint8_t nonce_r[32],
                            BeaconResult& ir, BeaconResult& rr) {
    std::thread t([&]() {
        rr.rc = pqc_beacon_responder(r_fd, 2, nonce_r, rr.sess, 5000, rr.err);
    });
    ir.rc = pqc_beacon_initiator(i_fd, 1, nonce_i, ir.sess, 5000, ir.err);
    t.join();
}

static void test_beacon_golden() {
    const std::string golden = slurp("tests/diff/qtafs-golden.json");
    const size_t bc = find_section(golden, "beacon");
    const std::vector<uint8_t> nonce_i = unhex(json_str(golden, bc, "nonce_i_hex"));
    const std::vector<uint8_t> nonce_r = unhex(json_str(golden, bc, "nonce_r_hex"));
    CHECK(nonce_i.size() == 32 && nonce_r.size() == 32);

    int fds[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    BeaconResult ir, rr;
    run_beacon_pair(fds[0], fds[1], nonce_i.data(), nonce_r.data(), ir, rr);
    close(fds[0]); close(fds[1]);
    CHECK(ir.rc == 0);
    CHECK(rr.rc == 0);

    CHECK(hex_encode(ir.sess.enc_key, 32) == json_str(golden, bc, "enc_key_hex"));
    CHECK(hex_encode(ir.sess.mac_key, 32) == json_str(golden, bc, "mac_key_hex"));
    CHECK(hex_encode(ir.sess.transcript, 32) == json_str(golden, bc, "transcript_streebog256"));
    CHECK(std::memcmp(ir.sess.enc_key, rr.sess.enc_key, 32) == 0);
    CHECK(std::memcmp(ir.sess.mac_key, rr.sess.mac_key, 32) == 0);
    CHECK(std::memcmp(ir.sess.transcript, rr.sess.transcript, 32) == 0);
    CHECK(ir.sess.local_id == 1 && ir.sess.remote_id == 2);
    CHECK(rr.sess.local_id == 2 && rr.sess.remote_id == 1);
    std::cout << "ok: PQBC beacon golden handshake (keys + transcript both sides)\n";
}

static void test_beacon_corruption() {
    /* proxy flipping one ciphertext byte on the RESPONSE: the responder's
     * mac_i check must fail and the initiator must see the abort */
    uint8_t nonce_i[32], nonce_r[32];
    for (int i = 0; i < 32; ++i) { nonce_i[i] = i; nonce_r[i] = 0x40 + i; }
    int pi[2], pr[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pi) == 0);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pr) == 0);

    std::atomic<int> responder_rc{-1};
    std::thread responder([&]() {
        std::string err;
        PqcSession s;
        responder_rc = pqc_beacon_responder(pr[1], 2, nonce_r, s, 5000, err);
    });
    std::thread proxy([&]() {
        uint8_t hdr[8];
        auto rd = [](int fd, void* b, size_t n) {
            size_t got = 0;
            while (got < n) {
                ssize_t k = read(fd, (char*)b + got, n - got);
                if (k <= 0) return false;
                got += k;
            }
            return true;
        };
        auto wr = [](int fd, const void* b, size_t n) {
            size_t put = 0;
            while (put < n) {
                ssize_t k = write(fd, (const char*)b + put, n - put);
                if (k <= 0) return false;
                put += k;
            }
            return true;
        };
        if (!rd(pi[1], hdr, 8)) { responder.join(); return; }        /* HELLO from initiator */
        uint16_t len = hdr[6] | (hdr[7] << 8);
        std::vector<uint8_t> pl(len);
        if (len && !rd(pi[1], pl.data(), len)) { responder.join(); return; }
        if (!wr(pr[0], hdr, 8) || (len && !wr(pr[0], pl.data(), len))) { responder.join(); return; }
        if (!rd(pr[0], hdr, 8)) { responder.join(); return; }        /* CHALLENGE from responder */
        len = hdr[6] | (hdr[7] << 8);
        pl.assign(len, 0);
        if (len && !rd(pr[0], pl.data(), len)) { responder.join(); return; }
        if (!wr(pi[1], hdr, 8) || (len && !wr(pi[1], pl.data(), len))) { responder.join(); return; }
        if (!rd(pi[1], hdr, 8)) { responder.join(); return; }        /* RESPONSE from initiator */
        len = hdr[6] | (hdr[7] << 8);
        pl.assign(len, 0);
        if (len && !rd(pi[1], pl.data(), len)) { responder.join(); return; }
        if (hdr[4] == 3 && len > 1) pl[1] ^= 0x40; /* corrupt ct[1]: flips a decoded bit */
        if (!wr(pr[0], hdr, 8) || (len && !wr(pr[0], pl.data(), len))) { responder.join(); return; }
        /* responder aborts; close both sides */
        shutdown(pr[0], SHUT_RDWR);
        shutdown(pi[1], SHUT_RDWR);
        responder.join();
    });
    std::string err;
    PqcSession s;
    const int irc = pqc_beacon_initiator(pi[0], 1, nonce_i, s, 5000, err);
    proxy.join();
    close(pi[0]); close(pi[1]); close(pr[0]); close(pr[1]);
    CHECK(responder_rc.load() == -EBADMSG);
    CHECK(irc != 0);
    std::cout << "ok: PQBC corruption rejected (responder -EBADMSG, initiator aborts)\n";
}

static void test_transport() {
    const std::string golden = slurp("tests/diff/qtafs-golden.json");
    const size_t tr = find_section(golden, "transport");
    const std::vector<uint8_t> enc_key = unhex(json_str(golden, find_section(golden, "beacon"), "enc_key_hex"));
    const std::vector<uint8_t> mac_key = unhex(json_str(golden, find_section(golden, "beacon"), "mac_key_hex"));
    CHECK(enc_key.size() == 32 && mac_key.size() == 32);

    /* golden frame: seq=1, 64-byte probe payload */
    PqcSession tx{}, rx{};
    std::memcpy(tx.enc_key, enc_key.data(), 32);
    std::memcpy(tx.mac_key, mac_key.data(), 32);
    std::memcpy(rx.enc_key, enc_key.data(), 32);
    std::memcpy(rx.mac_key, mac_key.data(), 32);
    uint8_t payload[64];
    tele_gen_probe_page(payload, sizeof(payload));

    int fds[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    CHECK(pqc_transport_send(tx, fds[0], payload, sizeof(payload), 5000) == 0);
    CHECK(tx.send_seq == 1);
    uint8_t buf[256];
    size_t n = 0;
    CHECK(pqc_transport_recv(rx, fds[1], buf, sizeof(buf), n, 5000) == 0);
    CHECK(n == 64 && std::memcmp(buf, payload, 64) == 0);
    CHECK(rx.recv_seq == 1);

    /* golden hashes: capture the seq=1 frame off a fresh wire pair */
    int gf[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, gf) == 0);
    PqcSession gx{}, grx{};
    std::memcpy(gx.enc_key, enc_key.data(), 32);
    std::memcpy(gx.mac_key, mac_key.data(), 32);
    std::memcpy(grx.enc_key, enc_key.data(), 32);
    std::memcpy(grx.mac_key, mac_key.data(), 32);
    CHECK(pqc_transport_send_ex(gx, gf[0], payload, sizeof(payload), 1, false, 5000) == 0);
    uint8_t whdr[12];
    CHECK(read_full_to(gf[1], whdr, 12, 5000) == 0);
    uint8_t wct[64], wmac[32];
    CHECK(read_full_to(gf[1], wct, 64, 5000) == 0);
    CHECK(read_full_to(gf[1], wmac, 32, 5000) == 0);
    CHECK(streebog_hex(wct, 64) == json_str(golden, tr, "ciphertext_streebog256"));
    CHECK(hex_encode(wmac, 32) == json_str(golden, tr, "mac_streebog256"));
    close(gf[0]); close(gf[1]);

    /* replay rejection: a duplicate seq must fail */
    CHECK(pqc_transport_send_ex(tx, fds[0], payload, 16, 5, false, 5000) == 0);
    CHECK(pqc_transport_recv(rx, fds[1], buf, sizeof(buf), n, 5000) == 0);
    CHECK(rx.recv_seq == 5);
    CHECK(pqc_transport_send_ex(tx, fds[0], payload, 16, 5, false, 5000) == 0); /* tx re-uses 5 */
    CHECK(pqc_transport_recv(rx, fds[1], buf, sizeof(buf), n, 5000) == -EBADMSG);

    /* tampered MAC rejected */
    CHECK(pqc_transport_send_ex(tx, fds[0], payload, 32, 6, true, 5000) == 0);
    CHECK(pqc_transport_recv(rx, fds[1], buf, sizeof(buf), n, 5000) == -EBADMSG);
    close(fds[0]); close(fds[1]);

    /* bidirectional echo: 400 frames each way, concurrent */
    int ep[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, ep) == 0);
    PqcSession sa{}, sb{};
    std::memcpy(sa.enc_key, enc_key.data(), 32);
    std::memcpy(sa.mac_key, mac_key.data(), 32);
    std::memcpy(sb.enc_key, enc_key.data(), 32);
    std::memcpy(sb.mac_key, mac_key.data(), 32);
    std::atomic<bool> done{false};
    std::atomic<int> errs{0};
    std::thread echo([&]() {
        uint8_t rbuf[8192];
        size_t rn = 0;
        while (!done.load()) {
            if (pqc_transport_recv(sb, ep[1], rbuf, sizeof(rbuf), rn, 300) != 0) continue;
            if (pqc_transport_send(sb, ep[1], rbuf, rn, 5000) != 0) { errs++; return; }
        }
    });
    uint64_t rs = 0x77aa55;
    for (int i = 0; i < 400; ++i) {
        const size_t len = 1 + static_cast<size_t>(splitmix64(rs) % 4096);
        std::vector<uint8_t> out(len);
        fill_pattern(out.data(), len, 1000 + i);
        if (pqc_transport_send(sa, ep[0], out.data(), len, 5000) != 0) { errs++; break; }
        std::vector<uint8_t> in(len);
        size_t got = 0;
        if (pqc_transport_recv(sa, ep[0], in.data(), in.size(), got, 5000) != 0) { errs++; break; }
        if (got != len || std::memcmp(in.data(), out.data(), len) != 0) { errs++; break; }
    }
    done = true;
    echo.join();
    close(ep[0]); close(ep[1]);
    CHECK(errs.load() == 0);
    std::cout << "ok: transport golden frame + replay/tamper reject + 400-frame echo\n";
}

int main() {
    crypto_init();
    test_kem_golden();
    test_kem_roundtrip();
    test_beacon_golden();
    test_beacon_corruption();
    test_transport();
    std::cout << "PQC-OK\n";
    return 0;
}
