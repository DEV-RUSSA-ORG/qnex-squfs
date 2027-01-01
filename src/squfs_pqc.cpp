// SPDX-License-Identifier: GPL-3.0
#include "squfs_pqc.h"
#include "squfs_crypto.h"
#include "squfs_net.h"
#include <gcrypt.h>
#include <cerrno>
#include <cstring>
#include <vector>

namespace squfs {

/* ================= SQKEM reference core ================= */

namespace {

void put_le16(uint8_t* p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
void put_le32(uint8_t* p, uint32_t v) {
    for (int i = 0; i < 4; ++i) p[i] = (v >> (8 * i)) & 0xff;
}
void put_le64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = (v >> (8 * i)) & 0xff;
}
uint16_t get_le16(const uint8_t* p) { return static_cast<uint16_t>(p[0] | (p[1] << 8)); }
uint32_t get_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t get_le64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

/* XOF block: S256(seed || ctx || le32(counter)) */
void xof(const uint8_t seed[32], uint8_t ctx, uint32_t counter, uint8_t out[32]) {
    uint8_t in[37];
    std::memcpy(in, seed, 32);
    in[32] = ctx;
    put_le32(in + 33, counter);
    streebog256(in, sizeof(in), out);
}

/* Deterministic matrix A (N x N) derived from seedA. */
void mat_a(const uint8_t seedA[32], uint16_t A[SQUFS_PQC_N * SQUFS_PQC_N]) {
    uint8_t blk[32];
    for (uint32_t i = 0; i < SQUFS_PQC_N; ++i) {
        for (uint32_t j = 0; j < SQUFS_PQC_N; ++j) {
            xof(seedA, 0x41, i * SQUFS_PQC_N + j, blk);
            A[i * SQUFS_PQC_N + j] = static_cast<uint16_t>(get_le16(blk) % SQUFS_PQC_Q);
        }
    }
}

/* Centered binomial noise in [-4,4] (mod Q), one byte per entry. */
void sample_noise(const uint8_t seed[32], uint8_t ctx, uint16_t* out, size_t count) {
    uint8_t blk[32];
    size_t produced = 0;
    uint32_t ctr = 0;
    while (produced < count) {
        xof(seed, ctx, ctr++, blk);
        for (size_t k = 0; k < 32 && produced < count; ++k, ++produced) {
            const uint8_t b = blk[k];
            const int pop = __builtin_popcount(b) - 4;
            out[produced] = static_cast<uint16_t>((pop + static_cast<int>(SQUFS_PQC_Q)) %
                                                  static_cast<int>(SQUFS_PQC_Q));
        }
    }
}

/* Z = X (n x m) times Y (m x p), mod Q. */
void mat_mul(const uint16_t* X, const uint16_t* Y, uint16_t* Z,
             uint32_t n, uint32_t m, uint32_t p) {
    for (uint32_t i = 0; i < n; ++i) {
        for (uint32_t j = 0; j < p; ++j) Z[i * p + j] = 0;
        for (uint32_t k = 0; k < m; ++k) {
            const uint32_t v = X[i * m + k];
            if (v == 0) continue;
            for (uint32_t j = 0; j < p; ++j)
                Z[i * p + j] = static_cast<uint16_t>((Z[i * p + j] + v * Y[k * p + j]) % SQUFS_PQC_Q);
        }
    }
}

/* Z = X^T (m x n) times Y (m x p), mod Q. */
void mat_mul_t(const uint16_t* X, const uint16_t* Y, uint16_t* Z,
               uint32_t n, uint32_t m, uint32_t p) {
    for (uint32_t i = 0; i < n; ++i) {
        for (uint32_t j = 0; j < p; ++j) {
            uint32_t acc = 0;
            for (uint32_t k = 0; k < m; ++k)
                acc = (acc + static_cast<uint32_t>(X[k * n + i]) * Y[k * p + j]) % SQUFS_PQC_Q;
            Z[i * p + j] = static_cast<uint16_t>(acc);
        }
    }
}

void pack_matrix(const uint16_t* M, uint8_t* out, size_t count) {
    for (size_t i = 0; i < count; ++i) put_le16(out + 2 * i, M[i]);
}
void unpack_matrix(const uint8_t* in, uint16_t* M, size_t count) {
    for (size_t i = 0; i < count; ++i) M[i] = static_cast<uint16_t>(get_le16(in + 2 * i) % SQUFS_PQC_Q);
}

void mu_bytes_from_bits(const uint8_t bits[SQUFS_PQC_NB * SQUFS_PQC_NB], uint8_t out[8]) {
    for (size_t i = 0; i < 8; ++i) {
        uint8_t b = 0;
        for (size_t k = 0; k < 8; ++k) b |= static_cast<uint8_t>(bits[i * 8 + k] << (7 - k));
        out[i] = b;
    }
}

void ss_from_mu(const uint8_t mu_bytes[8], uint8_t ss[32]) {
    uint8_t in[16] = {'S', 'Q', 'K', 'E', 'M', '-', 's', 's'};
    std::memcpy(in + 8, mu_bytes, 8);
    streebog256(in, sizeof(in), ss);
}

int sqkem_keygen_impl(const uint8_t seed[32], uint8_t* pk, uint8_t* sk) {
    uint8_t seedA[32], seedS[32], seedE[32];
    xof(seed, 0x01, 0, seedA);
    xof(seed, 0x02, 0, seedS);
    xof(seed, 0x03, 0, seedE);

    uint16_t A[SQUFS_PQC_N * SQUFS_PQC_N];
    mat_a(seedA, A);

    uint16_t S[SQUFS_PQC_N * SQUFS_PQC_NB];
    uint16_t E[SQUFS_PQC_N * SQUFS_PQC_NB];
    sample_noise(seedS, 0x10, S, SQUFS_PQC_N * SQUFS_PQC_NB);
    sample_noise(seedE, 0x11, E, SQUFS_PQC_N * SQUFS_PQC_NB);

    uint16_t B[SQUFS_PQC_N * SQUFS_PQC_NB];
    mat_mul(A, S, B, SQUFS_PQC_N, SQUFS_PQC_N, SQUFS_PQC_NB);
    for (size_t i = 0; i < SQUFS_PQC_N * SQUFS_PQC_NB; ++i)
        B[i] = static_cast<uint16_t>((B[i] + E[i]) % SQUFS_PQC_Q);

    std::memcpy(pk, seedA, 32);
    pack_matrix(B, pk + 32, SQUFS_PQC_N * SQUFS_PQC_NB);
    pack_matrix(S, sk, SQUFS_PQC_N * SQUFS_PQC_NB);
    return 0;
}

int sqkem_encaps_impl(const uint8_t* pk, const uint8_t seed[32], uint8_t* ct, uint8_t ss[32]) {
    uint8_t seedA[32];
    std::memcpy(seedA, pk, 32);
    uint16_t B[SQUFS_PQC_N * SQUFS_PQC_NB];
    unpack_matrix(pk + 32, B, SQUFS_PQC_N * SQUFS_PQC_NB);

    uint16_t A[SQUFS_PQC_N * SQUFS_PQC_N];
    mat_a(seedA, A);

    uint16_t Sp[SQUFS_PQC_N * SQUFS_PQC_NB];
    uint16_t E1[SQUFS_PQC_N * SQUFS_PQC_NB];
    uint16_t E2[SQUFS_PQC_NB * SQUFS_PQC_NB];
    sample_noise(seed, 0x10, Sp, SQUFS_PQC_N * SQUFS_PQC_NB);
    sample_noise(seed, 0x11, E1, SQUFS_PQC_N * SQUFS_PQC_NB);
    sample_noise(seed, 0x12, E2, SQUFS_PQC_NB * SQUFS_PQC_NB);

    uint16_t At[SQUFS_PQC_N * SQUFS_PQC_N];
    for (uint32_t i = 0; i < SQUFS_PQC_N; ++i)
        for (uint32_t j = 0; j < SQUFS_PQC_N; ++j)
            At[i * SQUFS_PQC_N + j] = A[j * SQUFS_PQC_N + i];

    uint16_t C1[SQUFS_PQC_N * SQUFS_PQC_NB];
    mat_mul(At, Sp, C1, SQUFS_PQC_N, SQUFS_PQC_N, SQUFS_PQC_NB);
    for (size_t i = 0; i < SQUFS_PQC_N * SQUFS_PQC_NB; ++i)
        C1[i] = static_cast<uint16_t>((C1[i] + E1[i]) % SQUFS_PQC_Q);

    uint16_t Bt[SQUFS_PQC_NB * SQUFS_PQC_N];
    for (uint32_t i = 0; i < SQUFS_PQC_N; ++i)
        for (uint32_t j = 0; j < SQUFS_PQC_NB; ++j)
            Bt[j * SQUFS_PQC_N + i] = B[i * SQUFS_PQC_NB + j];

    uint16_t C2[SQUFS_PQC_NB * SQUFS_PQC_NB];
    mat_mul(Bt, Sp, C2, SQUFS_PQC_NB, SQUFS_PQC_N, SQUFS_PQC_NB);
    uint8_t bits[SQUFS_PQC_NB * SQUFS_PQC_NB];
    {
        uint8_t blk[32];
        xof(seed, 0x13, 0, blk);
        for (size_t i = 0; i < SQUFS_PQC_NB * SQUFS_PQC_NB; ++i)
            bits[i] = static_cast<uint8_t>((blk[i / 8] >> (7 - i % 8)) & 1);
    }
    for (size_t i = 0; i < SQUFS_PQC_NB * SQUFS_PQC_NB; ++i) {
        uint32_t v = (C2[i] + E2[i]) % SQUFS_PQC_Q;
        if (bits[i]) v = (v + SQUFS_PQC_Q / 2) % SQUFS_PQC_Q;
        C2[i] = static_cast<uint16_t>(v);
    }

    pack_matrix(C1, ct, SQUFS_PQC_N * SQUFS_PQC_NB);
    pack_matrix(C2, ct + SQUFS_PQC_N * SQUFS_PQC_NB * 2, SQUFS_PQC_NB * SQUFS_PQC_NB);
    uint8_t mu_bytes[8];
    mu_bytes_from_bits(bits, mu_bytes);
    ss_from_mu(mu_bytes, ss);
    return 0;
}

int sqkem_decaps_impl(const uint8_t* sk, const uint8_t* ct, uint8_t ss[32]) {
    uint16_t S[SQUFS_PQC_N * SQUFS_PQC_NB];
    uint16_t C1[SQUFS_PQC_N * SQUFS_PQC_NB];
    uint16_t C2[SQUFS_PQC_NB * SQUFS_PQC_NB];
    unpack_matrix(sk, S, SQUFS_PQC_N * SQUFS_PQC_NB);
    unpack_matrix(ct, C1, SQUFS_PQC_N * SQUFS_PQC_NB);
    unpack_matrix(ct + SQUFS_PQC_N * SQUFS_PQC_NB * 2, C2, SQUFS_PQC_NB * SQUFS_PQC_NB);

    /* W = C2 - S^T C1: mat_mul_t reads S (N x NB) transposed */
    uint16_t W[SQUFS_PQC_NB * SQUFS_PQC_NB];
    mat_mul_t(S, C1, W, SQUFS_PQC_NB, SQUFS_PQC_N, SQUFS_PQC_NB);
    uint8_t bits[SQUFS_PQC_NB * SQUFS_PQC_NB];
    for (size_t i = 0; i < SQUFS_PQC_NB * SQUFS_PQC_NB; ++i) {
        const uint16_t w = static_cast<uint16_t>((C2[i] + SQUFS_PQC_Q - W[i]) % SQUFS_PQC_Q);
        bits[i] = (w >= SQUFS_PQC_Q / 4 && w < 3 * SQUFS_PQC_Q / 4) ? 1 : 0;
    }
    uint8_t mu_bytes[8];
    mu_bytes_from_bits(bits, mu_bytes);
    ss_from_mu(mu_bytes, ss);
    return 0;
}

} // namespace

int sqkem_keygen(const uint8_t seed[32], uint8_t pk[SQUFS_PQC_PK_BYTES], uint8_t sk[SQUFS_PQC_SK_BYTES]) {
    if (seed == nullptr || pk == nullptr || sk == nullptr)
        return -EINVAL;
    return sqkem_keygen_impl(seed, pk, sk);
}

int sqkem_encaps(const uint8_t pk[SQUFS_PQC_PK_BYTES], const uint8_t seed[32],
                 uint8_t ct[SQUFS_PQC_CT_BYTES], uint8_t ss[SQUFS_PQC_SS_BYTES]) {
    if (pk == nullptr || seed == nullptr || ct == nullptr || ss == nullptr)
        return -EINVAL;
    return sqkem_encaps_impl(pk, seed, ct, ss);
}

int sqkem_decaps(const uint8_t sk[SQUFS_PQC_SK_BYTES], const uint8_t ct[SQUFS_PQC_CT_BYTES],
                 uint8_t ss[SQUFS_PQC_SS_BYTES]) {
    if (sk == nullptr || ct == nullptr || ss == nullptr)
        return -EINVAL;
    return sqkem_decaps_impl(sk, ct, ss);
}

namespace {

const PqcKem kSqkemVtable = {
    "SQKEM-ref", SQUFS_PQC_PK_BYTES, SQUFS_PQC_SK_BYTES, SQUFS_PQC_CT_BYTES, SQUFS_PQC_SS_BYTES,
    &sqkem_keygen, &sqkem_encaps, &sqkem_decaps,
};

const PqcKem* g_kem_override = nullptr;

/* Keystream block for the transport cipher. */
void ks_block(const uint8_t enc_key[32], uint64_t seq, uint32_t chunk, uint8_t out[32]) {
    uint8_t in[48];
    std::memcpy(in, enc_key, 32);
    std::memcpy(in + 32, "PQCS", 4);
    put_le64(in + 36, seq);
    put_le32(in + 44, chunk);
    streebog256(in, sizeof(in), out);
}

int frame_write(int fd, uint8_t type, const uint8_t* payload, uint16_t len, int tmo_ms) {
    uint8_t hdr[8];
    put_le32(hdr, SQUFS_PQC_PROTO_MAGIC);
    hdr[4] = type;
    hdr[5] = SQUFS_PQC_SCHEMA;
    put_le16(hdr + 6, len);
    if (write_full_to(fd, hdr, sizeof(hdr), tmo_ms) != 0)
        return -1;
    if (len > 0 && write_full_to(fd, payload, len, tmo_ms) != 0)
        return -1;
    return 0;
}

int frame_read(int fd, uint8_t& type, std::vector<uint8_t>& payload, int tmo_ms, uint16_t max_len = 4096) {
    uint8_t hdr[8];
    if (read_full_to(fd, hdr, sizeof(hdr), tmo_ms) != 0)
        return -1;
    if (get_le32(hdr) != SQUFS_PQC_PROTO_MAGIC)
        return -EPROTOTYPE;
    if (hdr[5] != SQUFS_PQC_SCHEMA)
        return -EOPNOTSUPP;
    const uint16_t len = get_le16(hdr + 6);
    if (len > max_len)
        return -EMSGSIZE;
    type = hdr[4];
    payload.assign(len, 0);
    if (len > 0 && read_full_to(fd, payload.data(), len, tmo_ms) != 0)
        return -1;
    return 0;
}

void transcript_core(const uint8_t* hello, size_t hello_len,
                     const uint8_t* challenge, size_t challenge_len,
                     const uint8_t* ct, size_t ct_len, uint8_t out[32]) {
    /* S256 over a streamed concatenation without a scratch buffer */
    gcry_md_hd_t hd;
    gcry_md_open(&hd, GCRY_MD_STRIBOG256, 0);
    gcry_md_write(hd, hello, hello_len);
    gcry_md_write(hd, challenge, challenge_len);
    gcry_md_write(hd, ct, ct_len);
    uint8_t* d = gcry_md_read(hd, GCRY_MD_STRIBOG256);
    for (size_t i = 0; i < 32; ++i) out[i] = d[31 - i]; /* SQUFS on-disk order */
    gcry_md_close(hd);
}

void mac_compute(const uint8_t mac_key[32], const char* label, size_t label_len,
                 const uint8_t** parts, const size_t* lens, size_t nparts,
                 uint8_t out[32]) {
    gcry_md_hd_t hd;
    gcry_md_open(&hd, GCRY_MD_STRIBOG256, 0);
    gcry_md_write(hd, mac_key, 32);
    gcry_md_write(hd, label, label_len);
    for (size_t i = 0; i < nparts; ++i) gcry_md_write(hd, parts[i], lens[i]);
    uint8_t* d = gcry_md_read(hd, GCRY_MD_STRIBOG256);
    for (size_t i = 0; i < 32; ++i) out[i] = d[31 - i];
    gcry_md_close(hd);
}

} // namespace

const PqcKem* pqc_kem_default() { return &kSqkemVtable; }
const PqcKem* pqc_kem_active() { return g_kem_override != nullptr ? g_kem_override : &kSqkemVtable; }
void pqc_kem_set(const PqcKem* k) { g_kem_override = k; }

int pqc_beacon_initiator(int fd, uint32_t i_id, const uint8_t nonce_i[SQUFS_PQC_NONCE_BYTES],
                         PqcSession& out, int tmo_ms, std::string& err) {
    const PqcKem* kem = pqc_kem_active();
    uint8_t hello[8 + 4 + 32];
    {
        uint8_t payload[36];
        put_le32(payload, i_id);
        std::memcpy(payload + 4, nonce_i, 32);
        if (frame_write(fd, 1, payload, sizeof(payload), tmo_ms) != 0) {
            err = "beacon: HELLO write failed";
            return -1;
        }
        /* keep the exact bytes for the MAC transcripts */
        put_le32(hello, SQUFS_PQC_PROTO_MAGIC);
        hello[4] = 1;
        hello[5] = SQUFS_PQC_SCHEMA;
        put_le16(hello + 6, sizeof(payload));
        std::memcpy(hello + 8, payload, sizeof(payload));
    }

    uint8_t type = 0;
    std::vector<uint8_t> payload;
    if (frame_read(fd, type, payload, tmo_ms, 8 + 4 + 32 + kem->pk_bytes) != 0 || type != 2 ||
        payload.size() != 4 + 32 + kem->pk_bytes) {
        err = "beacon: CHALLENGE read failed";
        return -1;
    }
    const uint32_t r_id = get_le32(payload.data());
    const uint8_t* nonce_r = payload.data() + 4;
    const uint8_t* pk = payload.data() + 36;
    std::vector<uint8_t> challenge(payload.size() + 8);
    put_le32(challenge.data(), SQUFS_PQC_PROTO_MAGIC);
    challenge[4] = 2;
    challenge[5] = SQUFS_PQC_SCHEMA;
    put_le16(challenge.data() + 6, static_cast<uint16_t>(payload.size()));
    std::memcpy(challenge.data() + 8, payload.data(), payload.size());

    /* deterministic session randomness: enc_seed from the nonces */
    uint8_t enc_seed[32], ss[kem->ss_bytes];
    {
        uint8_t in2[67];
        std::memcpy(in2, nonce_i, 32);
        std::memcpy(in2 + 32, nonce_r, 32);
        std::memcpy(in2 + 64, "ENC", 3);
        streebog256(in2, 67, enc_seed);
    }
    std::vector<uint8_t> ct(kem->ct_bytes);
    if (kem->encaps(pk, enc_seed, ct.data(), ss) != 0) {
        err = "beacon: encaps failed";
        return -EBADMSG;
    }

    uint8_t tcore[32];
    transcript_core(hello, sizeof(hello), challenge.data(), challenge.size(),
                    ct.data(), ct.size(), tcore);
    uint8_t kdf[64];
    {
        uint8_t in[32 + 32];
        std::memcpy(in, ss, 32);
        std::memcpy(in + 32, tcore, 32);
        streebog512(in, sizeof(in), kdf); /* SQUFS order already reversed inside wrapper */
    }
    uint8_t mac_i[32];
    {
        const uint8_t* parts[] = {hello, challenge.data(), ct.data()};
        const size_t lens[] = {sizeof(hello), challenge.size(), ct.size()};
        mac_compute(kdf + 32, "PQBC-MAC-I", 10, parts, lens, 3, mac_i);
    }
    {
        std::vector<uint8_t> resp(8 + ct.size() + 32);
        put_le32(resp.data(), SQUFS_PQC_PROTO_MAGIC);
        resp[4] = 3;
        resp[5] = SQUFS_PQC_SCHEMA;
        put_le16(resp.data() + 6, static_cast<uint16_t>(ct.size() + 32));
        std::memcpy(resp.data() + 8, ct.data(), ct.size());
        std::memcpy(resp.data() + 8 + ct.size(), mac_i, 32);
        if (write_full_to(fd, resp.data(), resp.size(), tmo_ms) != 0) {
            err = "beacon: RESPONSE write failed";
            return -1;
        }
        if (frame_read(fd, type, payload, tmo_ms, 32) != 0 || type != 4 || payload.size() != 32) {
            err = "beacon: ACCEPT read failed";
            return -1;
        }
        uint8_t mac_r[32];
        const uint8_t* parts[] = {hello, challenge.data(), ct.data(), mac_i};
        const size_t lens[] = {sizeof(hello), challenge.size(), ct.size(), 32};
        mac_compute(kdf + 32, "PQBC-MAC-R", 10, parts, lens, 4, mac_r);
        if (std::memcmp(mac_r, payload.data(), 32) != 0) {
            err = "beacon: ACCEPT mac mismatch";
            return -EBADMSG;
        }
        /* transcript = S256(HELLO || CHALLENGE || RESPONSE || ACCEPT), full frames */
        uint8_t accept_frame[40];
        put_le32(accept_frame, SQUFS_PQC_PROTO_MAGIC);
        accept_frame[4] = 4;
        accept_frame[5] = SQUFS_PQC_SCHEMA;
        put_le16(accept_frame + 6, 32);
        std::memcpy(accept_frame + 8, payload.data(), 32);
        uint8_t th[32];
        gcry_md_hd_t hd;
        gcry_md_open(&hd, GCRY_MD_STRIBOG256, 0);
        gcry_md_write(hd, hello, sizeof(hello));
        gcry_md_write(hd, challenge.data(), challenge.size());
        gcry_md_write(hd, resp.data(), resp.size());
        gcry_md_write(hd, accept_frame, sizeof(accept_frame));
        uint8_t* d = gcry_md_read(hd, GCRY_MD_STRIBOG256);
        for (size_t i = 0; i < 32; ++i) th[i] = d[31 - i];
        gcry_md_close(hd);
        out.local_id = i_id;
        out.remote_id = r_id;
        std::memcpy(out.enc_key, kdf, 32);
        std::memcpy(out.mac_key, kdf + 32, 32);
        std::memcpy(out.transcript, th, 32);
        out.send_seq = 0;
        out.recv_seq = 0;
    }
    return 0;
}

int pqc_beacon_responder(int fd, uint32_t r_id, const uint8_t nonce_r[SQUFS_PQC_NONCE_BYTES],
                         PqcSession& out, int tmo_ms, std::string& err) {
    const PqcKem* kem = pqc_kem_active();
    uint8_t type = 0;
    std::vector<uint8_t> payload;
    if (frame_read(fd, type, payload, tmo_ms, 4 + 32) != 0 || type != 1 || payload.size() != 36) {
        err = "beacon: HELLO read failed";
        return -1;
    }
    const uint32_t i_id = get_le32(payload.data());
    const uint8_t* nonce_i = payload.data() + 4;
    uint8_t hello[8 + 36];
    put_le32(hello, SQUFS_PQC_PROTO_MAGIC);
    hello[4] = 1;
    hello[5] = SQUFS_PQC_SCHEMA;
    put_le16(hello + 6, 36);
    std::memcpy(hello + 8, payload.data(), 36);

    uint8_t kem_seed[32], enc_seed[32];
    {
        uint8_t in[68];
        std::memcpy(in, nonce_i, 32);
        std::memcpy(in + 32, nonce_r, 32);
        put_le32(in + 64, r_id);
        streebog256(in, 68, kem_seed);
        uint8_t in2[67];
        std::memcpy(in2, nonce_i, 32);
        std::memcpy(in2 + 32, nonce_r, 32);
        std::memcpy(in2 + 64, "ENC", 3);
        streebog256(in2, 67, enc_seed);
    }
    std::vector<uint8_t> pk(kem->pk_bytes), sk(kem->sk_bytes);
    if (kem->keygen(kem_seed, pk.data(), sk.data()) != 0) {
        err = "beacon: keygen failed";
        return -EBADMSG;
    }
    std::vector<uint8_t> challenge(8 + 4 + 32 + kem->pk_bytes);
    put_le32(challenge.data(), SQUFS_PQC_PROTO_MAGIC);
    challenge[4] = 2;
    challenge[5] = SQUFS_PQC_SCHEMA;
    put_le16(challenge.data() + 6, static_cast<uint16_t>(4 + 32 + kem->pk_bytes));
    put_le32(challenge.data() + 8, r_id);
    std::memcpy(challenge.data() + 12, nonce_r, 32);
    std::memcpy(challenge.data() + 44, pk.data(), kem->pk_bytes);
    if (write_full_to(fd, challenge.data(), challenge.size(), tmo_ms) != 0) {
        err = "beacon: CHALLENGE write failed";
        return -1;
    }

    if (frame_read(fd, type, payload, tmo_ms, kem->ct_bytes + 32) != 0 || type != 3 ||
        payload.size() != kem->ct_bytes + 32) {
        err = "beacon: RESPONSE read failed";
        return -1;
    }
    const uint8_t* ct = payload.data();
    const uint8_t* mac_i = payload.data() + kem->ct_bytes;
    uint8_t ss[kem->ss_bytes];
    if (kem->decaps(sk.data(), ct, ss) != 0) {
        err = "beacon: decaps failed";
        return -EBADMSG;
    }
    uint8_t tcore[32];
    transcript_core(hello, sizeof(hello), challenge.data(), challenge.size(),
                    ct, kem->ct_bytes, tcore);
    uint8_t kdf[64];
    {
        uint8_t in[64];
        std::memcpy(in, ss, 32);
        std::memcpy(in + 32, tcore, 32);
        streebog512(in, sizeof(in), kdf);
    }
    uint8_t mac_i_expect[32];
    {
        const uint8_t* parts[] = {hello, challenge.data(), ct};
        const size_t lens[] = {sizeof(hello), challenge.size(), kem->ct_bytes};
        mac_compute(kdf + 32, "PQBC-MAC-I", 10, parts, lens, 3, mac_i_expect);
    }
    if (std::memcmp(mac_i_expect, mac_i, 32) != 0) {
        err = "beacon: RESPONSE mac mismatch (corrupted or foreign ciphertext)";
        return -EBADMSG;
    }
    uint8_t mac_r[32];
    {
        const uint8_t* parts[] = {hello, challenge.data(), ct, mac_i};
        const size_t lens[] = {sizeof(hello), challenge.size(), kem->ct_bytes, 32};
        mac_compute(kdf + 32, "PQBC-MAC-R", 10, parts, lens, 4, mac_r);
    }
    std::vector<uint8_t> accept(8 + 32);
    put_le32(accept.data(), SQUFS_PQC_PROTO_MAGIC);
    accept[4] = 4;
    accept[5] = SQUFS_PQC_SCHEMA;
    put_le16(accept.data() + 6, 32);
    std::memcpy(accept.data() + 8, mac_r, 32);
    if (write_full_to(fd, accept.data(), accept.size(), tmo_ms) != 0) {
        err = "beacon: ACCEPT write failed";
        return -1;
    }
    /* transcript = S256(HELLO || CHALLENGE || RESPONSE || ACCEPT), full frames;
     * the RESPONSE frame header is reconstructed (frame_read consumed it). */
    uint8_t resp_frame[8];
    put_le32(resp_frame, SQUFS_PQC_PROTO_MAGIC);
    resp_frame[4] = 3;
    resp_frame[5] = SQUFS_PQC_SCHEMA;
    put_le16(resp_frame + 6, static_cast<uint16_t>(kem->ct_bytes + 32));
    uint8_t th[32];
    gcry_md_hd_t hd;
    gcry_md_open(&hd, GCRY_MD_STRIBOG256, 0);
    gcry_md_write(hd, hello, sizeof(hello));
    gcry_md_write(hd, challenge.data(), challenge.size());
    gcry_md_write(hd, resp_frame, sizeof(resp_frame));
    gcry_md_write(hd, payload.data(), payload.size());
    gcry_md_write(hd, accept.data(), accept.size());
    uint8_t* d = gcry_md_read(hd, GCRY_MD_STRIBOG256);
    for (size_t i = 0; i < 32; ++i) th[i] = d[31 - i];
    gcry_md_close(hd);

    out.local_id = r_id;
    out.remote_id = i_id;
    std::memcpy(out.enc_key, kdf, 32);
    std::memcpy(out.mac_key, kdf + 32, 32);
    std::memcpy(out.transcript, th, 32);
    out.send_seq = 0;
    out.recv_seq = 0;
    return 0;
}

int pqc_transport_send_ex(PqcSession& s, int fd, const void* data, size_t len,
                          uint64_t seq, bool corrupt_mac, int tmo_ms) {
    if (data == nullptr && len > 0)
        return -EINVAL;
    if (len > 16 * 1024 * 1024)
        return -EMSGSIZE;
    const uint8_t* plain = static_cast<const uint8_t*>(data);
    std::vector<uint8_t> ct(len);
    for (size_t off = 0; off < len; off += 32) {
        uint8_t ks[32];
        ks_block(s.enc_key, seq, static_cast<uint32_t>(off / 32), ks);
        const size_t n = len - off < 32 ? len - off : 32;
        for (size_t k = 0; k < n; ++k) ct[off + k] = plain[off + k] ^ ks[k];
    }
    uint8_t mac[32];
    {
        gcry_md_hd_t hd;
        gcry_md_open(&hd, GCRY_MD_STRIBOG256, 0);
        gcry_md_write(hd, s.mac_key, 32);
        gcry_md_write(hd, "PQCF", 4);
        uint8_t seqb[8];
        put_le64(seqb, seq);
        gcry_md_write(hd, seqb, 8);
        if (len > 0) gcry_md_write(hd, ct.data(), len);
        uint8_t* d = gcry_md_read(hd, GCRY_MD_STRIBOG256);
        for (size_t i = 0; i < 32; ++i) mac[i] = d[31 - i];
        gcry_md_close(hd);
    }
    if (corrupt_mac)
        mac[0] ^= 1;
    uint8_t hdr[12];
    put_le32(hdr, static_cast<uint32_t>(len));
    put_le64(hdr + 4, seq);
    if (write_full_to(fd, hdr, sizeof(hdr), tmo_ms) != 0)
        return -1;
    if (len > 0 && write_full_to(fd, ct.data(), len, tmo_ms) != 0)
        return -1;
    if (write_full_to(fd, mac, 32, tmo_ms) != 0)
        return -1;
    if (!corrupt_mac && seq > s.send_seq)
        s.send_seq = seq;
    return 0;
}

int pqc_transport_send(PqcSession& s, int fd, const void* data, size_t len, int tmo_ms) {
    return pqc_transport_send_ex(s, fd, data, len, s.send_seq + 1, false, tmo_ms);
}

int pqc_transport_recv(PqcSession& s, int fd, void* buf, size_t cap, size_t& out_len, int tmo_ms) {
    out_len = 0;
    if (buf == nullptr || cap == 0)
        return -EINVAL;
    uint8_t hdr[12];
    if (read_full_to(fd, hdr, sizeof(hdr), tmo_ms) != 0)
        return -1;
    const uint32_t len = get_le32(hdr);
    const uint64_t seq = get_le64(hdr + 4);
    if (len > cap || len > 16 * 1024 * 1024)
        return -EMSGSIZE;
    std::vector<uint8_t> ct(len);
    if (len > 0 && read_full_to(fd, ct.data(), len, tmo_ms) != 0)
        return -1;
    uint8_t mac[32];
    if (read_full_to(fd, mac, 32, tmo_ms) != 0)
        return -1;
    uint8_t mac_expect[32];
    {
        gcry_md_hd_t hd;
        gcry_md_open(&hd, GCRY_MD_STRIBOG256, 0);
        gcry_md_write(hd, s.mac_key, 32);
        gcry_md_write(hd, "PQCF", 4);
        uint8_t seqb[8];
        put_le64(seqb, seq);
        gcry_md_write(hd, seqb, 8);
        if (len > 0) gcry_md_write(hd, ct.data(), len);
        uint8_t* d = gcry_md_read(hd, GCRY_MD_STRIBOG256);
        for (size_t i = 0; i < 32; ++i) mac_expect[i] = d[31 - i];
        gcry_md_close(hd);
    }
    if (std::memcmp(mac_expect, mac, 32) != 0)
        return -EBADMSG; /* tampered frame */
    if (seq <= s.recv_seq)
        return -EBADMSG; /* duplicate / replayed frame */
    uint8_t* out = static_cast<uint8_t*>(buf);
    for (size_t off = 0; off < len; off += 32) {
        uint8_t ks[32];
        ks_block(s.enc_key, seq, static_cast<uint32_t>(off / 32), ks);
        const size_t n = len - off < 32 ? len - off : 32;
        for (size_t k = 0; k < n; ++k) out[off + k] = ct[off + k] ^ ks[k];
    }
    s.recv_seq = seq;
    out_len = len;
    return 0;
}

} // namespace squfs
