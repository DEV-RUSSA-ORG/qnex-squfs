// SPDX-License-Identifier: GPL-3.0
// SQUFS PQC layer (ADR-120, ЭТАП 4): post-quantum session establishment
// (PQBC beacon) and the replication-stream transport wrapper.
//
// KEM: SQKEM — an honest LWE KEM in the FrodoKEM structure (B = A*S + E,
// ct = (A^T S' + E1, B^T S' + E2 + mu*q/2), decode by rounding), reduced
// parameters (n=64, nbar=8, q=32768, binomial8 noise in [-4,4]) as a
// deterministic reference implementation. The container libgcrypt (1.10)
// provides no ML-KEM; the backend is replaceable through the PqcKem vtable
// (production swap: liboqs ML-KEM without touching call sites). All randomness
// enters through explicit 32-byte seeds, so handshake vectors are golden in
// tests/diff/qtafs-golden.json (section "pqc").
//
// Beacon PQBC (schema 1): HELLO / CHALLENGE(pk) / RESPONSE(ct, mac_i) /
// ACCEPT(mac_r); KEM keys are derived deterministically from the nonces
// (kem_seed = S256(nonce_i || nonce_r || le32(r_id))), session keys from
// kdf = S512(ss || S256(HELLO||CHALLENGE||ct)).
//
// Transport: frames le32(len) le64(seq) ciphertext mac32; Streebog-CTR
// keystream per 32-byte chunk, MAC over (seq || ciphertext); the receiver
// accepts strictly increasing seq (duplicate/replay rejection).
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>

namespace squfs {

/* ---- replaceable KEM backend ---- */

struct PqcKem {
    const char* name;
    size_t pk_bytes;
    size_t sk_bytes;
    size_t ct_bytes;
    size_t ss_bytes;
    int (*keygen)(const uint8_t seed[32], uint8_t* pk, uint8_t* sk);
    int (*encaps)(const uint8_t* pk, const uint8_t seed[32], uint8_t* ct, uint8_t ss[32]);
    int (*decaps)(const uint8_t* sk, const uint8_t* ct, uint8_t ss[32]);
};

const PqcKem* pqc_kem_default(); /* "SQKEM-ref" */
const PqcKem* pqc_kem_active();
void pqc_kem_set(const PqcKem* k); /* nullptr restores the default */

/* ---- SQKEM reference core (deterministic; golden-vector backed) ---- */

constexpr uint32_t SQUFS_PQC_N = 64;        /* LWE dimension */
constexpr uint32_t SQUFS_PQC_NB = 8;        /* message matrix dimension */
constexpr uint32_t SQUFS_PQC_Q = 32768;     /* 2^15 */
constexpr size_t SQUFS_PQC_PK_BYTES = 32 + SQUFS_PQC_N * SQUFS_PQC_NB * 2;      /* 1056 */
constexpr size_t SQUFS_PQC_SK_BYTES = SQUFS_PQC_N * SQUFS_PQC_NB * 2;           /* 1024 */
constexpr size_t SQUFS_PQC_CT_BYTES = SQUFS_PQC_N * SQUFS_PQC_NB * 2 +
                                      SQUFS_PQC_NB * SQUFS_PQC_NB * 2;        /* 1152 */
constexpr size_t SQUFS_PQC_SS_BYTES = 32;

int sqkem_keygen(const uint8_t seed[32], uint8_t pk[SQUFS_PQC_PK_BYTES], uint8_t sk[SQUFS_PQC_SK_BYTES]);
int sqkem_encaps(const uint8_t pk[SQUFS_PQC_PK_BYTES], const uint8_t seed[32],
                 uint8_t ct[SQUFS_PQC_CT_BYTES], uint8_t ss[SQUFS_PQC_SS_BYTES]);
int sqkem_decaps(const uint8_t sk[SQUFS_PQC_SK_BYTES], const uint8_t ct[SQUFS_PQC_CT_BYTES],
                 uint8_t ss[SQUFS_PQC_SS_BYTES]);

/* ---- PQBC beacon over a connected stream fd ---- */

constexpr uint32_t SQUFS_PQC_PROTO_MAGIC = 0x43425150u; /* "PQBC" */
constexpr uint8_t  SQUFS_PQC_SCHEMA = 1;
constexpr size_t   SQUFS_PQC_NONCE_BYTES = 32;

struct PqcSession {
    uint32_t local_id = 0;
    uint32_t remote_id = 0;
    uint8_t enc_key[32] = {};
    uint8_t mac_key[32] = {};
    uint8_t transcript[32] = {}; /* S256 over the four beacon messages */
    uint64_t send_seq = 0;       /* frames sent by the local side */
    uint64_t recv_seq = 0;       /* highest frame seq accepted from the peer */
};

/* Initiator side: sends HELLO with nonce_i, completes the 4-message run.
 * Both nonces are caller-provided: production passes fresh randomness, tests
 * and golden vectors pass fixed values. */
int pqc_beacon_initiator(int fd, uint32_t i_id, const uint8_t nonce_i[SQUFS_PQC_NONCE_BYTES],
                         PqcSession& out, int tmo_ms, std::string& err);

/* Responder side: answers HELLO with CHALLENGE carrying a freshly derived
 * KEM keypair, verifies mac_i, seals the session with ACCEPT. */
int pqc_beacon_responder(int fd, uint32_t r_id, const uint8_t nonce_r[SQUFS_PQC_NONCE_BYTES],
                         PqcSession& out, int tmo_ms, std::string& err);

/* ---- replication-stream transport wrapper ---- */

/* 0 on success; -1 timeout/IO; -EBADMSG MAC or replay rejection. */
int pqc_transport_send(PqcSession& s, int fd, const void* data, size_t len, int tmo_ms);
int pqc_transport_recv(PqcSession& s, int fd, void* buf, size_t cap, size_t& out_len, int tmo_ms);

/* Test seam: like pqc_transport_send but with an explicit sequence number and
 * an optional one-bit corruption of the trailing MAC. Production paths never
 * set corrupt_mac; pqc_transport_send() calls this with the next seq. */
int pqc_transport_send_ex(PqcSession& s, int fd, const void* data, size_t len,
                          uint64_t seq, bool corrupt_mac, int tmo_ms);

} // namespace squfs
