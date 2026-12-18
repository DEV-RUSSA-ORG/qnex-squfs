#!/usr/bin/env python3
# Independent reference for SQUFS PQC layer (ADR-120): SQKEM LWE KEM,
# PQBC beacon handshake, replication transport frame.
# Streebog via libgcrypt (GCRY_MD_STRIBOG256=308, STRIBOG512=309), output
# byte-reversed to match squfs::streebog256/512 (ADR-115 on-disk order).
import ctypes, struct, json

lib = ctypes.CDLL("libgcrypt.so.20")
lib.gcry_check_version(None)
lib.gcry_md_hash_buffer.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]

def _ghash(algo: int, data: bytes) -> bytes:
    out = ctypes.create_string_buffer(64)
    buf = ctypes.create_string_buffer(data, len(data))
    lib.gcry_md_hash_buffer(algo, out, buf, len(data))
    return out.raw

# GCRY_MD_STRIBOG256 = 309, GCRY_MD_STRIBOG512 = 310 (libgcrypt 1.10 gcrypt.h)
def s256(d: bytes) -> bytes: return _ghash(309, d)[:32][::-1]
def s512(d: bytes) -> bytes: return _ghash(310, d)[:64][::-1]

_m1 = b"012345678901234567890123456789012345678901234567890123456789012"
assert s256(_m1).hex() == "00557be5e584fd52a449b16b0251d05d27f94ab76cbaa6da890b59d8ef1e159d", "streebog256 self-check failed"
assert s512(_m1).hex() == "486f64c1917879417fef082b3381a4e211c324f074654c38823a7b76f830ad00fa1fbae42b1285c0352f227524bc9ab16254288dd6863dccd5b9f54a1ad0541b", "streebog512 self-check failed"

Q, N, NB = 32768, 64, 8
PK_BYTES = 32 + N * NB * 2      # 1056
SK_BYTES = N * NB * 2           # 1024
CT_BYTES = N * NB * 2 + NB * NB * 2  # 1152
SS_BYTES = 32

def xof(seed32: bytes, ctx: int, counter: int) -> bytes:
    return s256(seed32 + bytes([ctx & 0xff]) + struct.pack("<I", counter))

def mat_a(seedA: bytes):
    return [[struct.unpack("<H", xof(seedA, 0x41, i * N + j)[:2])[0] % Q
             for j in range(N)] for i in range(N)]

def sample_noise(seed32: bytes, ctx: int, count: int):
    out, ctr = [], 0
    while len(out) < count:
        for b in xof(seed32, ctx, ctr):
            out.append((bin(b).count("1") - 4) % Q)
            if len(out) == count: break
        ctr += 1
    return out

def reshape(flat, rows, cols):
    return [flat[r * cols:(r + 1) * cols] for r in range(rows)]

def matmul(X, Y):
    n, m, p = len(X), len(Y), len(Y[0])
    Z = [[0] * p for _ in range(n)]
    for i in range(n):
        for k in range(m):
            v = X[i][k]
            if not v: continue
            for j in range(p):
                Z[i][j] = (Z[i][j] + v * Y[k][j]) % Q
    return Z

def transpose(X): return [list(r) for r in zip(*X)]

def padd(X, Y):
    return [[(X[i][j] + Y[i][j]) % Q for j in range(len(X[0]))] for i in range(len(X))]

def psub(X, Y):
    return [[(X[i][j] - Y[i][j]) % Q for j in range(len(X[0]))] for i in range(len(X))]

def pack(M):
    return b"".join(struct.pack("<H", v & 0xffff) for row in M for v in row)

def unpack(b, rows, cols):
    flat = list(struct.unpack("<%dH" % (rows * cols), b[:rows * cols * 2]))
    return reshape(flat, rows, cols)

def keygen(seed: bytes):
    seedA = xof(seed, 0x01, 0)[:32]
    S = reshape(sample_noise(xof(seed, 0x02, 0)[:32], 0x10, N * NB), N, NB)
    E = reshape(sample_noise(xof(seed, 0x03, 0)[:32], 0x11, N * NB), N, NB)
    B = padd(matmul(mat_a(seedA), S), E)
    return seedA + pack(B), pack(S)

def encaps(pk: bytes, eseed: bytes):
    seedA, B = pk[:32], unpack(pk[32:], N, NB)
    Sp = reshape(sample_noise(eseed, 0x10, N * NB), N, NB)
    E1 = reshape(sample_noise(eseed, 0x11, N * NB), N, NB)
    E2 = reshape(sample_noise(eseed, 0x12, NB * NB), NB, NB)
    C1 = padd(matmul(transpose(mat_a(seedA)), Sp), E1)
    bits = [(xof(eseed, 0x13, 0)[i // 8] >> (7 - i % 8)) & 1 for i in range(NB * NB)]
    MU = reshape([b * (Q // 2) for b in bits], NB, NB)
    C2 = padd(padd(matmul(transpose(B), Sp), E2), MU)
    mu_bytes = bytes(sum(bits[i * 8 + k] << (7 - k) for k in range(8)) for i in range(8))
    return pack(C1) + pack(C2), s256(b"SQKEM-ss" + mu_bytes)

def decaps(sk: bytes, ct: bytes):
    S = unpack(sk, N, NB)
    C1 = unpack(ct[:N * NB * 2], N, NB)
    C2 = unpack(ct[N * NB * 2:CT_BYTES], NB, NB)
    W = psub(C2, matmul(transpose(S), C1))
    bits = [1 if Q // 4 <= W[i][j] < 3 * Q // 4 else 0 for i in range(NB) for j in range(NB)]
    mu_bytes = bytes(sum(bits[i * 8 + k] << (7 - k) for k in range(8)) for i in range(8))
    return s256(b"SQKEM-ss" + mu_bytes)

def frame(msg_type: int, payload: bytes) -> bytes:
    return b"PQBC" + bytes([msg_type, 1]) + struct.pack("<H", len(payload)) + payload

def beacon(i_id, r_id, nonce_i, nonce_r):
    kem_seed = s256(nonce_i + nonce_r + struct.pack("<I", r_id))[:32]
    enc_seed = s256(nonce_i + nonce_r + b"ENC")[:32]
    pk, sk = keygen(kem_seed)
    ct, ss = encaps(pk, enc_seed)
    hello = frame(1, struct.pack("<I", i_id) + nonce_i)
    challenge = frame(2, struct.pack("<I", r_id) + nonce_r + pk)
    mac_i = s256(b"PQBC-MAC-I-placeholder")  # placeholder, replaced below
    # mac_i over transcript so far with mac_key (needs kdf, which needs full transcript) —
    # break the cycle: kdf uses transcript WITHOUT macs, macs use kdf.
    transcript_core = hello + challenge + ct
    kdf = s512(ss + s256(transcript_core))
    enc_key, mac_key = kdf[:32], kdf[32:64]
    mac_i = s256(mac_key + b"PQBC-MAC-I" + hello + challenge + ct)
    mac_r = s256(mac_key + b"PQBC-MAC-R" + hello + challenge + ct + mac_i)
    response = frame(3, ct + mac_i)
    accept = frame(4, mac_r)
    transcript = hello + challenge + response + accept
    return dict(pk=pk, sk=sk, ct=ct, ss=ss, enc_key=enc_key, mac_key=mac_key,
                mac_i=mac_i, mac_r=mac_r, transcript=transcript,
                transcript_core_hash=s256(transcript_core))

def transport(enc_key, mac_key, seq, payload):
    ks = b"".join(s256(enc_key + b"PQCS" + struct.pack("<Q", seq) + struct.pack("<I", c))
                  for c in range((len(payload) + 31) // 32))
    ct = bytes(payload[i] ^ ks[i] for i in range(len(payload)))
    mac = s256(mac_key + b"PQCF" + struct.pack("<Q", seq) + ct)
    return ct, mac

def hexd(b): return b.hex()

# ---- compute golden vectors ----
seed_kg = bytes([0x42] * 32)
seed_enc = bytes([0x43] * 32)
pk, sk = keygen(seed_kg)
ct, ss = encaps(pk, seed_enc)
ss_dec = decaps(sk, ct)
assert ss_dec == ss, "KEM self-test failed"
ct_bad = bytearray(ct); ct_bad[0] ^= 1
ss_bad = decaps(sk, bytes(ct_bad))
flip0_changes = ss_bad != ss
# Small single-byte flips are absorbed by the rounding decoder (error band
# +-q/4); find the first single-byte tamper that actually flips a message bit.
tamper_pos, tamper_mask, ss_tamper = None, None, None
for pos in range(len(ct)):
    for mask in (0x01, 0x40, 0x80):
        t = bytearray(ct); t[pos] ^= mask
        s_t = decaps(sk, bytes(t))
        if s_t != ss:
            tamper_pos, tamper_mask, ss_tamper = pos, mask, s_t
            break
    if tamper_pos is not None:
        break
assert tamper_pos is not None, "no effective tamper found"

nonce_i = bytes(range(32))
nonce_r = bytes(range(0x20, 0x40))
bc = beacon(1, 2, nonce_i, nonce_r)
payload = bytes((i * 7 + 0x3c) & 0xff for i in range(64))
tct, tmac = transport(bc["enc_key"], bc["mac_key"], 1, payload)

out = {
    "kem": {
        "name": "SQKEM-ref", "struct": "LWE: B=A*S+E; ct=(A^T S'+E1, B^T S'+E2+mu*q/2)",
        "n": N, "nbar": NB, "q": Q, "noise": "binomial8 centered [-4,4]",
        "pk_bytes": PK_BYTES, "sk_bytes": SK_BYTES, "ct_bytes": CT_BYTES, "ss_bytes": SS_BYTES,
        "seed_keygen_hex": hexd(seed_kg), "seed_encaps_hex": hexd(seed_enc),
        "pk_streebog256": hexd(s256(pk)), "sk_streebog256": hexd(s256(sk)),
        "ct_streebog256": hexd(s256(ct)), "ss_hex": hexd(ss),
        "ct_flip0_decaps_ss_streebog256": hexd(s256(ss_bad)),
        "ct_flip0_changes_ss": flip0_changes,
        "ct_tamper": "first single-byte flip that flips a decoded bit",
        "ct_tamper_pos": str(tamper_pos),
        "ct_tamper_mask": "0x%02x" % tamper_mask,
        "ct_tamper_decaps_ss_streebog256": hexd(s256(ss_tamper)),
        "expect_decaps_mismatch": True,
    },
    "beacon": {
        "proto": "PQBC", "schema": 1, "i_id": 1, "r_id": 2,
        "nonce_i_hex": hexd(nonce_i), "nonce_r_hex": hexd(nonce_r),
        "kem_seed_def": "streebog256(nonce_i || nonce_r || le32(r_id))",
        "enc_seed_def": "streebog256(nonce_i || nonce_r || 'ENC')",
        "pk_streebog256": hexd(s256(bc["pk"])),
        "ct_streebog256": hexd(s256(bc["ct"])),
        "transcript_core_def": "streebog256(HELLO || CHALLENGE || ct)",
        "kdf_def": "streebog512(ss || transcript_core) -> enc_key[0:32], mac_key[32:64]",
        "mac_i_def": "streebog256(mac_key || 'PQBC-MAC-I' || HELLO || CHALLENGE || ct)",
        "mac_r_def": "streebog256(mac_key || 'PQBC-MAC-R' || HELLO || CHALLENGE || ct || mac_i)",
        "transcript_streebog256": hexd(s256(bc["transcript"])),
        "enc_key_hex": hexd(bc["enc_key"]), "mac_key_hex": hexd(bc["mac_key"]),
        "mac_i_hex": hexd(bc["mac_i"]), "mac_r_hex": hexd(bc["mac_r"]),
    },
    "transport": {
        "frame": "le32(len) le64(seq) ciphertext mac",
        "ks_def": "streebog256(enc_key || 'PQCS' || le64(seq) || le32(chunk)) per 32B",
        "mac_def": "streebog256(mac_key || 'PQCF' || le64(seq) || ciphertext)",
        "seq": 1, "payload_len": 64,
        "payload_def": "wbuf[i]=(i*7+0x3c)&0xff (canonical qtafs probe page)",
        "ciphertext_streebog256": hexd(s256(tct)),
        "mac_streebog256": hexd(tmac),
        "expect_tamper_reject": True,
    },
}
print(json.dumps(out, indent=2))
