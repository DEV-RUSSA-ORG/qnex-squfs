# ADR-120 — Stage 4 fault tolerance: 2N+1/fencing, NM+AB, PQC transport, both teleportations, split-brain

- **Date:** 2026-12-18 · **Status:** ACCEPTED
- **Normative base:** canon E.2.2 (both teleportation mechanics), canon A.1/A.3 (geometry, CAS), ADR-113 (CAS), ADR-114 (torus reference teleportation), ADR-117 (TSan contour)

## 1. Context
Stage 4 of the SQUFS autonomous development program: fault tolerance of the replication group. Base — integrated HEAD 3010727 (r2-r6). Zone: `src/`, `include/`, `tests/` (kmod untouched). Five subtasks in one wave: (a) 2N+1 membership/epochs/fencing; (b) NM+AB failure model; (c) PQC beacon + transport; (d) both teleportations E2E; (e) split-brain.

## 2. Decisions

### 2.1 squfs_rep — membership, epochs, fencing, heartbeats (a)
- **2N+1 membership** (`RepGroup`): exactly `2n+1` members, quorum `n+1`; join/leave with a monotonic membership epoch; validation (full roster, unique ids/addresses).
- **Epochs `{term, counter}`** (`EpochStore`): persistent 72-byte record (magic+version+epoch+Streebog-256), `fdatasync` before returning; monotonic across restarts; `adopt()` merges a foreign higher epoch, `-ESTALE` on regression, a corrupt record is refused (`-EBADMSG`) and never silently re-initialised.
- **Fencing** (`FenceDomain`): lease tokens over ranges. Whoever writes holds the lease of its epoch. `acquire`: grant when no/expired lease, extension of the same `(node, epoch)`, or **self-progression** (same node with a higher epoch preempts its own lease); `-EBUSY` — live foreign lease (fencing stands), `-ESTALE` — epoch below the range watermark. `check`: `0` / `-EPERM` (expired/foreign/no lease) / `-EINVAL`. The fenced-epoch watermark underpins merge decisions.
- **Heartbeats** (`HeartbeatEngine` + `LinkHub`): threaded emission through a transport seam; peers older than `interval*miss_limit` drop out; quorum view including self; `LinkHub.sever/heal`; `peer_epoch()` — the peer's latest epoch (observer arbitration). Clocks are explicit `now_ms` in fencing (deterministic tests), real in the engine.

### 2.2 squfs_failmodel — NM+AB failure model (b)
- Lattice: `N` groups (odd) x `M` nodes (odd, 2k+1), each node on plane A or B; a witness-observer pool.
- **Tolerated-failure matrix**: for every `(failures in A, failures in B)` pair a deterministic worst-case dispersion model: cyclic even spread of failures across groups; a group is writable with `>= M/2+1` live nodes; a sub-quorum group is healed by observer promotion (shared pool, group order) while at least one live node remains to replicate from — cell `degraded`; the lattice is writable with `>= N/2+1` writable groups. Cells: available/degraded/unavailable.
- **Configuration validation**: N and M odd, M>=3; every group keeps nodes on both planes; ids unique; promotion requires a non-empty witness pool.

### 2.3 squfs_pqc — SQKEM, PQBC beacon, transport (c)
- libgcrypt 1.10 in the Debian 12 container provides **no** ML-KEM, so SQKEM: an honest LWE KEM in the FrodoKEM structure (`B=A*S+E`, `ct=(A^T S'+E1, B^T S'+E2+mu*floor(q/2))`, decode by rounding), `n=64, nbar=8, q=2^15`, binomial8 noise in [-4,4] (deterministic Streebog-256 XOF). Provable convergence: error band <= q/4 with 4x margin. Replaceable backend via the `PqcKem` vtable (production swap: liboqs ML-KEM without touching call sites). Reduced parameters are a reference implementation, not production security level.
- **PQBC beacon (schema 1)**: challenge-response session establishment: HELLO(i_id, nonce_i) -> CHALLENGE(r_id, nonce_r, pk) -> RESPONSE(ct, mac_i) -> ACCEPT(mac_r). KEM seed = `S256(nonce_i||nonce_r||le32(r_id))`, enc seed = `S256(nonce_i||nonce_r||"ENC")` — deterministic handshake under fixed nonces (golden vectors). Session keys: `kdf=S512(ss||S256(HELLO||CHALLENGE||ct))`, `enc_key=kdf[0:32]`, `mac_key=kdf[32:64]`. MACs are Streebog-256 with `PQBC-MAC-I/R` labels; a corrupted ct fails mac_i -> `-EBADMSG`.
- **Transport**: frame `le32(len)||le64(seq)||ciphertext||mac32`; keystream `S256(enc_key||"PQCS"||le64(seq)||le32(chunk))` per 32 bytes; MAC `S256(mac_key||"PQCF"||le64(seq)||ct)`; the receiver accepts strictly increasing seq (duplicate/replay refused) and verifies the MAC (`-EBADMSG`).
- **Golden**: `pqc` section in `tests/diff/qtafs-golden.json`; reference — `tests/diff/pqc_ref.py` (Python+libgcrypt, KAT self-check, Streebog cross-check against RFC 6986 M1/M2 before the port). Found by the reference and recorded: an LSB flip of a C1 byte is absorbed by the rounding decoder (`ct_flip0_changes_ss=false`); the tamper vector is the first single-byte flip that changes a decoded bit.

### 2.4 Both teleportations E2E (d)
- **Manifest** (`squfs_mtele`, SQMTEL01): exports the namespace of a mounted Fs into a manifest (QNXSNP01-style: LE blocks, Streebog-256 trailer per block, strict magic/schema); data plane — CAS addresses of 8 KiB quanta (zero-elision free); the manifest digest is Streebog over file contents in path order. Import: recreates the tree (dirs -> files -> links), writes quanta from CAS into the target image's extents with **byte-exact read-back**; hardlink groups (rep = first encountered) restore through `link()`. E2E: two squfs instances, 324800 bytes transferred, byte-exact file comparison, digests converge.
- **Reference** (torus+QTR1 over PQBC): two nodes, beacon session, the 168-byte QTR1 block over the transport, reconstruction with byte-exact verification against the generator, M-norm report <= 2 ppm (factually 0), epoch handoffs on both sides; a second batch n=1000 with golden SP^n.

### 2.5 Split-brain (e)
- Scenario: a 2N+1 group (A, B, observer O); the A<->B link breaks: both planes keep quorum through O (split-brain window) and accept concurrent writes on shadow fencing domains.
- Resolution: the winner is the max epoch `{term,counter}` (tie -> higher node id) — exactly one; the observer confirms via witnessed epochs (`peer_epoch`). The loser: `adopt()`s the winner's epoch; its conflicting writes are rejected on re-apply (`-ESTALE` against the winner's watermark); the winner's state propagates; digests converge. Post-merge fencing: the loser's shadow token is refused by the shared domain; a write with a stale epoch gets `-ESTALE`.

## 3. Golden vectors and determinism
All randomness enters through explicit 32-byte seeds; fencing clocks are explicit `now_ms`. New `pqc` golden section plus constants embedded in the `pqc-selftest` CLI with provenance. Regression: 24 binary + 11 CLI gates.

## 4. Consequences
- The fault-tolerance reference contour is reproducible in user-space without the kernel; the kernel ioctl group gets differential vectors on its return.
- The TSan contour is extended: heartbeats, beacon/transport threads, the split-brain race — all under the detector.
- Limits: SQKEM is a reference-parameter KEM (swap to ML-KEM via the vtable); transport anti-replay is a strictly monotonic seq (no window); leases run on process clocks.

## 5. Rollback
The wave's modules do not intersect the r2-r6 base contour; rollback is removing the wave's files from the Makefile. No on-disk SQUFS01 formats changed (new epoch/manifest files live outside SQUFS01 images).

---
[КУЗНЕЦ] · [ЗАСЛОН]
