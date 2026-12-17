# ADR-113 — CAS layer: Streebog-256 addressing, zero-elision, operator representation, mark-sweep GC

- **Date:** 2026-12-17 · **Status:** ACCEPTED
- **Normative base:** `SQUFS-CANON-v1.en.md` (A.1 — 8 KiB/64 KiB geometry; A.3 — deduplication: Streebog-256 CAS, zero-quantum elision, operator representation on the torus)
- **Code:** `include/squfs_cas.h`, `src/squfs_cas.cpp`, `tests/test_cas.cpp`, CLI `squfs cas-bench`

## 1. Context
SQUFS autonomous development program, Stage 2 part 2: content addressing of 8 KiB quanta and 64 KiB extents with a GOST hash, exclusion of zero and periodic structures from physical storage, reference counting and garbage collection. The SECDED wave (Hamming(39,32)) runs in a parallel branch and must not be duplicated.

## 2. Decision
1. **Address.** `CasAddr` = 1 representation-kind byte + 32-byte Streebog-256(data) (GOST R 34.11-2012 via `squfs_crypto`; no other hash). The digest is content identity: identical quanta yield one address regardless of which representation stored the first copy. Other kinds: `ZeroQuantum`, `ZeroExtent`, `OpConst`, `OpRepeat`, `OpXorBlocks`, `Content`.
2. **Zero-elision.** An all-zero quantum/extent never enters the table or the media: `put` returns the canonical `ZERO_8K`/`ZERO_64K` stub addresses (digest = Streebog-256 of the zero buffer of matching length). `get` on a stub returns zeros; ref/inc/dec are no-ops. Physical storage of zero data: 0 bytes.
3. **CAS table.** Open addressing (linear probing, power-of-two), growth at load >= 0.7 with rehash. Entry: digest, refcount, kind, data length, payload (raw bytes or operator params). Operations: `put`, `get`, `contains`, `inc_ref`, `dec_ref` (to 0 — a GC candidate).
4. **Operator representation (canon A.3, "operator on the torus").** Detector in deterministic order: `const` (byte fill) -> `repeat(T, period)` (period <= 64 B) -> `xor_blocks` (affine Sylvester form: block i of size `len>>k` equals `A ^ XOR of bases B[j] over bits j of i`, k = 2..8; accepted only when payload is strictly smaller than the data). The operator and its params are stored instead of the data. **Mandatory byte-exact reconstruction check on put**: any divergence between detector and reconstructor falls back to plain storage (`Content`).
5. **GC.** Mark-sweep over refcount: `gc_reset_marks()` (whole table unreachable) -> `gc_mark()` live roots -> `gc_sweep()` deletes entries that are unmarked **or** have refcount 0, iterating in ascending bucket order (deterministic). A second sweep is idempotent.
6. **Optional file index.** `save_index`/`load_index` (`SQCASIDX` v1): digest, kind, refcount, data length, payload CRC32C. This is a dump/load helper, not a persistent store: durable CAS payload placement with tiering is Stage 3. Integration point for the foreign wave is marked `integ:secded` (a secded byte over the entry's u32 fields via `secded32_encode/check`; the Hamming(39,32) implementation is not duplicated).
7. **CLI.** `squfs cas-bench <file>`: runs the file through 8 KiB quanta (short tail zero-padded), deterministic JSON: `input_bytes`, `stored_bytes` (physical storage), `dedup_ratio = input/stored`, `zero_elided`, `operator_hits`, `stribog_time_ms`. No randomization anywhere, no seed needed.

## 3. Consequences
- Deduplication and zero-elision cut physical writes: an image with 50% zero quanta occupies < 50% of the space (test).
- Byte-exact operator verification rules out silent corruption: a detector bug cannot reach storage.
- Streebog-256 is the only addressing hash; external gateways may translate addresses per canon A.4 p.3.

## 4. Limitations
- The CAS table is in-process memory; the persistent index and payload placement across tiers are Stage 3 (tiering).
- A digest collision of distinct data is one address by CAS contract (verification on demand comes in later stages).
- The operator set (const/repeat/xor_blocks) is initial; extending it does not change the address format.

## 5. Rollback
Rollback to non-CAS addressing would violate canon A.3; disabling individual detector operators does not affect integrity (fallback to `Content`).

---
[КУЗНЕЦ]
