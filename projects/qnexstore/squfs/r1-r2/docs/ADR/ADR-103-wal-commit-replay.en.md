# ADR-103 — WAL Protocol, Transaction Commit, and Idempotent Replay

- **Date:** 2026-12-16 · **Status:** ACCEPTED
- **Normative base:** `SQUFS-CANON-v1.en.md` (A,1; A,2; A,4; Invariant 1)

## 1. Context
8 KiB quantum writes must be coalesced in the WAL and flushed as aligned 64 KiB extents with guaranteed recovery after an abrupt interruption at any step.

## 2. Decision
1. **Transaction slot** = 9 quanta (72 KiB): quantum 0 is `WalTxnHeaderV1` (8192 B), quanta 1..8 hold 8 payload quanta of 8 KiB (64 KiB).
2. **`WalTxnHeaderV1`:** magic `SQUFSW1\0`, `version=1`, `state` (`1=PREPARED`, `2=COMMITTED`, `3=APPLIED`), monotonic `seq`, `extent_offset`, `valid_mask` (8-bit quantum mask), `quanta[8]` (CRC32C + Streebog-256 + offset), `extent_streebog` (Streebog-256 over 64 KiB with zeros on invalid quanta), `header_crc32c`, `secded` (XOR fold of `secded_words[97]`, Hamming(39,32) over the words of `[0..36) + [40..392)`).
3. **State binding:** `header_crc32c` and SECDED cover the entire header **including `state`**. State transitions rewrite the full header quantum with recomputed CRC32C and SECDED — an accidental `PREPARED→COMMITTED` bit flip cannot go undetected. The SECDED profile corrects a single-bit error in the header body and detects double-bit errors (never mis-fixed).
4. **Write order:**
   - zero old slot header → write 8 payload quanta → write `PREPARED` header → `fdatasync`;
   - rewrite `COMMITTED` header → `fdatasync` → **ACK to caller**;
   - merge valid quanta with the old extent → write 64 KiB → `fdatasync` → `APPLIED` header → `fdatasync`.
5. **Ring buffer:** 7 slots; `seq` stays monotonic across reopens; before slot reuse, unapplied `COMMITTED` transactions are scanned and replayed.
6. **Idempotent `replay()`:**
   - scans all 7 slots; empty or invalid (bad CRC/SECDED) headers are not applied (a write interrupted before ACK is not committed);
   - valid `COMMITTED` entries are sorted by `seq`; every quantum's CRC32C and Streebog-256 plus the extent Streebog are verified before applying. On mismatch: `-EIO` (loud failure, no partial application);
   - after extent write and `fdatasync`, the slot is marked `APPLIED`;
   - a second `replay()` leaves the image unchanged (`applied_now = 0`).

## 3. Consequences
- An acknowledged write (ACK after `COMMITTED` `fdatasync`) is guaranteed to recover.
- An unacknowledged write before ACK may be either discarded or applied (pre-ACK ambiguity window) without corrupting adjacent quanta.

## 4. Rollback
Falling back to user-space write-through without WAL is prohibited by the canon.

---
[KUZNETS] · [ZASLON]
