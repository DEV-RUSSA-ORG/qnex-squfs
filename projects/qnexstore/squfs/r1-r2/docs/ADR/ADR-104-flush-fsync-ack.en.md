# ADR-104 — Flush/Fsync Boundary and Write Acknowledgement (ACK)

- **Date:** 2026-12-16 · **Status:** ACCEPTED
- **Normative base:** `SQUFS-CANON-v1.en.md` (Section 9, Invariant 1)

## 1. Context
The exact point after which a write is considered acknowledged must be formally defined, along with crash behavior before and after that point.

## 2. Decision
1. Write acknowledgement (ACK) is issued **only after a successful `fdatasync()` of the `COMMITTED` header** (preceded by `fdatasync()` of the `PREPARED` header and payload quanta).
2. `fdatasync()` is used rather than per-write directory `fsync()`, because image size is fixed at creation and host filesystem metadata does not change during extent overwrites.
3. **8 fault-injection points** (`FaultPoint`):
   - `1 AfterWalData` — after `PREPARED` + payload write, before `fdatasync` (pre-ACK);
   - `2 AfterWalFlush` — after `PREPARED` `fdatasync` (pre-ACK);
   - `3 AfterCommitMarker` — after `COMMITTED` write, before `fdatasync` (pre-ACK, both outcomes valid);
   - `4 AfterCommitFlush` — immediately after ACK;
   - `5 AfterExtentWrite` — after 64 KiB data write, before `fdatasync`;
   - `6 AfterExtentFlush` — after extent `fdatasync`;
   - `7 AfterAppliedMarker` — after `APPLIED` write, before `fdatasync`;
   - `8 AfterAppliedFlush` — after `APPLIED` `fdatasync`.
4. **Increment 01 failure model:** abrupt process termination (`fork()` + `_exit(1)`), single-sector / bit corruptions in superblocks, WAL headers, and WAL payloads. For points 4–8, post-replay data must equal the new extent; for points 1–3, there must be zero torn quanta and zero integrity mismatches.

## 3. Consequences
- Before ACK, the caller must treat the write as unacknowledged and retry if needed.
- After ACK, losing the write within the declared failure model is impossible.

---
[ZASLON] · [KUZNETS]
