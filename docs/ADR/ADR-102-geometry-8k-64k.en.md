# ADR-102 — Strict Two-Level Geometry 8 KiB / 64 KiB

- **Date:** 2026-12-16 · **Status:** ACCEPTED
- **Normative base:** `SQUFS-CANON-v1.en.md` (A,1; A,2)

## 1. Context
The architecture committee approved a base quantum of **strictly 8 KiB (8192 B)** and large extents of **strictly 64 KiB (65536 B = 8 quanta)**. Other block and extent sizes are unsupported.

## 2. Decision
1. Constants `SQUFS_QUANTUM_BYTES = 8192` and `SQUFS_EXTENT_BYTES = 65536` are fixed in `SQUFS01`.
2. `valid_geometry(q, e)` returns `true` **only** for `(8192, 65536)`.
3. Any deviation in a superblock (512, 1K, 2K, 4K, 16K, 32K, 128K, 1M, etc.) is rejected with `SbStatus::BadGeometry` even when CRC32C and Streebog-256 are valid.
4. Read/write offsets and lengths must be multiples of 8 KiB (quantum) and 64 KiB (extent); image size must be a multiple of 64 KiB.
5. QNEXQMEM mapping: one 8 KiB quantum = 64 `qnex_page` pages of 128 B; one 64 KiB extent = 512 pages.
6. For block devices with 512 B / 4 KiB / 8 KiB LBA, a 64 KiB extent is natively aligned (`SQUFS_EXTENT_BYTES % lba == 0`); other LBAs are marked `unsupported`, unreadable LBAs `unknown`.

## 3. Consequences
- Prevents geometry fragmentation and LTO shoe-shining; small 8 KiB writes are coalesced in the WAL and flushed as 64 KiB extents.

## 4. Rollback
Not permitted without a canon change by the architecture committee.

---
