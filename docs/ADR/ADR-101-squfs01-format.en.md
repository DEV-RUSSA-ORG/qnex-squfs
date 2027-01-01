# ADR-101 — SQUFS01 Volume Format (Increment R1–R2-01)

- **Date:** 2026-12-16 · **Status:** ACCEPTED · **Branch:** `squfs-r1-r2-increment-01`
- **Normative base:** `SQUFS-CANON-v1.en.md` (A,1; A,4; H,1), `ADR-2026-12-16-002`

## 1. Context
A new minimum viable `SQUFS01` format is required without backward compatibility with `qtafs` (`QNEXFS01`) test volumes. Increment 01 operates exclusively on synthetic regular-file/sparse images.

## 2. Decision
Linear image layout (all offsets 64 KiB-aligned):
1. `0x000000` (0 B): **primary superblock** (`SuperblockV1`, 2048 B inside an 8 KiB quantum).
2. `0x010000` (64 KiB): **backup superblock** (identical `SuperblockV1`).
3. `0x020000` (128 KiB): **WAL** — 64 quanta of 8 KiB (512 KiB), split into 7 transaction slots of 9 quanta (72 KiB); the 64th quantum is reserved.
4. `0x0A0000` (640 KiB): **data area** — array of strictly 64 KiB extents (8 quanta of 8 KiB).

Integrity protection:
- `SuperblockV1`: header CRC32C (`[0..20) ^ [24..160)`), **Hamming(39,32) SECDED** (port of the qtafs NH-106 profile, `kernel/qnex-uapi/secded.c`): one code byte per 32-bit word of the body `[0..20) + [24..148)` (`secded_words[36]`, plus the `secded` XOR fold as a fast reject) — single-bit errors corrected, double-bit errors detected without mis-fix; **GOST R 34.11-2012 Streebog-256** (`[0..160)` with the hash field zeroed).
- Streebog is implemented **only via the vetted `libgcrypt` library** (`GCRY_MD_STRIBOG256/512`), verified against official RFC 6986 vectors (M1, M2) and the standard author's reference files (`adegtyarev/streebog`, `examples/M1`, `examples/M2`). No custom cryptography is written.
- **Streebog byte order:** `libgcrypt 1.10.x` emits digests in reversed (little-endian state) byte order relative to RFC 6986 §10. The `squfs::streebog256/512` wrapper normalizes output to canonical RFC 6986 byte order (`00557be5…` for M1-256, `508f7e55…` for M2-256) so on-disk hashes and CAS keys are identical across C++, Linux kernel, NASM, and hardware accelerators.
- Format version `version = 1`; magic `SQUFS01\0`.

## 3. Consequences
- Image size is always a multiple of 64 KiB, at least 1,179,648 B (640 KiB + 8 extents).
- `mkimg` creates only a new regular file (`O_CREAT|O_EXCL`), refusing block devices (`-EPERM`) and existing files (`-EEXIST`).

## 4. Rollback
Layout or constant changes require a new format version and a separate ADR.

---
[KUZNETS] · [SHTURMAN]
