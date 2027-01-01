# ADR-105 — Recovery, Read-Only Verify, and Read-Only Probe

- **Date:** 2026-12-16 · **Status:** ACCEPTED
- **Normative base:** `SQUFS-CANON-v1.en.md` (A,4; B,1; Invariant 3)

## 1. Context
Recovery and diagnostics must work autonomously (without LLM, KMS, GPU, or a license server), and verification/discovery must never modify media.

## 2. Decision
1. **Superblock failover:** if the primary superblock is damaged, the backup is used with `used_backup=true` and exit code `2` (degraded). If both fail, open is refused (`-EIO`/`-EINVAL`).
2. **`squfs verify <image> [--json]`:**
   - opens the image strictly via `open_ro` (`O_RDONLY`), never replays WAL, never writes;
   - checks both superblocks, geometry, all 7 WAL slots (headers, CRC32C, SECDED, Streebog-256 of quanta and extent, pending `COMMITTED` transactions), and scans non-zero extents/quanta;
   - emits versioned JSON `squfs-verify/1`;
   - non-modification is proven by comparing whole-file Streebog-512 before and after verification.
3. **`squfs-probe` (`squfs probe`):**
   - JSON `squfs-probe/1` + capability matrix for `SATA, SAS, NVMe, LTO, iSCSI, FC, Gluster, Ceph, NFS, CIFS_SMB`;
   - read-only sources only: `stat()`/`O_RDONLY` for `--image`, reading `/sys/block` and `/proc/self/mountinfo`;
   - unknown parameters are marked `unknown`, unsupported ones `unsupported`;
   - automatic pool assignment is disabled (`auto_assign=false`, `pool_assignment="none"`, `roles="unassigned"`).

## 3. Consequences
- Recovery and verify have zero external service dependencies.
- Probe is safe to run on any system without risk of device modification.

---
[ZASLON] · [ARKHIVARIUS]
