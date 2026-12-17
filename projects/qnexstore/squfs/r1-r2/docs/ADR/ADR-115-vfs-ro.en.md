# ADR-115 — Read-only kernel VFS module `squfs_ro` (Stage 1.B) and disposable-VM trials

- **Date:** 2026-12-17 · **Status:** ACCEPTED
- **Normative base:** `SQUFS-CANON-v1.ru.md` (A,1; A,2; invariant 1); increment-04 next gate (item 1.2 — kernel/VFS handover, Stage 1.B); ADR-109 (rev1 on-disk contract); FORMAT sections 1-10

## 1. Context
Increment 04 stabilised the SQUFS01-rev1 on-disk metadata (extent bitmap `QNXBM01`, inode table, `QNXDIR01` directories, WAL META operations), but the only consumer remained the user-space `Fs` manager. The programme's next steps (read-write VFS, qnex integration) require proof that the kernel can mount a volume read-only with the same integrity guarantees: superblock validation (including the backup fallback), structural metadata validation at mount time, correct error codes (EIO on corruption, ENOENT/ENOTDIR, EROFS on anything mutating) and byte-exact file reads.

## 2. Decision
1. **A separate module `kmod/squfs_vfs_ro.c`.** The `qnex` module (epoch ownership, `/dev/qnex`) is untouched. Filesystem type `squfs_ro` (`mount_bdev`, `FS_REQUIRES_DEV`) with forced `SB_RDONLY`: every mutating path is refused by the VFS with `-EROFS`, and no write methods exist at all.
2. **Mount-time validation mirrors user-space open/mount** (`src/squfs_image.cpp`, `src/squfs_fs.cpp`): primary superblock @0, fallback to the backup @64 KiB on any mismatch (rev1 geometry from `MetaLayoutV1`, SECDED-32 + CRC32C + Streebog-256 over `[0..160)`); a Streebog-256 known-answer test (empty message, RFC 6986 section 10) before any on-disk checksum is trusted; full inode-table validation (every 256-byte record, free = all-zero); eager validation of all root directory quanta. The WAL area is never read: a read-only mount admits only fully applied transactions (the invariant proven by the 03/04 crash matrices).
3. **Streebog-256 comes from the kernel, not from local crypto.** `crypto_alloc_shash("streebog256")` (the `streebog_generic` module); the kernel output matches the canonical RFC 6986 byte order that `squfs::streebog256` normalises to (FORMAT section 9), confirmed by a KAT on every mount. CRC32C and SECDED-32 are implemented in-module, bit-for-bit identical to `squfs::crc32c`/`secded32_encode`.
4. **Operations.** `lookup`: Streebog-256 name hash -> seed comparison of `name_hash` -> comparison of the stored name bytes; hard `-EIO` on any quantum corruption; `.`/`..` are virtual (`dir_emit_dots`), hardlinks via `d_splice_alias`. `readdir`: linear walk of `QNXDIR01` quanta with positional encoding `2 + q*8064 + off`; all-zero quanta (lazy formatting) read as empty. `read`: the standard `generic_file_read_iter` -> `read_folio` -> `sb_bread` path over direct extents (files <= 512 KiB in rev1); EOF and unwritten regions read as zeros. `getattr`/`statfs`: attributes from the inode record; `f_type=0x53465153 ("SQFS")`, `f_blocks=extent_count`, `f_files/f_ffree` from the table, `f_namelen=255`.
5. **Test kernel: Debian 12, 6.1.176-1, `CONFIG_DEBUG_INFO=y`, without KASAN** (the KASAN build of increment 03 belongs to the integrator contour). Same harness (fetch-debs / fetch-kernel-src / build-kernel / prepare / run), extended with a VFS mode: dedicated fragment `vm/kernel-vfs.config`, dedicated `prepare-vm-vfs.sh`/`run-vfs-vm.sh`/`orchestrate-vfs.sh`, workdir `/mnt/array/qnex/squfs-auto/work-vfs`, unique container tags.
6. **Disposable-VM trials** (network=none, 2 vCPU, 2 GiB, panic_on_warn): a deterministic tree (10 files, 2 subdirectories, a 300 KiB file, a hardlink, an empty file) is built with the user-space CLI; mount via loop; `find` + byte `cmp` + Streebog-256 manifest comparison (`test_vfs_hash`); EROFS on write/mkdir/create; nlink; statfs; ENOENT/ENOTDIR; SysRq hard reset -> re-mount from the surviving image; a corrupted copy must fail with `-EIO`; final dmesg audit (0 BUG/Oops/WARNING). Modules load only inside the VM; afterwards the VM and workspace are deleted.
7. **Test helpers** (tests/, linked against the existing user-space core): `test_vfs_extentmap` (prints `data_offset`/size/extents of a resolved inode so the init script can place file contents), `test_vfs_hash` (Streebog-256 manifest, `sha256sum` format), `test_vfs_statfs` (statfs probe). User-space `src/` is unchanged.

## 3. Consequences
- A second independent consumer of the rev1 on-disk contract now exists: user space (`Fs`) and the kernel (`squfs_ro`) validate the same checksums; any semantic divergence shows up in both sides' tests.
- Module API surface is deliberately minimal: any future write path (Stage 2) needs a new ADR and most likely integration with the qnex epoch ownership from `qnex.c`, not an extension of `squfs_ro`.
- `kmod/Makefile` builds `squfs_vfs_ro.ko` alongside `qnex.ko`/`qnex_skel.ko`; the root Makefile `kmod` target interface is unchanged.

## 4. Rollback
The module is self-contained: rollback = unload `squfs_vfs_ro` and drop the object from `kmod/Makefile`. The on-disk format, WAL protocol, ABI, `qnex.c` and user-space code are unaffected, so rollback cannot disturb increments 01-04.

---
[КУЗНЕЦ] · [ЗАСЛОН]
