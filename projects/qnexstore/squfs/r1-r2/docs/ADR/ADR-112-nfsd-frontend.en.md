# ADR-112 — `squfs-nfsd` userspace NFSv3 server: Front-End of the proving-ground target (Stage 3, part 2)

- **Date:** 2026-12-17 · **Status:** ACCEPTED · **Branch:** `squfs-autonomous-nfs` (agent-28)
- **Normative base:** `SQUFS-CANON-v1` (G.1 external interface / Front-End; A.4 GOST inside the contour), QTAFS know-how §1 ("external clients — Front-End gateways only"), qtafs inheritance matrix (Nfs3Server `qnexstor.cpp:1276-1785`, gate M5)

## 1. Context

The 20 TB proving ground (Stage 3/7) needs a standard way to serve data to external clients without `nfs-kernel-server`. In qtafs this was covered by the battle-tested `Nfs3Server` (~480 lines, RFC 1813, gate M5: pulled 35 seclock000 volumes with checkpoints). The SQUFS FS layer (increment 04) is still being developed in a sibling branch, so the export is built on an **export-directory adapter** (`IExportFs`) with two backends: `posix` (exports a host directory — proving ground and tests today) and `squfs` (a stub returning `-EOPNOTSUPP`; the integrator plugs the real implementation behind the same interface after increment 04 merges).

## 2. Decision

### 2.1. Architectural position: NFSv3 = Front-End
1. NFSv3 exists **only at the system boundary** for external clients (know-how §1; canon G.1: universal external interface via versioned adapters). No NFS exists inside the trusted contour: the SQUFS engine talks to `/dev/qnex` directly (increments 01–03).
2. The NFSv3 port is not an entry point into the contour: the server is an unprivileged userspace process exporting exactly one given directory; traversal outside the export is impossible by construction (names containing `/` are rejected, the backend works with relative paths, symlinks inside the export are not followed — `ELOOP` → `NFS3ERR_NOTSUPP`).

### 2.2. Server composition (`src/squfs_nfsd.cpp`, `include/squfs_nfsd.h`)
1. **NFSv3 procedures** (prog 100003 v3): NULL, GETATTR, SETATTR (mode/uid/gid/size/atime/mtime + ctime guard → `NFS3ERR_NOT_SYNC`), LOOKUP, ACCESS, READ, WRITE (stable=FILE_SYNC performs `fdatasync` before the reply; DATA_SYNC/UNSTABLE are writeback with COMMIT), CREATE (UNCHECKED/GUARDED/EXCLUSIVE), MKDIR, REMOVE(12), RMDIR, RENAME, READDIR, READDIRPLUS, FSSTAT, FSINFO, PATHCONF, COMMIT. READLINK/SYMLINK/MKNOD/LINK are not implemented (`PROC_UNAVAIL`), see §3.
2. **MOUNTv3** (prog 100005 v3): NULL, MNT (export path validation, root fh issuance, auth-flavor list), UMNT, UMNTALL, DUMP (empty), EXPORT (a single entry — our export).
3. **Hand-rolled XDR and ONC RPC** (as in qtafs, no external libraries): TCP record marking; both programs are dispatched on one TCP+UDP port pair; rpcbind/portmapper is **not required** (client: `-o proto=tcp,port=<p>,mountport=<p>`).
4. **Transport**: TCP (default 2049, configurable port, `0` = ephemeral for tests) and UDP (datagrams ≤ 64 KiB; large replies over TCP only); one connection = one thread (qtafs model), accept loop with join-based shutdown, `SIGPIPE` ignored.
5. **32-byte filehandle**: `{magic "SQNF"(4) | export-id(4) | inode/key(8) | generation(4) | reserved(4) | checksum(8)}` where checksum = first 8 bytes of **Streebog-256** over the first 24 bytes (canon A.4: GOST only inside the contour; implementation `squfs::streebog256`). Corrupt fh → `NFS3ERR_BADHANDLE`(10001); unknown/stale → `STALE`(70) with inode+path revalidation by stat.
6. **WCC attributes** filled per RFC (pre_op_attr/post_op_attr) for all mutating operations; READDIR/READDIRPLUS are paged (cookie = entry index, fixed cookieverf, verifier mismatch → `BAD_COOKIE`); READDIRPLUS returns entry attributes and handles.

### 2.3. Export adapter `IExportFs` (contract for increment 04)
```cpp
class IExportFs {  // every method: 0 or -errno
    stat(rel, ExportAttr*)            // file_id (inode/key), generation, type, mode, sizes, times
    open(rel, O_RDONLY|O_WRONLY, mode) -> fh
    read(fh, off, buf, len) / write(fh, off, buf, len)
    flush(fh)                         // COMMIT / FILE_SYNC
    close(fh)
    create(rel, mode, exclusive)      // UNCHECKED=open-or-create, GUARDED/EXCLUSIVE=O_EXCL
    mkdir(rel, mode) / remove(rel) / rmdir(rel)
    rename(from, to) / setattr(rel, ExportSetattr{mode,uid,gid,size,atime,mtime})
    readdir(rel, vector<ExportDirent>*) // full sorted listing; the server pages by cookie
};
```
Paths are relative, exactly one component. The `posix` backend is a thin POSIX API wrapper; the `squfs` backend is a stub returning `-EOPNOTSUPP` everywhere (MNT → `MNT3ERR_NOTSUPP`). Integration notes — §5.

### 2.4. `squfs-nfsd` daemon
`squfs-nfsd --export <path> --backend posix|squfs --port 2049 --bind 0.0.0.0 --readonly`; SIGINT/SIGTERM graceful stop; `SQNFSD_TRACE=1` RPC tracing. Port 2049 < 1024: run as root/with CAP_NET_BIND_SERVICE on the proving ground; tests use an ephemeral port on 127.0.0.1 without root.

### 2.5. Verification (`tests/test_nfsd.cpp`, 127.0.0.1 only, no root, no external tools)
A minimal in-test hand-rolled XDR NFSv3 client (TCP record marking). **50 cycles** of: MNT → GETATTR → CREATE → WRITE(FILE_SYNC) → COMMIT → READ with **byte-exact** comparison against the deterministic inheritance-matrix pattern `w[k]=((s+b)<<40)^((lba+b)<<16)^k` adapted byte-wise (native u64 words; k=off/8, lba=off/512, b=(off/65536)%32) → LOOKUP (consistent handle) → READDIRPLUS → REMOVE → GETATTR(`STALE`) → UMNT. Boundaries: write at unaligned offset 65533 crossing the 128-KiB boundary, odd-size tail, read past EOF, SETATTR-truncate, MKDIR/RENAME/RMDIR, CREATE UNCHECKED/GUARDED (`EXIST`), ACCESS, FSSTAT/FSINFO/PATHCONF, cookie-based READDIR paging (80 entries, ≥2 pages), corrupt fh → `BADHANDLE`. Phases: read-only export (all mutations → `NFS3ERR_ROFS`(30)) and the squfs stub (MNT → `NOTSUPP`). Wired into `tests/run-tests.sh`.

## 3. v1 limitations (fixed)
1. **NFSv4 / NFSv4.1, ACLs (NFSACL prog 100227), quotas (RQUOTA)** — not in v1; requests to 100227 get `PROG_UNAVAIL` (as in qtafs).
2. **NLM locking (prog 100021/100024)** — not in v1: SQUFS v1 is not a shared FS with a single writer per volume; clients mount with `nolock`. NLM return is a separate decision involving epoch arbitration (Stage 4).
3. READLINK/SYMLINK/MKNOD/LINK — `PROC_UNAVAIL`; symlinks inside the export are not followed.
4. CREATE EXCLUSIVE: the creation verifier is not persistent on the posix backend (handled as GUARDED; a retry after a crash gets `EXIST`, which clients handle gracefully). Persistent verifier — increment 04 (object xattr/verifier slot).
5. RPCSEC_GSS / Kerberos — no; AUTH_NONE/AUTH_UNIX (parsed and skipped, qtafs model). Multiple exports per instance — no (single `--export`, export-id=1).
6. READDIR cookies are indices into the sorted listing: insertions/deletions while paging shift cookies (the cookieverf does not catch this; a posix-backend limitation — solvable with cookie=object key for the squfs backend).

## 4. Consequences
- The proving ground got an NFSv3-compatible entry point (RFC 1813, MOUNTv3, READDIRPLUS, COMMIT) without nfs-kernel-server; the code was transferred per canon (own implementation, no kernel GPL code).
- The test contour grew to 12 `run-tests.sh` scenarios (was 11), all without root and external tools.

## 5. Integration notes for increment 04
1. Implement `IExportFs` over the SQUFS FS layer: `file_id` = object key/ino, `generation` = a real object generation (unlike posix ctime); the fh format and the XDR layer will not need changes.
2. `create(..., exclusive)` — persist createverf3 (8 bytes) in object metadata to complete CREATE EXCLUSIVE semantics.
3. Return `readdir` in a stable object order (name or key); cookie logic must be revisited if numbering changes (currently an index).
4. For multiple exports, lift `export-id` from options and relax the MNT path check.
5. `flush()` must guarantee the canon invariant "WAL → flush/fsync → ACK" (invariant 1): for the squfs backend — propagate the WAL transaction commit.

---
[KUZNETS] · [ZASLON]
