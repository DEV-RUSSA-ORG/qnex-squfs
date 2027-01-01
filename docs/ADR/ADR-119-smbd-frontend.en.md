# ADR-119 — `squfs-smbd` userspace SMB2.1 server: CIFS/SMB entry of the target matrix (Stage 3)

- **Date:** 2026-12-18 · **Status:** ACCEPTED · **Branch:** `squfs-autonomous-stage3`
- **Normative base:** `SQUFS-CANON-v1` (G.1 external interface / Front-End; A.4 GOST inside the contour; no secrets in the contour), ADR-112 (NFSv3 Front-End — the architectural sample), ADR-117 (TSan contour), QTAFS know-how §1 ("external clients — Front-End gateways only")

## 1. Context

The proving-ground target matrix (Stage 3) got its NFS entry with `squfs-nfsd` (ADR-112). The matrix row "network shares: NFS, CIFS, SMB" (canon) needs the CIFS/SMB cell without samba: the same export-adapter architecture, the same IExportFs contract for the future FS layer, the same one-connection-one-thread userspace model. SMB2.1 (dialect 0x0210, MS-SMB2) is the minimal dialect set that covers modern clients; SMB1/CIFS is obsolete and is not implemented.

## 2. Decision

### 2.1. Architectural position: SMB2.1 = Front-End
1. SMB exists **only at the system boundary** for external clients (canon G.1). No SMB machinery inside the trusted contour: the server is an unprivileged userspace process exporting exactly one directory through `IExportFs`; traversal outside the export is impossible by construction (path components are validated, `..` is rejected, the backend works with relative paths, symlinks are not followed — `ELOOP` → `STATUS_OBJECT_PATH_NOT_FOUND`).
2. Storage access reuses the **same `IExportFs` adapter as NFSv3** (`squfs_nfsd.h`): `posix` backend exports a host directory today; the `squfs` stub returns `-EOPNOTSUPP` (`STATUS_NOT_IMPLEMENTED`) until the increment 04 FS layer plugs in behind the same signatures.

### 2.2. Server composition (`src/squfs_smbd.cpp`, `include/squfs_smbd.h`)
1. **SMB2.1 commands**: NEGOTIATE (dialects 0x0202/0x0210, empty security buffer — NTLMSSP starts at SESSION_SETUP), SESSION_SETUP (raw NTLMSSP state machine: NEGOTIATE → CHALLENGE `STATUS_MORE_PROCESSING_REQUIRED` → AUTHENTICATE → guest), TREE_CONNECT (single share name, `STATUS_BAD_NETWORK_NAME` otherwise), CREATE (all six dispositions; `FILE_DIRECTORY_FILE` → mkdir; create contexts answered `STATUS_NOT_IMPLEMENTED`), READ, WRITE (fdatasync before the reply — the canon "flush → ACK" invariant), CLOSE (`FILE_DELETE_ON_CLOSE` served here — this is the delete path), FLUSH, ECHO, QUERY_DIRECTORY (info classes 0x01/0x02/0x03/0x0C/0x25; `RESTART_SCAN`/`RETURN_SINGLE_ENTRY`/`INDEX_SPECIFIED`; resume index per directory handle), QUERY_INFO (FILE type: BASIC/STANDARD/INTERNAL/NAME/ALL/NETWORK_OPEN), LOGOFF, TREE_DISCONNECT. Compound requests (NextCommand chaining) are answered sequentially, ≤16 hops; unsupported commands → `STATUS_INVALID_DEVICE_REQUEST`.
2. **Wire details**: NetBIOS session framing (NBSS type 0x00) on TCP 445 (default; `0` = ephemeral for tests); SMB2 header 64 bytes; field layouts verified against `linux-6.18 fs/smb` (ksmbd/cifs) and MS-SMB2: negotiate response carries the 4-byte NegotiateContextOffset (reserved pre-3.1.1), close response StructureSize 60 without FileId, FILE_ID_BOTH_DIRECTORY_INFORMATION fixed part 104 with FileId at offset 96. One connection = one thread (qtafs/NFSd model), accept loop with join-based shutdown, `SIGPIPE` ignored.
3. **16-byte FileId**: `{magic "SQSB"(4) | export-id(4) | open-id(8)}`; unknown open-id → `STATUS_FILE_CLOSED`, codec corruption → `STATUS_INVALID_HANDLE`. Per-open state (path, is_dir, delete_on_close, directory resume index) lives in a mutex-guarded map; sessions and trees are the same pattern (session id / tree id counters).
4. **Create dispositions against IExportFs**: SUPERSEDE → remove+create; OPEN → must exist; CREATE → must not exist (`STATUS_OBJECT_NAME_COLLISION`); OPEN_IF; OVERWRITE[/_IF] → `setattr(size=0)`. `FILE_DELETE_ON_CLOSE` is validated at CREATE time (on a read-only export it fails there) and executed at CLOSE.
5. **Read-only export**: every mutating operation (create/supersede/overwrite/write/delete-on-close) returns `STATUS_MEDIA_WRITE_PROTECTED` before touching the backend, mirroring `NFS3ERR_ROFS` in ADR-112.

### 2.3. Authentication: anonymous/guest context only (Canon: no secrets in the contour)
1. SESSION_SETUP implements a minimal **raw NTLMSSP** exchange: type-1 NEGOTIATE → type-2 CHALLENGE (random 8-byte server challenge), type-3 AUTHENTICATE → **accepted always, mapped to the guest session** (`SMB2_SESSION_FLAG_IS_GUEST`). No passwords, hashes or keys are stored or compared anywhere; an empty security buffer opens an anonymous null session (`IS_GUEST|IS_NULL`). This is deliberate: per canon, secrets never enter the contour, and the test contour must not depend on them.
2. SPNEGO wrapping, NTLM challenge verification, SMB signing and SMB3 encryption are **v1 limitations** (§3): the server advertises signing "enabled, not required" and leaves the signature field zero.

### 2.4. `squfs-smbd` daemon
`squfs-smbd --export <path> --backend posix|squfs --share squfs --port 445 --bind 0.0.0.0 --readonly`; SIGINT/SIGTERM graceful stop; `SQSMBD_TRACE=1` per-message tracing. Port 445 < 1024: root/CAP_NET_BIND_SERVICE on the proving ground; tests use an ephemeral port on 127.0.0.1 without root.

### 2.5. Verification (`tests/test_smbd.cpp`, 127.0.0.1 only, no root, no external tools)
A minimal in-test hand-rolled SMB2 client (NBSS framing, header codec, NTLMSSP anonymous messages). **30 cycles**: fresh connection for cycles 0–19 (NEGOTIATE → SESSION_SETUP×2 → TREE_CONNECT per cycle), connection reuse for cycles 20–29 (TREE_DISCONNECT/reconnect on the same session) — per cycle: CREATE (action CREATED; second CREATE → COLLISION) → WRITE at unaligned offset 65533 (crossing the 128-KiB boundary) + odd head chunk → READ **byte-exact** against the inheritance-matrix pattern → QUERY_INFO FILE_ALL_INFORMATION (eof, attrs, file id) → MKDIR-via-CREATE + multi-component create inside → QUERY_DIRECTORY (ID_BOTH walk with paging, RESTART_SCAN/single-entry/index-resume, subdirectory pattern filter `*.dat`) → CLOSE → delete via CREATE(DELETE_ON_CLOSE)+CLOSE → OPEN proves NOT_FOUND. Negatives: corrupt FileId → INVALID_HANDLE / unknown id → FILE_CLOSED, `..` → OBJECT_NAME_INVALID, write-on-dir → FILE_IS_A_DIRECTORY, read/query_dir-on-file → INVALID_PARAMETER, wrong share → BAD_NETWORK_NAME, 8-byte output buffer → BUFFER_OVERFLOW, unknown command 0x00FF → INVALID_DEVICE_REQUEST, EOF read → STATUS_END_OF_FILE. **60-file paging** (≥2 pages, DIRECTORY_INFORMATION class, `page*` filter). Phases: read-only export (mutations → MEDIA_WRITE_PROTECTED) and the squfs stub backend (CREATE → NOT_IMPLEMENTED). **Concurrent phase**: 4 threads × 25 iterations of create/write/read/delete over separate connections — the data-race workload. Wired into `tests/run-tests.sh`.

## 3. v1 limitations (fixed scope)
1. **SPNEGO / GSSAPI wrapping** — raw NTLMSSP tokens only; Windows clients requiring SPNEGO need the wrapping added (the type-1/2/3 codec is in place).
2. **NTLM authentication** — challenge is issued but never verified: every authenticate becomes guest. Unix-integrated or keyed authentication is a separate decision involving the secret-handling policy.
3. **SMB signing / encryption, SMB3.x dialects** — not negotiated; signature field stays zero.
4. **Oplocks/leases, durable handles, CHANGE_NOTIFY, SET_INFO, IOCTL, byte-range LOCK** — `STATUS_INVALID_DEVICE_REQUEST` / `STATUS_NOT_IMPLEMENTED`; single-writer-per-volume model as in ADR-112 §3.2.
5. **Create contexts** (SMB2.1 extensions) — rejected with `STATUS_NOT_IMPLEMENTED`.
6. **QUERY_INFO**: FILE information type only; FILESYSTEM/SECURITY/QUOTA types → `STATUS_NOT_IMPLEMENTED`.
7. QUERY_DIRECTORY resume index is per handle and the listing is the backend's sorted order; concurrent mutations while paging can shift indices (same posix-backend caveat as ADR-112 §3.6).

## 4. Consequences
- The target matrix CIFS/SMB cell is filled by a userspace SMB2.1 gateway sharing the NFS export adapter — no samba dependency, no kernel modules, same integration contract for the increment 04 FS layer.
- The test contour grew to 13 `run-tests.sh` scenarios (was 12); `test_smbd` joined the TSan contour (factually multithreaded per ADR-117 §3.1: accept loop + per-connection threads over shared session state).
- Target front-ends now cover NFSv3 (ADR-112), iSCSI (ADR-111) and SMB2.1 (this ADR).

## 5. Integration notes for increment 04
Same contract as ADR-112 §5 — implement `IExportFs` over the SQUFS FS layer; `file_id` = object key/ino with a real generation; `flush()` must guarantee the WAL → flush/fsync → ACK invariant. Nothing in the SMB codec depends on the backend.

---
[KUZNETS] · [ZASLON]
