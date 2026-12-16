# ADR-106 — `qnex-uapi` Ownership ABI and Kernel Data Path / User-Space Fallback Boundary

- **Date:** 2026-12-16 · **Status:** ACCEPTED
- **Normative base:** `SQUFS-CANON-v1.en.md` (C,1; G,2)

## 1. Context
The canon mandates a full kernel data path via `/dev/qnex` (`qnex-uapi`), while user-space `libqnexqmem` is permitted only as an auxiliary recovery fallback. Increment 01 forbids attaching the module to real volumes.

## 2. Decision
1. **Versioned ABI `qnex-uapi` v1.0** (`include/qnex_uapi_v1.h`):
   - `qnex_abi_hello` struct (80 B, no implicit padding): `magic="QNEX"`, `abi_major=1`, `abi_minor=0`, `struct_size`, `flags=0`, `requested_features`, `kernel_features`, `accepted_features`, `active_data_path`, `status`, `reserved[4]`;
   - ioctls `QNEX_IOC_GET_ABI` (`_IOR`) and `QNEX_IOC_NEGOTIATE` (`_IOWR`).
2. **Feature bits:** `QMEM_MAP` (0), `WAL_DMA` (1), `SQUFS01` (2), `GOST_STREEBOG` (3), `PQC_LINK` (4).
3. **Negotiation rules (`qnex_skel_negotiate`):**
   - `abi_major` mismatch → `-EPROTONOSUPPORT`, `active_data_path = NONE`;
   - invalid `magic`/`struct_size` or non-zero `flags` → `-EINVAL`;
   - `accepted = requested & kernel_features`;
   - **`active_data_path = KERNEL` only when `QNEX_FEAT_QMEM_MAP` is negotiated**, otherwise `NONE`. Silent substitution of the kernel data path with user-space fallback is forbidden.
4. **`qnex_skel.c` module skeleton:**
   - registers only misc device `/dev/qnex_skel` (0600), creates no block devices and performs no disk I/O;
   - builds against `linux-headers-amd64` inside an isolated Podman container, **never loaded into the host kernel**;
   - shared `qnex_skel_logic.h` is tested by the user-space contract test `test_abi_negotiation`.
5. **Fallback boundary:** user-space `libqnexqmem` is allowed strictly for offline recovery (`squfs-recover` in future increments), never for mounted I/O.
6. **Licensing:** frozen (G,2). Only a non-blocking `UsageMeterStub` exists (`allow_operation() == true` always, fail-open).

## 3. Consequences
- The ABI is ready for the full `/dev/qnex` implementation in subsequent increments without changing the v1 contract.

---
[KUZNETS] · [ZASLON]
