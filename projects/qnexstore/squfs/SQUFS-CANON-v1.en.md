# SQUFS-CANON-v1 — Product Canon for squfs (Single Quantization Unified File System)

**Version:** 1.0 · **Date:** 2026-12-16 · **Status:** APPROVED by the Lord of the Swarm (Questionnaire A–H answers)
**Change:** `CHG-2026-12-16-002` · **ADR:** `ADR-2026-12-16-002-squfs-canon-v1.md`
**Scope:** Binding specification for `qnex.ai` and all roles WP-00…WP-13 building `squfs` (QNEX OS module and standalone Linux software).

---

## 1. Block A. Quantum, Extents, Alignment, Deduplication, Hashing

1.1. **Block and extent geometry (A,1):**
1) base allocation/IO quantum: **8 KiB (8192 B)**;
2) large extent size: **strictly 64 KiB (65536 B = 8 × 8 KiB quanta)**;
3) **no other block or extent sizes are supported**;
4) QNEXQMEM mapping: one 8 KiB quantum = **64 × 128 B `qnex_page` frames**; one 64 KiB extent = **512 `qnex_page` frames**.

1.2. **NVMe and LTO alignment (A,2 — required):**
1) writes to NVMe and LTO tape must be aligned to **64 KiB** boundaries;
2) small 8 KiB writes are coalesced in WAL and flushed as full 64 KiB extents to prevent tape shoe-shining and reduce NVMe write amplification.

1.3. **Deduplication (A,3):**
1) performed at **8 KiB quantum** and **64 KiB extent** levels using QNEX know-hows:
   a) content-addressed storage (CAS) keyed by **GOST R 34.11-2012 (Streebog-256)**;
   b) zero-quantum / zero-extent elision ("zero matrices") in storage and transit;
   c) operator representation of periodic/repeating structures on the `T^N_L` torus;
   d) QNEXQMEM GF(2) duplet pairing for media fault tolerance.

1.4. **Hashing and integrity (A,4):**
1) all content, manifest, and CAS hashes use **GOST R 34.11-2012 (Streebog-256 / Streebog-512)**;
2) metadata integrity: **SECDED (`secded32`)** + **CRC32C** in WAL + **GOST Streebog-256** in `SQUFS01` superblocks and manifests;
3) `SHA-256` is permitted only on external Front-End gateways for client protocol compatibility.

---

## 2. Block B. Device Autodetection, Tiering, Target Workloads

2.1. **Autodetection matrix (`squfs-probe`, read-only JSON + capability matrix):**
1) devices: **SATA, SAS, NVMe, LTO** (SCSI Sequential `st`/`sg`);
2) data volumes: **iSCSI, FC (FCP), Gluster, Ceph**;
3) network shares: **NFS, CIFS, SMB**.

2.2. **Aggregation and tiering (B,1):**
1) **hierarchical tiering** (hot NVMe/QNEXQMEM → capacity SAS/SATA → cold LTO/network archive);
2) device role assignment is **adaptive** and user-overridable;
3) **default policy: Shannon-entropy optimization** (maximum useful information density and minimum redundant traffic/writes at target reliability);
4) workload priority order: **1) HPC / AI training → 2) Databases (OLTP/OLAP) → 3) Backups → 4) other workloads**.

---

## 3. Block C. Kernel Module, QNEXQMEM, NASM/C/C++, OS Horizon

3.1. **Import boundary (C,1):** a **full kernel module** (`qnex-uapi` / native QNEX OS kernel module) exposing `/dev/qnex` is mandatory; user-space `libqnexqmem` is an auxiliary recovery fallback, not a replacement for the kernel data path.

3.2. **NASM vs. C/C++ split (C,2):**
1) **NASM (x86_64, later ARM64 assembly)** — **all performance-critical paths**: GF(2) pair/unpair, `perm` permutations, `SP^n` SplitMix64, M-normalization, CRC32C/Streebog rounds, zero-copy SPSC/MPMC rings, `CMPXCHG` primitives;
2) **C / C++** — all remaining logic (volume format, WAL, tiering, device adapters, API, recovery, control plane).

3.3. **OS horizon (C,3):** **Linux first** (QNEX OS, Astra, Debian, Ubuntu, Alma/RHEL), **other OSes later** (BSD, Windows).

---

## 4. Block D. Controller Topology, Resilience, Containers

4.1. **Reference architectures (D,1):** **RAIDIX** and **Huawei OceanStor Dorado**.

4.2. **Monolith and `2N+1` topology:**
1) **monolithic topology** applies when `squfs` is installed as the **base filesystem of a Linux OS** (in **QNEX OS**, `squfs` is the **default root filesystem**);
2) clustered topology is **`2N+1`**, where **`+1`** is an **additional controller for performance or other roles** (Dorado-style active controller selected at configuration and expansion time);
3) the `+1` controller role is configured as: active-active performance, epoch replica/arbitrator, tiering/archive, or recovery controller.

4.3. **Geo-redundancy `NM+AB` (D,2):**
1) **`N`** — number of monoliths united via **PQC** into a storage system;
2) **`M`** — **type of singonies and integrity/arbitration structures** controlling task execution (QNEX `512×3×3` singony matrix and associated control structures);
3) **`AB`** — **asynchronous or synchronous pairs of identical structures** (sites/controllers A and B).

4.4. **Containers and vOS (D,3):**
1) lightweight **`squfs-embedded`** mode (single static binary, no mandatory systemd) is **required**;
2) peer discovery uses the **PQC beacon** (`qnex_link` / domain PQC exchange).

---

## 5. Block E. Cryptography, Transport, Teleportation, Accelerators

5.1. **Cryptographic stack (E,1):** **Russian GOST standards** combined with QNEX PQC:
1) hashing — **GOST R 34.11-2012 (Streebog-256/512)**;
2) symmetric encryption — **GOST R 34.12-2015 (Kuznyechik / Magma)** (`qnex_seal`);
3) digital signatures — **GOST R 34.10-2012** (manifest/license signing where applicable);
4) key exchange and channel protection — **ML-KEM-768 (PQC)** + `qnex_onion` / `pxd` over **TCP/IP** with 64-entry anti-replay window and key rotation.

5.2. **Teleportation mechanics (E,2 — both mechanisms):**
1) **manifest teleportation:** transfer of `QNXDIR01`/volume manifest + CAS delta of missing 8 KiB quanta / 64 KiB extents + `SP^n` (SplitMix64) digest;
2) **reference teleportation (information quantum):** for reconstructible structures, transfer a **reference (information quantum)** carrying parameters of **functional reconstruction on the N-dimensional torus** (`T^N_L` coordinates, M matrix, `SP^n` salt), allowing local reconstruction without byte transfer.

5.3. **GPU/ASIC acceleration (E,3):** pluggable accelerator framework — **any available accelerator on user demand** (NVIDIA CUDA, ASIC/FPGA, etc.) to maximize throughput (GOST hashing, GF(2), erasure coding, compression, ML-KEM), with a mandatory correct CPU fallback.

---

## 6. Block F. Domain Map, LLM Adaptation, Self-Healing

6.1. **Domain map (F,1):** **canonical QNEX domain specification** (`D0_RT`, `D1_QMEM`, `D2_TELE`, `D3_TORIC`, `D4_API`, `D5_NET`, `D6_INIT`, `D7_AUDIT`) mapped onto `cluster → monolith → controller → pool → device → extent`.

6.2. **LLM authority and self-healing (F,2):**
1) **in QNEX OS:** **unrestricted adaptation capability** — the LLM autonomously adapts `squfs` parameters to workload (within data-safety invariants);
2) **in classic OSes:** adaptation is driven by the **configuration file**, where the user selects permitted features; the user may plug in **their own local LLM** for optimization;
3) **user-error self-healing** in classic OSes: snapshots, accidental-deletion protection, configuration restore, and epoch rollback.

---

## 7. Block G. External API and Licensing

7.1. **External interface (G,1):** **universal interface for multiple products** (single `squfs-api` facade with versioned REST/gRPC, Prometheus, Kubernetes CSI, OpenStack Cinder, database, and backup adapters).

7.2. **Licensing (G,2):** **frozen until a separate order**; only a non-blocking usage-metering stub is permitted (fail-open for read, write, export, and recovery).

---

## 8. Block H. Compatibility, Format Rework, Acceptance

8.1. **Compatibility with legacy `qtafs` volumes (H,1):**
1) **backward compatibility with test `qtafs` volumes is NOT required** — no critical data resides on test volumes;
2) collected `qtafs` workload and error telemetry is preserved and used for `squfs` design;
3) test volumes and the on-disk format **may be deleted and reworked** into the new `SQUFS01` canon (8 KiB quantum, 64 KiB extents, GOST);
4) the `seclock000` family photo/video archive on `devpc000` (`/home/sme/Downloads/qtafs-backup-seclock000/`) remains untouched.

8.2. **Acceptance criterion (H,2):** **operation of know-hows and codebase as a single symphony** on tests across **distributed demo-stand nodes (Swarm hives)** (`swarm000`, `seclock000`, `ai.lan`, and QNEX vOS guests), proven by reproducible fault-injection, AI/CCTV, database, and HPC workloads with zero integrity mismatches and measured resource usage.

---

## 9. Mandatory Invariants (Unchanged)

1. Acknowledged writes survive power loss within the declared failure model (WAL → flush/fsync → 64 KiB extent).
2. A node with a stale epoch cannot write after fencing (`CMPXCHG` ownership).
3. Recovery (read, verify, export, rollback) works without LLM, external API, KMS, GPU, or license server.
4. The LLM never receives secrets/keys and never executes destructive actions outside the active profile policy (QNEX OS / classic OS).
5. GitHub publication requires a separate explicit owner command with full parameters.

-[Lord of the Swarm — verdicts] · [SHTURMAN] [KUZNETS] [ARKHIVARIUS]
