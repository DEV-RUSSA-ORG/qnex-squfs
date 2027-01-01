// SPDX-License-Identifier: GPL-3.0
#pragma once
// SQUFS extent tiering (Stage 3, task c): hot/warm/cold layers at extent
// granularity over IBackend stores, an LRU-age migration policy batched to
// the NVMe/SATA stripe width, and an offline tier emulating LTO stubs —
// extent data is "moved out" to a sequential stub archive, the extent becomes
// a stub (metadata only), and the recall interface brings it back (CRC-verified).
// The pool is policy-only: it does not interpret extent contents.
#include "squfs_backend.h"
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace squfs {

enum class Tier : uint32_t { HOT = 0, WARM = 1, COLD = 2 };
enum class ExtentLoc : uint32_t { RESIDENT = 0, STUB = 1 };   // STUB = offline (LTO)

struct TierExtRec {
    Tier tier = Tier::HOT;
    ExtentLoc loc = ExtentLoc::RESIDENT;
    uint32_t crc32c = 0;          // content checksum, verified on recall
    uint64_t accesses = 0;
    uint64_t last_tick = 0;       // logical LRU clock (deterministic policy)
    uint64_t stub_off = 0;        // archive record offset (COLD+STUB)
    uint32_t stub_len = 0;        // archive record length
};

struct TierPoolOptions {
    uint64_t extent_bytes = 65536;
    uint64_t stripe_bytes = 128 * 1024;     // NVMe/SATA stripe: migration batch alignment
    uint64_t hot_capacity_extents = 16;     // LRU-age watermarks (resident counts)
    uint64_t warm_capacity_extents = 32;
    std::string archive_path;               // LTO-stub archive (sequential records)
};

class TierPool {
public:
    // hot/warm are online stores owned by the caller (must outlive the pool);
    // the stub archive is opened/created at opts.archive_path.
    TierPool(IBackend* hot, IBackend* warm, TierPoolOptions opts, std::string* err);
    ~TierPool();
    TierPool(const TierPool&) = delete;
    TierPool& operator=(const TierPool&) = delete;

    // ---- extent I/O (temperature-updating) ----
    // STUB extents return -ENODATA until recall().
    ssize_t read(uint64_t extent, void* buf);
    ssize_t write(uint64_t extent, const void* buf);

    // ---- policy: one migration pass, returns extents moved or -errno ----
    // Coldest-resident extents above the watermarks move hot->warm->cold;
    // moves are batched so each batch covers whole stripes (batch_extents()).
    int migrate();

    // ---- offline tier: move one resident extent to the stub archive ----
    int stub_out(uint64_t extent);
    // ---- recall interface: STUB -> HOT, CRC-verified ----
    int recall(uint64_t extent);

    const TierExtRec* stat(uint64_t extent) const;
    std::vector<uint64_t> extents() const;
    uint64_t resident_count(Tier t) const;
    uint64_t batch_extents() const { return batch_; }

    // ---- sidecar persistence (records + archive index) ----
    int save_meta(const std::string& path) const;
    int load_meta(const std::string& path);

private:
    IBackend* hot_;
    IBackend* warm_;
    TierPoolOptions opts_;
    uint64_t batch_;
    uint64_t tick_ = 0;
    std::map<uint64_t, TierExtRec> recs_;
    std::unique_ptr<IBackend> archive_;
    uint64_t archive_end_ = 0;

    TierExtRec& touch(uint64_t extent);
    static IBackend* tier_store(Tier t, IBackend* hot, IBackend* warm);
};

} // namespace squfs
