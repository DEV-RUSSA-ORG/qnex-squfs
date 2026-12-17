// SPDX-License-Identifier: GPL-3.0
// Increment R1-R2-04: SQUFS01 metadata-rev1 namespace manager.
// Every namespace operation mutates in-memory structures and persists them as one
// WAL_TYPE_META transaction (PREPARED -> COMMITTED -> APPLIED); recovery replays
// committed transactions idempotently (see ADR-109).
// Increment R1-R2-06 (ADR-116): snapshot/rollback manager. Snapshots copy the
// metadata consistency point into data extents (bitmap + inode table + written
// directory quanta) and journal the manifest as WAL_TYPE_SNAPSHOT; rollback
// restores the images through WAL_TYPE_META transactions, cuts the chain,
// frees the truncated snapshots and erases the WAL (idempotent).
#pragma once
#include "squfs_bitmap.h"
#include "squfs_dir.h"
#include "squfs_inode.h"
#include "squfs_wal.h"
#include "squfs_snap.h"
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace squfs {

class CasStore;

struct SnapInfo {
    std::string name;
    uint64_t created_unix = 0;
    uint64_t wal_epoch = 0;
    uint32_t extent = SQUFS_SNAP_NONE;
};

class Fs {
public:
    Fs(Image& img, WalEngine& wal);
    // Load the metadata region (after WAL replay when writable) and validate the root.
    int mount();
    bool mounted() const { return mounted_; }

    int create(const std::string& path, uint32_t mode);
    int mkdir(const std::string& path, uint32_t mode);
    int link(const std::string& src, const std::string& dst);
    int unlink(const std::string& path);
    int rename(const std::string& src, const std::string& dst);
    int truncate(const std::string& path, uint64_t size);

    int ls(const std::string& path, std::vector<DirEntryView>& out);
    int stat(const std::string& path, InodeV1& out);

    // Increment 06 (ADR-116): consistency-point snapshot of the current metadata.
    // cas (optional) receives the payload images via put()+snapshot_pin() so a
    // CAS-integrated data path cannot recycle pinned addresses (ADR-113).
    int snapshot_create(const std::string& name, CasStore* cas = nullptr);
    // Snapshots are removed only here — namespace operations never touch them
    // (deletion protection, canon stage 5).
    int snapshot_rm(const std::string& name, CasStore* cas = nullptr);
    int snapshot_list(std::vector<SnapInfo>& out) const;
    // Restore the metadata consistency point: journaled restore, chain cut at
    // the target (newer snapshots are invalidated and their extents freed),
    // WAL erased. Idempotent — a repeated rollback yields the same image.
    int snapshot_rollback(const std::string& name, CasStore* cas = nullptr);

    // Re-validate every loaded structure (checksums, bitmap cross-references, root).
    // Used by tests to prove integrity after each operation.
    int check() const;

    const Bitmap& bitmap() const { return bm_; }
    const InodeTable& inodes() const { return itab_; }
    const MetaLayoutV1& layout() const { return layout_; }
    uint64_t data_offset() const { return data_off_; }

private:
    struct Resolved {
        uint32_t ino = 0;       // inode of the full path
        uint32_t parent = 0;    // inode of the containing directory
        std::string leaf;       // final component (empty when path ends at a directory)
    };
    int resolve(const std::string& path, Resolved& out, bool want_leaf);
    int get_dir(uint32_t ino, Dir*& out);
    int commit();
    int ensure_growth(const Dir& dir, uint32_t entry_bytes);
    static uint32_t entry_flags_for(const InodeV1& ino);

    int load_meta();              // re-import bitmap/inode areas from disk
    int erase_wal_slots();        // zero all txn headers + flush (rollback tail)
    int free_run(uint32_t extent0, uint32_t count); // guarded bitmap free + commit

    Image& img_;
    WalEngine& wal_;
    MetaLayoutV1 layout_{};
    uint64_t data_off_ = 0;
    uint64_t ext_capacity_ = 0;
    Bitmap bm_;
    InodeTable itab_;
    std::map<uint32_t, std::unique_ptr<Dir>> dirs_;
    bool mounted_ = false;
};

} // namespace squfs
