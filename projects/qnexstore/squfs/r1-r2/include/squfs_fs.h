// SPDX-License-Identifier: GPL-3.0
// Increment R1-R2-04: SQUFS01 metadata-rev1 namespace manager.
// Every namespace operation mutates in-memory structures and persists them as one
// WAL_TYPE_META transaction (PREPARED -> COMMITTED -> APPLIED); recovery replays
// committed transactions idempotently (see ADR-109).
#pragma once
#include "squfs_bitmap.h"
#include "squfs_dir.h"
#include "squfs_inode.h"
#include "squfs_wal.h"
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace squfs {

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
