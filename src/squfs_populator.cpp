// squfs-populator: import a directory tree into a SQUFS01 image.
// Integration-wave tool (ADR-2026-12-18-004): prepares root-on-SQUFS volumes
// on the host; the kernel VFS does not lazy-format blank superblocks, so the
// metadata region is initialized here through the user-space Fs/WAL path.
// Hardlinks (st_nlink > 1) become Fs::link entries; symlinks are rejected
// (SQUFS01 rev1 stores only regular files and directories).
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <sys/stat.h>
#include <vector>
#include <dirent.h>
#include <unistd.h>

#include "squfs_image.h"
#include "squfs_wal.h"
#include "squfs_fs.h"
#include "squfs_meta.h"
#include "squfs_dir.h"
#include <sys/random.h>

using namespace squfs;

/* Full SQUFS01-rev1 format of a blank volume (blkdev path): kvolinit writes
 * only the superblocks; the metadata region (bitmap + inode table + root dir
 * quantum) is laid out here, mirroring Image::create but through the Image
 * I/O path (qnx UAPI for block devices). Idempotent: no-op when formatted. */
static int format_blank_volume(Image& img) {
    if (img.info().sb.meta.meta_rev == SQUFS_META_REV1) return 0;
    if (!img.writable()) { std::fprintf(stderr, "format: image not writable\n"); return -1; }
    const uint64_t total_bytes = img.info().sb.total_bytes;
    MetaLayoutV1 layout{};
    if (!meta_compute_layout(total_bytes, 0, layout)) {
        std::fprintf(stderr, "format: meta_compute_layout failed\n");
        return -1;
    }
    SuperblockV1 sb{};
    std::memcpy(sb.magic, SQUFS_MAGIC, 8);
    sb.version = SQUFS_VERSION;
    sb.quantum_bytes = SQUFS_QUANTUM_BYTES;
    sb.extent_bytes = SQUFS_EXTENT_BYTES;
    if (getrandom(sb.uuid, sizeof(sb.uuid), 0) != (ssize_t)sizeof(sb.uuid)) {
        for (size_t i = 0; i < sizeof(sb.uuid); ++i) sb.uuid[i] = static_cast<uint8_t>(0x51 + i);
    }
    sb.total_bytes = total_bytes;
    sb.wal_offset = SQUFS_WAL_OFFSET;
    sb.wal_quanta = SQUFS_WAL_QUANTA;
    sb.meta = layout;
    sb.data_offset = meta_data_offset(layout);
    sb.extent_count = meta_extent_count(total_bytes, layout);
    std::snprintf(sb.label, sizeof(sb.label), "%s", "QNEXROOT");
    sb.seq = 1;
    seal_sb(sb);

    uint8_t q[SQUFS_QUANTUM_BYTES]{};
    std::memcpy(q, &sb, sizeof(sb));
    if (img.write_at(SQUFS_SB_OFFSET_PRIM, q, sizeof(q)) != 0) return -1;
    if (img.write_at(SQUFS_SB_OFFSET_BAK, q, sizeof(q)) != 0) return -1;
    std::memset(q, 0, sizeof(q));
    const uint64_t wal_bytes = static_cast<uint64_t>(SQUFS_WAL_QUANTA) * SQUFS_QUANTUM_BYTES;
    for (uint64_t off = 0; off < wal_bytes; off += SQUFS_QUANTUM_BYTES)
        if (img.write_at(SQUFS_WAL_OFFSET + off, q, sizeof(q)) != 0) return -1;

    const uint64_t now = static_cast<uint64_t>(::time(nullptr));
    for (uint32_t bq = 0; bq < layout.bitmap_quanta; ++bq) {
        BitmapQuantumV1 bmq{};
        std::memcpy(bmq.magic, SQUFS_BM_MAGIC, 8);
        bmq.version = SQUFS_VERSION;
        bmq.quantum_index = bq;
        bmq.base_extent = static_cast<uint64_t>(bq) * SQUFS_BM_CAPACITY;
        bmq.capacity_bits = SQUFS_BM_CAPACITY;
        if (bq == 0) { bmq.bits[0] = 0x01; bmq.used_bits = 1; }
        seal_bitmap_quantum(bmq);
        if (img.write_at(meta_bitmap_base() + static_cast<uint64_t>(bq) * SQUFS_QUANTUM_BYTES,
                         &bmq, sizeof(bmq)) != 0) return -1;
    }
    for (uint32_t iq = 0; iq < layout.inode_quanta; ++iq) {
        InodeV1 table[SQUFS_INODES_PER_QUANT]{};
        if (iq == 0) {
            InodeV1& root = table[SQUFS_INO_ROOT];
            root.state = 1;
            root.mode = S_IFDIR | 0755;
            root.size = 0;
            root.atime = root.mtime = root.ctime = now;
            root.nlink = 1;
            root.extent_count = 1;
            root.extents[0] = 0;
            seal_inode(root);
        }
        if (img.write_at(meta_inode_base(layout) + static_cast<uint64_t>(iq) * SQUFS_QUANTUM_BYTES,
                         table, sizeof(table)) != 0) return -1;
    }
    for (uint32_t dq = 0; dq < SQUFS_QUANTA_PER_EXT; ++dq) {
        DirQuantumV1 rootq{};
        std::memcpy(rootq.magic, SQUFS_DIR_MAGIC, 8);
        rootq.version = SQUFS_VERSION;
        rootq.ino = SQUFS_INO_ROOT;
        seal_dir_quantum(rootq);
        if (img.write_at(sb.data_offset + static_cast<uint64_t>(dq) * SQUFS_QUANTUM_BYTES,
                         &rootq, sizeof(rootq)) != 0) return -1;
    }
    if (img.sync() != 0) return -1;
    std::fprintf(stderr, "format: blank volume formatted (meta rev1, %u bm quanta, %u inode quanta)\n",
                 layout.bitmap_quanta, layout.inode_quanta);
    return 0;
}

static std::string join(const std::string& a, const std::string& b) {
    return a.empty() ? b : a + "/" + b;
}

int main(int argc, char** argv) {
    if (argc != 3) {
        std::fprintf(stderr, "usage: squfs-populator <image> <srcdir>\n");
        return 64;
    }
    std::string err;
    Image img;
    int rc;
    struct stat sst {};
    bool blkdev = ::stat(argv[1], &sst) == 0 && S_ISBLK(sst.st_mode);
    if (blkdev) {
        /* formatting a real partition: the kernel VFS refuses blank (meta_rev=0)
         * volumes, so the metadata region is initialised here via the user-space
         * Fs over the /dev/qnex1 block path (kvolinit must have run first). */
        rc = img.open_qnex_block(argv[1], true, true, err);
        if (rc == 0 && img.info().sb.meta.meta_rev != SQUFS_META_REV1) {
            if (format_blank_volume(img) != 0) { std::fprintf(stderr, "format failed\n"); return 1; }
            img.close();
            rc = img.open_qnex_block(argv[1], true, true, err);
        }
    } else {
        rc = img.open_rw(argv[1], err);
    }
    if (rc != 0) { std::fprintf(stderr, "open %s: %s\n", argv[1], err.c_str()); return 1; }
    WalEngine wal(img);
    Fs fs(img, wal);
    rc = fs.mount();
    if (rc != 0) { std::fprintf(stderr, "fs mount: rc=%d\n", rc); return 1; }
    const uint64_t data_off = fs.data_offset();

    std::map<std::pair<uint64_t, uint64_t>, std::string> links; // (dev,ino) -> first path
    uint64_t n_files = 0, n_dirs = 0, n_quant = 0, n_hard = 0, n_skip = 0;

    // iterative walk, parents first
    std::vector<std::string> stack(1, "");
    while (!stack.empty()) {
        std::string rel = stack.back();
        stack.pop_back();
        std::string abspath = join(argv[2], rel);
        struct stat st {};
        if (lstat(abspath.c_str(), &st) != 0) {
            std::fprintf(stderr, "lstat %s failed\n", abspath.c_str());
            return 1;
        }
        std::string vpath = "/" + rel;
        if (S_ISLNK(st.st_mode)) {
            /* rev1 has no symlinks: a link to a directory materialises as a real
             * directory (target contents are visited elsewhere in the walk); a
             * link to a file is skipped and recorded (runtime userland ships as
             * an archive, see ADR-2026-12-18-004 install profile). */
            struct stat tst {};
            if (stat(abspath.c_str(), &tst) == 0 && S_ISDIR(tst.st_mode)) {
                rc = fs.mkdir(vpath, S_IFDIR | (tst.st_mode & 0777));
                if (rc != 0 && rc != -EEXIST) { std::fprintf(stderr, "mkdir(link) %s: rc=%d\n", vpath.c_str(), rc); return 1; }
                n_dirs++;
            } else {
                std::fprintf(stderr, "skip symlink-to-file: %s\n", vpath.c_str());
                n_skip++;
            }
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            if (!rel.empty()) {
                rc = fs.mkdir(vpath, S_IFDIR | (st.st_mode & 0777));
                if (rc != 0 && rc != -EEXIST) { std::fprintf(stderr, "mkdir %s: rc=%d\n", vpath.c_str(), rc); return 1; }
                n_dirs++;
            }
            DIR* d = opendir(abspath.c_str());
            if (!d) { std::fprintf(stderr, "opendir %s failed\n", abspath.c_str()); return 1; }
            std::vector<std::string> names;
            struct dirent* de;
            while ((de = readdir(d)) != nullptr) {
                std::string n = de->d_name;
                if (n == "." || n == "..") continue;
                names.push_back(n);
            }
            closedir(d);
            for (auto it = names.rbegin(); it != names.rend(); ++it)
                stack.push_back(join(rel, *it));
        } else if (S_ISREG(st.st_mode)) {
            auto key = std::make_pair((uint64_t)st.st_dev, (uint64_t)st.st_ino);
            auto it = links.find(key);
            if (it != links.end()) {
                rc = fs.link(it->second, vpath);
                if (rc != 0) { std::fprintf(stderr, "link %s -> %s: rc=%d\n", it->second.c_str(), vpath.c_str(), rc); return 1; }
                n_hard++;
                continue;
            }
            rc = fs.create(vpath, S_IFREG | (st.st_mode & 0777));
            if (rc != 0) { std::fprintf(stderr, "create %s: rc=%d\n", vpath.c_str(), rc); return 1; }
            links[key] = vpath;
            if (st.st_size > 0) {
                rc = fs.truncate(vpath, (uint64_t)st.st_size);
                if (rc != 0) { std::fprintf(stderr, "truncate %s: rc=%d\n", vpath.c_str(), rc); return 1; }
                InodeV1 ino{};
                rc = fs.stat(vpath, ino);
                if (rc != 0) { std::fprintf(stderr, "stat %s: rc=%d\n", vpath.c_str(), rc); return 1; }
                FILE* f = std::fopen(abspath.c_str(), "rb");
                if (!f) { std::fprintf(stderr, "open %s failed\n", abspath.c_str()); return 1; }
                uint64_t nq = ((uint64_t)st.st_size + SQUFS_QUANTUM_BYTES - 1) / SQUFS_QUANTUM_BYTES;
                for (uint64_t q = 0; q < nq; q++) {
                    uint8_t buf[SQUFS_QUANTUM_BYTES];
                    uint64_t chunk = (uint64_t)st.st_size - q * SQUFS_QUANTUM_BYTES;
                    if (chunk > SQUFS_QUANTUM_BYTES) chunk = SQUFS_QUANTUM_BYTES;
                    std::memset(buf, 0, sizeof(buf));
                    if (std::fread(buf, 1, (size_t)chunk, f) != (size_t)chunk) {
                        std::fprintf(stderr, "read %s q%llu failed\n", abspath.c_str(), (unsigned long long)q);
                        return 1;
                    }
                    if (q / SQUFS_QUANTA_PER_EXT >= ino.extent_count) continue; // hole reads as zeros
                    uint32_t ext = ino.extents[q / SQUFS_QUANTA_PER_EXT];
                    uint64_t off = data_off + (uint64_t)ext * SQUFS_EXTENT_BYTES +
                                   (q % SQUFS_QUANTA_PER_EXT) * SQUFS_QUANTUM_BYTES;
                    rc = img.write_at(off, buf, SQUFS_QUANTUM_BYTES);
                    if (rc != 0) { std::fprintf(stderr, "write %s q%llu: rc=%d\n", vpath.c_str(), (unsigned long long)q, rc); return 1; }
                    n_quant++;
                }
                std::fclose(f);
            }
            n_files++;
        } else {
            std::fprintf(stderr, "unsupported file type: %s\n", vpath.c_str());
            return 1;
        }
    }
    rc = fs.check();
    std::fprintf(stderr, "populated: files=%llu dirs=%llu hardlinks=%llu quanta=%llu fs.check=%d\n",
                 (unsigned long long)n_files, (unsigned long long)n_dirs,
                 (unsigned long long)n_hard, (unsigned long long)n_quant, rc);
    return rc == 0 ? 0 : 1;
}
