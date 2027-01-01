// SPDX-License-Identifier: GPL-3.0
#include "squfs01.h"
#include "squfs_image.h"
#include "squfs_wal.h"
#include "squfs_verify.h"
#include "squfs_probe.h"
#include "squfs_fs.h"
#include "squfs_meta.h"
#include "squfs_torus.h"
#include "squfs_cas.h"
#include "squfs_pqc.h"
#include "squfs_crypto.h"
#include "qnex_abi.h"
#include "squfs_qmem.h"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace squfs;

static void usage(std::ostream& os) {
    os << "squfs (SQUFS01 Increment R1-R2-06, synthetic regular-file images only)\n"
       << "Usage:\n"
       << "  squfs mkimg <image> --size <bytes|KiB|MiB|GiB> [--label <text>] [--inodes <N>]\n"
       << "  squfs kvolinit <blkdev> --size <bytes|KiB|MiB|GiB> [--label <text>]   (disposable VM via /dev/qnex)\n"
       << "  squfs write <image|blkdev> --offset <bytes> --file <input> [--len <8192|65536>] [--crash-at <1..8>] [--via-qnex]\n"
       << "      (offset must be >= 1 MiB data floor (SQUFS_DATA_OFFSET); 8 KiB (len 8192) / 64 KiB (len 65536) aligned;\n"
       << "       offsets below the data floor are the metadata/WAL region -> EINVAL)\n"
       << "  squfs read <image|blkdev> --offset <bytes> [--len <bytes>] [--out <file>] [--via-qnex]\n"
       << "  squfs read <image> --snap <name> <path> [--offset <bytes>] [--len <bytes>] [--out <file>]\n"
       << "  squfs sync <image|blkdev> [--via-qnex]\n"
       << "  squfs verify <image|blkdev> [--json] [--via-qnex]\n"
       << "  squfs create <image> <path> [--mode <octal>]   (namespace, metadata rev1)\n"
       << "  squfs mkdir <image> <path> [--mode <octal>]\n"
       << "  squfs link <image> <src> <dst>\n"
       << "  squfs unlink <image> <path>\n"
       << "  squfs rename <image> <src> <dst>\n"
       << "  squfs truncate <image> <path> --size <bytes>\n"
       << "  squfs ls <image> <dir> [--snap <name>]   (live, or read-only from a snapshot)\n"
       << "  squfs stat <image> <path>\n"
       << "  squfs snapshot <image> <name>    (create consistency point, ADR-116)\n"
       << "  squfs snapshot <image>           (list snapshots, newest first)\n"
       << "  squfs snapshot rm <image> <name> (remove; snapshots never auto-delete)\n"
       << "  squfs rollback <image> <name>    (restore metadata to the snapshot, idempotent)\n"
       << "  squfs probe [--image <image>] [--system] [--sysfs-root <dir>] [--mountinfo <file>]\n"
       << "  squfs abi-check [--dev <path>] [--features <hex-mask>]\n"
       << "  squfs qmem-selftest   (QNEXQMEM GF(2) core: quorum, heal, teleport, snapshot)\n"
       << "  squfs tele-selftest   (torus + reference teleportation, canon E.2.2 v1)\n"
       << "  squfs pqc-selftest    (SQKEM golden KAT + PQBC beacon + transport loopback)\n"
       << "  squfs cas-bench <file>   (CAS over 8 KiB quanta; short tail zero-padded; JSON report)\n"
       << "Namespace commands exit with the errno value on failure (2=ENOENT, 17=EEXIST,\n"
       << "22=EINVAL, 28=ENOSPC, 30=EROFS, 5=EIO, 1=EPERM).\n";
}

static bool parse_u64(const std::string& s, uint64_t& out) {
    if (s.empty() || s[0] == '-') return false;
    char* end = nullptr;
    errno = 0;
    unsigned long long v = std::strtoull(s.c_str(), &end, 0);
    if (errno != 0 || !end || *end != '\0') return false;
    out = static_cast<uint64_t>(v);
    return true;
}

static bool parse_size(const std::string& s, uint64_t& out) {
    if (s.empty()) return false;
    std::string num = s;
    uint64_t mult = 1;
    auto ends = [&](const char* suf) {
        size_t n = std::strlen(suf);
        return s.size() > n && s.compare(s.size() - n, n, suf) == 0;
    };
    if (ends("KiB")) { mult = 1024ULL; num = s.substr(0, s.size() - 3); }
    else if (ends("MiB")) { mult = 1024ULL * 1024; num = s.substr(0, s.size() - 3); }
    else if (ends("GiB")) { mult = 1024ULL * 1024 * 1024; num = s.substr(0, s.size() - 3); }
    uint64_t v = 0;
    if (!parse_u64(num, v)) return false;
    if (v > UINT64_MAX / mult) return false;
    out = v * mult;
    return true;
}

static std::map<std::string, std::string> parse_flags(int argc, char** argv, int start, bool& ok) {
    std::map<std::string, std::string> m;
    ok = true;
    for (int i = start; i < argc; ++i) {
        std::string k = argv[i];
        if (k.rfind("--", 0) != 0) { ok = false; return m; }
        if (k == "--json" || k == "--system" || k == "--local" || k == "--via-qnex") { m[k] = "1"; continue; }
        if (i + 1 >= argc) { ok = false; return m; }
        m[k] = argv[++i];
    }
    return m;
}

static int cmd_mkimg(int argc, char** argv) {
    if (argc < 3) { usage(std::cerr); return 64; }
    bool ok = false;
    auto f = parse_flags(argc, argv, 2, ok);
    uint64_t size = 0;
    uint64_t inodes = 0;
    if (!ok || !f.count("--size") || !parse_size(f["--size"], size) ||
        (f.count("--inodes") && !parse_u64(f["--inodes"], inodes))) {
        std::cerr << "mkimg: invalid or missing --size\n";
        return 64;
    }
    std::string err;
    int rc = Image::create(argv[1], size, f.count("--label") ? f["--label"] : "squfs01", err,
                           static_cast<uint32_t>(inodes));
    if (rc != 0) {
        std::cerr << "mkimg: " << err << " (rc=" << rc << ")\n";
        return 1;
    }
    std::cout << "created SQUFS01 image (metadata rev1): " << argv[1] << " size=" << size
              << " quantum=" << SQUFS_QUANTUM_BYTES << " extent=" << SQUFS_EXTENT_BYTES << "\n";
    return 0;
}

static int cmd_genpattern(int argc, char** argv) {
    bool ok = false;
    auto f = parse_flags(argc, argv, 1, ok);
    uint64_t len = 0, seed = 1;
    if (!ok || !f.count("--len") || !f.count("--out") ||
        !parse_size(f["--len"], len) || (f.count("--seed") && !parse_u64(f["--seed"], seed))) {
        std::cerr << "genpattern: --len <bytes> --out <file> [--seed <N>] required\n";
        return 64;
    }
    std::vector<uint8_t> buf(len);
    uint32_t x = static_cast<uint32_t>(seed ? seed : 0x9e3779b9u);
    for (uint64_t i = 0; i < len; ++i) {
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        buf[i] = static_cast<uint8_t>(x & 0xff);
    }
    if (f.count("--prefix")) {
        const std::string& p = f["--prefix"];
        std::memcpy(buf.data(), p.data(), std::min<uint64_t>(p.size(), len));
    }
    std::ofstream out(f["--out"], std::ios::binary);
    out.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(len));
    return out ? 0 : 1;
}

static int cmd_kvolinit(int argc, char** argv) {
    if (argc < 2) { usage(std::cerr); return 64; }
    bool ok = false;
    auto f = parse_flags(argc, argv, 2, ok);
    uint64_t size = 0;
    if (!ok || !f.count("--size") || !parse_size(f["--size"], size)) {
        std::cerr << "kvolinit: invalid or missing --size\n";
        return 64;
    }
    Image img;
    std::string err;
    int rc = img.open_qnex_block(argv[1], true, true, err);
    if (rc != 0) { std::cerr << "kvolinit: " << err << " (rc=" << rc << ")\n"; return 1; }
    if (size != img.info().sb.total_bytes) {
        std::cerr << "kvolinit: --size " << size << " != device bytes " << img.info().sb.total_bytes << "\n";
        return 64;
    }
    rc = img.init_superblocks(size, f.count("--label") ? f["--label"] : "squfs01-qnex", err);
    if (rc != 0) { std::cerr << "kvolinit: " << err << "\n"; return 1; }
    std::cout << "kvolinit ok: " << argv[1] << " bytes=" << size << " via /dev/qnex epoch=" << img.epoch() << "\n";
    return 0;
}

static int cmd_write(int argc, char** argv) {
    if (argc < 3) { usage(std::cerr); return 64; }
    bool ok = false;
    auto f = parse_flags(argc, argv, 2, ok);
    uint64_t offset = 0, len = SQUFS_QUANTUM_BYTES;
    if (!ok || !f.count("--offset") || !f.count("--file") ||
        !parse_u64(f["--offset"], offset) ||
        (f.count("--len") && !parse_size(f["--len"], len))) {
        std::cerr << "write: invalid arguments\n";
        return 64;
    }
    if (len != SQUFS_QUANTUM_BYTES && len != SQUFS_EXTENT_BYTES) {
        std::cerr << "write: --len must be strictly 8192 (8 KiB) or 65536 (64 KiB)\n";
        return 64;
    }
    std::ifstream in(f["--file"], std::ios::binary);
    if (!in) { std::cerr << "write: cannot open input file\n"; return 1; }
    std::vector<uint8_t> buf(len, 0);
    in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(len));
    if (in.gcount() != static_cast<std::streamsize>(len)) {
        std::cerr << "write: input file shorter than requested length\n";
        return 1;
    }

    Image img;
    std::string err;
    int rc = f.count("--via-qnex") ? img.open_qnex_block(argv[1], true, false, err) : img.open_rw(argv[1], err);
    if (rc != 0) { std::cerr << "write: " << err << "\n"; return 1; }
    WalEngine wal(img);
    int crash_at = f.count("--crash-at") ? std::atoi(f["--crash-at"].c_str()) : 0;
    if (crash_at >= 1 && crash_at <= 8) {
        wal.set_fault_hook([crash_at](FaultPoint p) {
            if (static_cast<int>(p) == crash_at) {
                std::cerr << "FAULT INJECTED at point " << crash_at << "\n";
                std::_Exit(1);
            }
            return false;
        });
    }
    if (len == SQUFS_QUANTUM_BYTES) {
        if ((offset % SQUFS_QUANTUM_BYTES) != 0) { std::cerr << "write: offset not 8 KiB aligned\n"; return 64; }
        rc = wal.write_quantum(offset, buf.data());
    } else {
        if ((offset % SQUFS_EXTENT_BYTES) != 0) { std::cerr << "write: offset not 64 KiB aligned\n"; return 64; }
        rc = wal.write_extent(offset, buf.data(), 0xff);
    }
    if (rc != 0) { std::cerr << "write: failed rc=" << rc << "\n"; return 1; }
    std::cout << "acked seq=" << (wal.next_seq() - 1) << " offset=" << offset << " len=" << len << "\n";
    return 0;
}

static int ns_fail(const char* op, int rc); // defined below; used by cmd_read --snap

static int cmd_read(int argc, char** argv) {
    if (argc < 3) { usage(std::cerr); return 64; }
    // Increment 06 (ADR-116): `read <img> --snap <name> <path>` serves file
    // bytes from a snapshot's read-only namespace view.
    for (int i = 2; i < argc; ++i) {
        if (std::string(argv[i]) == "--snap") {
            if (i + 2 >= argc) { usage(std::cerr); return 64; }
            const std::string snap = argv[i + 1];
            const std::string path = argv[i + 2];
            uint64_t offset = 0, len = UINT64_MAX;
            for (int j = 2; j < argc; ++j) {
                if (std::string(argv[j]) == "--offset" && j + 1 < argc) {
                    if (!parse_u64(argv[j + 1], offset)) { std::cerr << "read: bad --offset\n"; return 64; }
                }
                if (std::string(argv[j]) == "--len" && j + 1 < argc) {
                    if (!parse_size(argv[j + 1], len)) { std::cerr << "read: bad --len\n"; return 64; }
                }
            }
            const char* out_path = nullptr;
            for (int j = 2; j + 1 < argc; ++j)
                if (std::string(argv[j]) == "--out") out_path = argv[j + 1];
            Image img;
            std::string err;
            int rc = img.open_ro(argv[1], err);
            if (rc != 0) return ns_fail("read", rc);
            SnapshotView view;
            rc = view.open(img, snap);
            if (rc != 0) return ns_fail("read", rc);
            InodeV1 st{};
            rc = view.stat(path, st);
            if (rc != 0) return ns_fail("read", rc);
            if (offset >= st.size) { std::cerr << "read: offset beyond EOF\n"; return 64; }
            std::vector<uint8_t> buf(
                static_cast<size_t>(std::min<uint64_t>(len, st.size - offset)));
            rc = view.read(path, offset, buf);
            if (rc != 0) return ns_fail("read", rc);
            if (out_path) {
                std::ofstream out(out_path, std::ios::binary);
                out.write(reinterpret_cast<const char*>(buf.data()),
                          static_cast<std::streamsize>(buf.size()));
                if (!out) { std::cerr << "read: cannot write output file\n"; return 1; }
            } else {
                std::cout.write(reinterpret_cast<const char*>(buf.data()),
                                static_cast<std::streamsize>(buf.size()));
            }
            return 0;
        }
    }
    bool ok = false;
    auto f = parse_flags(argc, argv, 2, ok);
    uint64_t offset = 0, len = SQUFS_QUANTUM_BYTES;
    if (!ok || !f.count("--offset") || !parse_u64(f["--offset"], offset) ||
        (f.count("--len") && !parse_size(f["--len"], len)) || (len % SQUFS_QUANTUM_BYTES) != 0) {
        std::cerr << "read: invalid arguments (length must be a multiple of 8192)\n";
        return 64;
    }
    Image img;
    std::string err;
    int orc = f.count("--via-qnex") ? img.open_qnex_block(argv[1], false, false, err) : img.open_ro(argv[1], err);
    if (orc != 0) { std::cerr << "read: " << err << "\n"; return 1; }
    if (offset + len > img.info().sb.total_bytes) { std::cerr << "read: out of bounds\n"; return 1; }
    std::vector<uint8_t> buf(len);
    if (img.read_at(offset, buf.data(), len) != 0) { std::cerr << "read: I/O error\n"; return 1; }
    if (f.count("--out")) {
        std::ofstream out(f["--out"], std::ios::binary);
        out.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(len));
    } else {
        std::cout.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(len));
    }
    return 0;
}

static int cmd_sync(int argc, char** argv) {
    if (argc < 2) { usage(std::cerr); return 64; }
    bool via_qnex = false;
    for (int i = 2; i < argc; ++i) if (std::string(argv[i]) == "--via-qnex") via_qnex = true;
    Image img;
    std::string err;
    int orc = via_qnex ? img.open_qnex_block(argv[1], true, false, err) : img.open_rw(argv[1], err);
    if (orc != 0) { std::cerr << "sync: " << err << "\n"; return 1; }
    WalEngine wal(img);
    ReplayStats st{};
    int rc = wal.replay(&st);
    if (rc == 0) rc = wal.sync();
    if (rc != 0) { std::cerr << "sync: replay/sync failed rc=" << rc << "\n"; return 1; }
    std::cout << "sync ok: applied_now=" << st.applied_now << " prepared_ignored=" << st.prepared_ignored
              << " invalid_headers=" << st.invalid_headers << "\n";
    return 0;
}

static int cmd_verify(int argc, char** argv) {
    if (argc < 2) { usage(std::cerr); return 64; }
    VerifyReport rep;
    bool json = false, via_qnex = false;
    for (int i = 2; i < argc; ++i) {
        if (std::string(argv[i]) == "--json") json = true;
        if (std::string(argv[i]) == "--via-qnex") via_qnex = true;
    }
    int rc = verify_image_ro(argv[1], rep, via_qnex);
    if (json) {
        std::cout << rep.to_json();
    } else {
        std::cout << "verify: ok=" << (rep.ok ? "yes" : "no")
                  << " primary=" << static_cast<int>(rep.primary_status)
                  << " backup=" << static_cast<int>(rep.backup_status)
                  << " used_backup=" << (rep.used_backup ? "yes" : "no")
                  << " geometry=" << rep.quantum_bytes << "/" << rep.extent_bytes
                  << " extents_nonzero=" << rep.extents_nonzero
                  << " quanta_nonzero=" << rep.quanta_nonzero
                  << " wal{empty=" << rep.wal_empty << ",prepared=" << rep.wal_prepared
                  << ",committed_pending=" << rep.wal_committed_pending << ",applied=" << rep.wal_applied
                  << ",invalid=" << rep.wal_invalid_headers << ",payload_err=" << rep.wal_payload_errors << "}";
        if (!rep.error.empty()) std::cout << " error=\"" << rep.error << "\"";
        std::cout << "\n";
    }
    return rc == 0 ? 0 : (rc == 2 ? 2 : 1);
}

static int cmd_probe(int argc, char** argv) {
    bool ok = false;
    auto f = parse_flags(argc, argv, 1, ok);
    if (!ok) { usage(std::cerr); return 64; }
    ProbeOptions opt;
    opt.image_path = f.count("--image") ? f["--image"] : "";
    opt.scan_system = f.count("--system") > 0;
    if (f.count("--sysfs-root")) { opt.sysfs_root = f["--sysfs-root"]; opt.scan_system = true; }
    if (f.count("--mountinfo")) { opt.mountinfo_path = f["--mountinfo"]; opt.scan_system = true; }
    std::cout << probe_json(opt);
    return 0;
}

static int cmd_cas_bench(int argc, char** argv) {
    if (argc < 2) { usage(std::cerr); return 64; }
    std::ifstream in(argv[1], std::ios::binary);
    if (!in) { std::cerr << "cas-bench: cannot open input file: " << argv[1] << "\n"; return 1; }
    CasStore store;
    std::vector<uint8_t> buf(SQUFS_QUANTUM_BYTES, 0);
    uint64_t input_bytes = 0;
    for (;;) {
        in.read(reinterpret_cast<char*>(buf.data()), SQUFS_QUANTUM_BYTES);
        const std::streamsize got = in.gcount();
        if (got <= 0) break;
        if (got < static_cast<std::streamsize>(SQUFS_QUANTUM_BYTES))
            std::memset(buf.data() + got, 0, SQUFS_QUANTUM_BYTES - static_cast<size_t>(got));
        CasAddr addr;
        if (!store.put(buf.data(), SQUFS_QUANTUM_BYTES, addr)) {
            std::cerr << "cas-bench: put failed\n";
            return 1;
        }
        input_bytes += SQUFS_QUANTUM_BYTES;
    }
    const CasStats st = store.stats();
    const uint64_t stored = store.stored_bytes();
    const double ratio = stored > 0 ? static_cast<double>(input_bytes) / static_cast<double>(stored) : 0.0;
    const double stribog_ms = static_cast<double>(st.stribog_ns) / 1.0e6;
    std::ostringstream os;
    os << std::fixed << std::setprecision(6)
       << "{\n"
       << "  \"schema\": \"squfs-cas-bench/1\",\n"
       << "  \"input_bytes\": " << input_bytes << ",\n"
       << "  \"stored_bytes\": " << stored << ",\n"
       << "  \"dedup_ratio\": " << ratio << ",\n"
       << "  \"zero_elided\": " << st.zero_elided << ",\n"
       << "  \"operator_hits\": " << st.operator_hits << ",\n"
       << std::setprecision(3)
       << "  \"stribog_time_ms\": " << stribog_ms << "\n"
       << "}\n";
    std::cout << os.str();
    return 0;
}

static int cmd_abi_check(int argc, char** argv) {
    bool ok = false;
    auto f = parse_flags(argc, argv, 1, ok);
    if (!ok) { usage(std::cerr); return 64; }
    uint64_t feats = QNEX_FEAT_QMEM_MAP | QNEX_FEAT_SQUFS01;
    if (f.count("--features") && !parse_u64(f["--features"], feats)) return 64;
    std::string dev = f.count("--dev") ? f["--dev"] : QNEX_DEV_PATH;
    qnex_abi_hello h{};
    int rc = abi_negotiate_dev(dev, feats, h);
    std::cout << "{\n  \"schema\": \"qnex-abi-check/1\",\n"
              << "  \"device\": \"" << dev << "\",\n"
              << "  \"rc\": " << rc << ",\n"
              << "  \"kernel_features\": " << h.kernel_features << ",\n"
              << "  \"accepted_features\": " << h.accepted_features << ",\n"
              << "  \"active_data_path\": \"" << (h.active_data_path == QNEX_DATA_PATH_KERNEL ? "kernel" : "none") << "\"\n}\n";
    return rc == 0 ? 0 : 1;
}

static int ns_open_fs(const std::string& path, bool need_write, Image& img,
                      std::unique_ptr<WalEngine>& wal, std::unique_ptr<Fs>& fs) {
    std::string err;
    int rc;
    if (need_write) {
        struct stat st{};
        if (::stat(path.c_str(), &st) != 0) return -ENOENT;
        if (::access(path.c_str(), W_OK) != 0) return -EROFS;
        rc = img.open_rw(path, err);
        if (rc == -EACCES || rc == -EPERM || rc == -EROFS) return -EROFS;
    } else {
        rc = img.open_ro(path, err);
    }
    if (rc != 0) return rc; // -ENOENT / -EINVAL / -EIO
    wal = std::make_unique<WalEngine>(img);
    fs = std::make_unique<Fs>(img, *wal);
    return fs->mount(); // -EINVAL (not metadata rev1) / -EIO (corrupt metadata)
}

static int ns_fail(const char* op, int rc) {
    int e = rc < 0 ? -rc : rc;
    std::cerr << op << ": " << std::strerror(e) << " (errno=" << e << ")\n";
    return e;
}

static bool parse_mode(const std::string& s, uint32_t& out) {
    if (s.empty()) return false;
    char* end = nullptr;
    errno = 0;
    unsigned long v = ::strtoul(s.c_str(), &end, 8);
    if (errno != 0 || !end || *end != '\0' || v > 07777) return false;
    out = static_cast<uint32_t>(v);
    return true;
}

static int cmd_create(int argc, char** argv) {
    if (argc < 3) { usage(std::cerr); return 64; }
    bool ok = false;
    auto f = parse_flags(argc, argv, 3, ok);
    uint32_t mode = 0644;
    if (!ok || (f.count("--mode") && !parse_mode(f["--mode"], mode))) {
        std::cerr << "create: invalid arguments\n";
        return 64;
    }
    Image img;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
    int rc = ns_open_fs(argv[1], true, img, wal, fs);
    if (rc != 0) return ns_fail("create", rc);
    rc = fs->create(argv[2], mode);
    if (rc != 0) return ns_fail("create", rc);
    std::cout << "create ok: " << argv[2] << "\n";
    return 0;
}

static int cmd_mkdir(int argc, char** argv) {
    if (argc < 3) { usage(std::cerr); return 64; }
    bool ok = false;
    auto f = parse_flags(argc, argv, 3, ok);
    uint32_t mode = 0755;
    if (!ok || (f.count("--mode") && !parse_mode(f["--mode"], mode))) {
        std::cerr << "mkdir: invalid arguments\n";
        return 64;
    }
    Image img;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
    int rc = ns_open_fs(argv[1], true, img, wal, fs);
    if (rc != 0) return ns_fail("mkdir", rc);
    rc = fs->mkdir(argv[2], mode);
    if (rc != 0) return ns_fail("mkdir", rc);
    std::cout << "mkdir ok: " << argv[2] << "\n";
    return 0;
}

static int cmd_link(int argc, char** argv) {
    if (argc < 4) { usage(std::cerr); return 64; }
    Image img;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
    int rc = ns_open_fs(argv[1], true, img, wal, fs);
    if (rc != 0) return ns_fail("link", rc);
    rc = fs->link(argv[2], argv[3]);
    if (rc != 0) return ns_fail("link", rc);
    std::cout << "link ok: " << argv[3] << " -> " << argv[2] << "\n";
    return 0;
}

static int cmd_unlink(int argc, char** argv) {
    if (argc < 3) { usage(std::cerr); return 64; }
    Image img;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
    int rc = ns_open_fs(argv[1], true, img, wal, fs);
    if (rc != 0) return ns_fail("unlink", rc);
    rc = fs->unlink(argv[2]);
    if (rc != 0) return ns_fail("unlink", rc);
    std::cout << "unlink ok: " << argv[2] << "\n";
    return 0;
}

static int cmd_rename(int argc, char** argv) {
    if (argc < 4) { usage(std::cerr); return 64; }
    Image img;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
    int rc = ns_open_fs(argv[1], true, img, wal, fs);
    if (rc != 0) return ns_fail("rename", rc);
    rc = fs->rename(argv[2], argv[3]);
    if (rc != 0) return ns_fail("rename", rc);
    std::cout << "rename ok: " << argv[2] << " -> " << argv[3] << "\n";
    return 0;
}

static int cmd_truncate(int argc, char** argv) {
    if (argc < 3) { usage(std::cerr); return 64; }
    bool ok = false;
    auto f = parse_flags(argc, argv, 3, ok);
    uint64_t size = 0;
    if (!ok || !f.count("--size") || !parse_size(f["--size"], size)) {
        std::cerr << "truncate: --size <bytes> required\n";
        return 64;
    }
    Image img;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
    int rc = ns_open_fs(argv[1], true, img, wal, fs);
    if (rc != 0) return ns_fail("truncate", rc);
    rc = fs->truncate(argv[2], size);
    if (rc != 0) return ns_fail("truncate", rc);
    std::cout << "truncate ok: " << argv[2] << " size=" << size << "\n";
    return 0;
}

static int cmd_ls(int argc, char** argv) {
    if (argc < 3) { usage(std::cerr); return 64; }
    bool ok = false;
    auto f = parse_flags(argc, argv, 3, ok);
    if (!ok) { std::cerr << "ls: invalid arguments\n"; return 64; }
    const std::string snap = f.count("--snap") ? f["--snap"] : "";
    if (!snap.empty()) {
        // Increment 06 (ADR-116): read-only namespace view over the snapshot
        // payload; the image is opened read-only.
        Image img;
        std::string err;
        int rc = img.open_ro(argv[1], err);
        if (rc != 0) return ns_fail("ls", rc);
        SnapshotView view;
        rc = view.open(img, snap);
        if (rc != 0) return ns_fail("ls", rc);
        std::vector<DirEntryView> entries;
        rc = view.ls(argv[2], entries);
        if (rc != 0) return ns_fail("ls", rc);
        for (const DirEntryView& e : entries)
            std::cout << "ino=" << e.ino << " flags=" << e.flags << " name=" << e.name << "\n";
        return 0;
    }
    Image img;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
    int rc = ns_open_fs(argv[1], false, img, wal, fs);
    if (rc != 0) return ns_fail("ls", rc);
    std::vector<DirEntryView> entries;
    rc = fs->ls(argv[2], entries);
    if (rc != 0) return ns_fail("ls", rc);
    for (const DirEntryView& e : entries)
        std::cout << "ino=" << e.ino << " flags=" << e.flags << " name=" << e.name << "\n";
    return 0;
}

static int snap_create(const char* img_path, const char* name) {
    Image img;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
    int rc = ns_open_fs(img_path, true, img, wal, fs);
    if (rc != 0) return ns_fail("snapshot", rc);
    rc = fs->snapshot_create(name);
    if (rc != 0) return ns_fail("snapshot", rc);
    std::cout << "snapshot ok: " << name << "\n";
    return 0;
}

static int snap_list(const char* img_path) {
    Image img;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
    int rc = ns_open_fs(img_path, false, img, wal, fs);
    if (rc != 0) return ns_fail("snapshot", rc);
    std::vector<SnapInfo> list;
    rc = fs->snapshot_list(list);
    if (rc != 0) return ns_fail("snapshot", rc);
    for (const SnapInfo& s : list)
        std::cout << "name=" << s.name << " created=" << s.created_unix
                  << " wal_epoch=" << s.wal_epoch << "\n";
    return 0;
}

static int cmd_snapshot(int argc, char** argv) {
    // squfs snapshot <img> <name>    — create a consistency point
    // squfs snapshot <img> [ls]      — list snapshots, newest first
    // squfs snapshot rm <img> <name> — remove (snapshots never auto-delete)
    if (argc < 2) { usage(std::cerr); return 64; }
    if (std::string(argv[1]) == "rm") {
        if (argc != 4) { usage(std::cerr); return 64; }
        Image img;
        std::unique_ptr<WalEngine> wal;
        std::unique_ptr<Fs> fs;
        int rc = ns_open_fs(argv[2], true, img, wal, fs);
        if (rc != 0) return ns_fail("snapshot rm", rc);
        rc = fs->snapshot_rm(argv[3]);
        if (rc != 0) return ns_fail("snapshot rm", rc);
        std::cout << "snapshot rm ok: " << argv[3] << "\n";
        return 0;
    }
    if (std::string(argv[1]) == "ls") {
        if (argc != 3) { usage(std::cerr); return 64; }
        return snap_list(argv[2]);
    }
    if (argc == 3) return snap_create(argv[1], argv[2]);
    if (argc == 2) return snap_list(argv[1]);
    usage(std::cerr);
    return 64;
}

static int cmd_rollback(int argc, char** argv) {
    if (argc < 3) { usage(std::cerr); return 64; }
    Image img;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
    int rc = ns_open_fs(argv[1], true, img, wal, fs);
    if (rc != 0) return ns_fail("rollback", rc);
    rc = fs->snapshot_rollback(argv[2]);
    if (rc != 0) return ns_fail("rollback", rc);
    std::cout << "rollback ok: " << argv[2] << "\n";
    return 0;
}

static int cmd_stat(int argc, char** argv) {
    if (argc < 3) { usage(std::cerr); return 64; }
    Image img;
    std::unique_ptr<WalEngine> wal;
    std::unique_ptr<Fs> fs;
    int rc = ns_open_fs(argv[1], false, img, wal, fs);
    if (rc != 0) return ns_fail("stat", rc);
    InodeV1 ino{};
    rc = fs->stat(argv[2], ino);
    if (rc != 0) return ns_fail("stat", rc);
    std::cout << "ino=" << argv[2]
              << " mode=0" << std::oct << (ino.mode & 07777) << std::dec
              << " type=" << (((ino.mode & S_IFMT) == S_IFDIR) ? "dir" : "reg")
              << " size=" << ino.size
              << " uid=" << ino.uid << " gid=" << ino.gid
              << " nlink=" << ino.nlink
              << " extents=" << ino.extent_count
              << " atime=" << ino.atime << " mtime=" << ino.mtime << " ctime=" << ino.ctime << "\n";
    return 0;
}
static int cmd_qmem_selftest(int argc, char** argv) {
    (void)argc; (void)argv;
    namespace qm = squfs::qmem;
    qm::Qmem q(2);
    const size_t total = (size_t)q.capacity_lanes() * qm::DUPLET_BYTES;  // 65536
    std::vector<uint8_t> data(total), back(total, 0);
    for (size_t i = 0; i < total; ++i) data[i] = (uint8_t)((i * 31 + (i >> 8) * 17 + 7) & 0xff);
    int slots = q.store(data.data(), data.size(), 0x1);
    std::cout << "QMEM-STORE slots=" << slots << "\n";
    int v0 = q.verify();
    std::cout << "QMEM-VERIFY bad=" << v0 << "\n";
    q.corrupt(2, 10);
    q.corrupt(5, 100);
    q.corrupt(8, 500);
    q.corrupt_both(777);
    int v1 = q.verify();
    std::cout << "QMEM-CORRUPTED bad=" << v1 << "\n";
    int healed = q.heal();
    std::cout << "QMEM-HEAL healed=" << healed << "\n";
    int v2 = q.verify();
    std::cout << "QMEM-VERIFY-AFTER-HEAL bad=" << v2 << "\n";
    q.fetch(back.data(), back.size());
    bool intact = std::memcmp(back.data(), data.data(), total) == 0;
    std::cout << "QMEM-FETCH " << (intact ? "DATA-INTACT" : "DATA-CORRUPT") << "\n";
    q.teleport(10, 0x2, 0);
    std::cout << "QMEM-TELEPORT slot=10 owner=0x" << std::hex << q.owner() << std::dec
              << " epoch=" << q.epoch() << "\n";

    char tmpl[] = "/tmp/squfs-qmem-selftest-XXXXXX";
    const char* dtmp = mkdtemp(tmpl);
    if (!dtmp) { std::cerr << "qmem-selftest: mkdtemp failed\n"; return 1; }
    std::string snap = std::string(dtmp) + "/q.snp";
    int src = q.snapshot_save(snap);
    qm::Qmem r(2);
    int lrc = r.snapshot_load(snap);
    std::vector<uint8_t> rback(total, 0);
    bool s_intact = lrc == 0 && r.verify() == 0 && r.epoch() == q.epoch() && r.owner() == q.owner() &&
                    r.fetch(rback.data(), rback.size()) == (int)total &&
                    std::memcmp(rback.data(), data.data(), total) == 0;
    ::unlink(snap.c_str());
    ::rmdir(dtmp);
    std::cout << "QMEM-SNAPSHOT save_rc=" << src << " load_rc=" << lrc << " "
              << (s_intact ? "SNAPSHOT-INTACT" : "SNAPSHOT-CORRUPT") << "\n";

    bool ok = slots == q.capacity_lanes() && v0 == 0 && v1 == 12 && healed == 4 && v2 == 0 &&
              intact && q.owner() == 0x2 && src == 0 && s_intact;
    std::cout << "QMEM-SELFTEST " << (ok ? "PASS" : "FAIL") << "\n";
    return ok ? 0 : 1;
}
static int cmd_tele_selftest(int argc, char** argv) {
    (void)argc; (void)argv;
    /* Golden SP^n for the probe scenario below, from tests/diff/qtafs-golden.json
     * (torus.spn_acc_n1_base_coord_1_2_3). Cross-checked by test_torus_tele. */
    const uint64_t golden_spn_n1 = 0xc6c54e33c4d5bf4aULL;
    const uint64_t salt = 0x514e4558ULL;
    const double state[SQUFS_TORUS_MAX_DIM] = {0.3, -0.4, 0.5, 0.2, -0.1, 0.6, 0.0, 0.25};

    /* 1. torus init, dims 16^3 (qtafs QNEX_IOC_TORUS_SET) */
    Torus t;
    uint32_t dims[SQUFS_TORUS_MAX_DIM] = {16, 16, 16, 0, 0, 0, 0, 0};
    if (torus_configure(t, 3, dims) != 0) {
        std::cerr << "TELE-RESULT status=FAIL stage=torus-set\n";
        return 1;
    }
    std::cout << "TELE-INIT ndim=3 dims=16,16,16 modulus=" << t.modulus << "\n";

    /* 2. push the canonical probe page at (17,3,1), wrap-around applies */
    uint32_t push_coord[SQUFS_TORUS_MAX_DIM] = {17, 3, 1, 0, 0, 0, 0, 0};
    uint8_t page[SQUFS_TELE_PAGE_SIZE];
    tele_gen_probe_page(page, sizeof(page));
    std::cout << "TELE-PUSH coord=17,3,1 offset=" << torus_offset(t, push_coord)
              << " page_len=" << sizeof(page) << "\n";

    /* 3. teleport by reference: n=1 at coord (1,2,3), M = identity (Q16.16) */
    uint32_t tele_coord[SQUFS_TORUS_MAX_DIM] = {1, 2, 3, 0, 0, 0, 0, 0};
    int32_t matrix[SQUFS_TORUS_MAX_DIM] = {65536, 0, 0, 0, 0, 0, 0, 0};
    TeleRef ref;
    uint64_t norm_err_ppm = 0, epoch = 0;
    int rc = tele_ref_build(ref, &norm_err_ppm, &epoch, t, page, sizeof(page), 1,
                            tele_coord, matrix, salt, state);
    if (rc != 0) {
        std::cerr << "TELE-RESULT status=FAIL stage=teleport rc=" << rc << "\n";
        return 1;
    }
    const bool spn_match = ref.spn_acc == golden_spn_n1;
    std::cout << "TELE-SPN spn_acc=0x" << std::hex << ref.spn_acc << std::dec
              << " golden=0x" << std::hex << golden_spn_n1 << std::dec
              << " spn_match=" << (spn_match ? "golden" : "MISMATCH") << "\n";
    std::cout << "TELE-HANDOFF owner -> D" << SQUFS_TELE_DOMAIN_D2_TELE
              << "_TELE epoch=0->" << epoch << "\n";

    /* 4. canonical information quantum on the wire + reconstruct + byte-verify */
    uint8_t buf[SQUFS_TELEREF_SIZE];
    if (teleref_serialize(buf, sizeof(buf), ref) != SQUFS_TELEREF_SIZE) {
        std::cerr << "TELE-RESULT status=FAIL stage=serialize\n";
        return 1;
    }
    TeleRef ref2;
    if (teleref_deserialize(ref2, buf, sizeof(buf)) != 0) {
        std::cerr << "TELE-RESULT status=FAIL stage=deserialize\n";
        return 1;
    }
    uint8_t out[SQUFS_TELE_PAGE_SIZE];
    uint64_t err2 = 0;
    rc = tele_ref_reconstruct(out, page, sizeof(page), 1, state, ref2, &err2, &epoch);
    const bool intact = rc == 0 && std::memcmp(out, page, sizeof(page)) == 0;
    if (!intact) {
        std::cerr << "TELE-RESULT status=FAIL stage=reconstruct rc=" << rc << "\n";
        return 1;
    }
    std::cout << "TELE-OK DATA-INTACT bytes=" << sizeof(page)
              << " epoch=" << epoch << "\n";

    const bool ok = spn_match && norm_err_ppm <= 2 && err2 <= 2;
    std::cout << "TELE-RESULT status=" << (ok ? "PASS" : "FAIL")
              << " torus_mod=" << t.modulus << " n=1 page_len=" << sizeof(page)
              << " spn_acc=" << ref.spn_acc << " norm_err_ppm=" << norm_err_ppm
              << " reconstruct_norm_err_ppm=" << err2 << "\n";
    return ok ? 0 : 1;
}

static int cmd_pqc_selftest(int argc, char** argv) {
    (void)argc; (void)argv;
    /* Golden vectors from tests/diff/qtafs-golden.json (section "pqc"),
     * computed by the independent reference tests/diff/pqc_ref.py.
     * Cross-checked by tests/test_pqc.cpp. */
    const char* golden_pk = "bd97cff87ac5a1fae5608eb26d3a27059274bdeb8a734c237e69477d75c0aba6";
    const char* golden_ct = "6f0a47ab229ff04cc498b3a31b7275979307aac1f0badf6f43ee7cacf58f9063";
    const char* golden_ss = "5d373474f4134ab4d6a9ccdcfc84b9d1a692e227e9c8f7e5aeadafbdf0df2934";
    const char* golden_transcript = "a6e6afecaf1c63b38b2f1a5b69499b3cfb6d63452f3fc0ad2d82e4c19efcc565";
    const char* golden_enc_key = "1a76d8d0b385587f681350e241d01e82c2becbb2f59a7ea8043033072f5851d7";
    uint8_t seed_kg[32], seed_enc[32];
    for (int i = 0; i < 32; ++i) { seed_kg[i] = 0x42; seed_enc[i] = 0x43; }

    uint8_t pk[SQUFS_PQC_PK_BYTES], sk[SQUFS_PQC_SK_BYTES];
    uint8_t ct[SQUFS_PQC_CT_BYTES], ss[32], ss2[32];
    if (sqkem_keygen(seed_kg, pk, sk) != 0 || sqkem_encaps(pk, seed_enc, ct, ss) != 0 ||
        sqkem_decaps(sk, ct, ss2) != 0) {
        std::cerr << "PQC-RESULT status=FAIL stage=kem\n";
        return 1;
    }
    uint8_t h[32];
    streebog256(pk, sizeof(pk), h);
    const bool pk_match = hex_encode(h, 32) == golden_pk;
    streebog256(ct, sizeof(ct), h);
    const bool ct_match = hex_encode(h, 32) == golden_ct;
    const bool ss_match = hex_encode(ss, 32) == golden_ss && std::memcmp(ss, ss2, 32) == 0;
    std::cout << "PQC-KEM kem=SQKEM-ref n=" << SQUFS_PQC_N << " q=" << SQUFS_PQC_Q
              << " pk_match=" << (pk_match ? "golden" : "MISMATCH")
              << " ct_match=" << (ct_match ? "golden" : "MISMATCH")
              << " ss_match=" << (ss_match ? "golden" : "MISMATCH") << "\n";
    if (!pk_match || !ct_match || !ss_match) {
        std::cerr << "PQC-RESULT status=FAIL stage=kem-golden\n";
        return 1;
    }

    uint8_t nonce_i[32], nonce_r[32];
    for (int i = 0; i < 32; ++i) { nonce_i[i] = i; nonce_r[i] = 0x20 + i; }
    int fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
        std::cerr << "PQC-RESULT status=FAIL stage=socketpair\n";
        return 1;
    }
    PqcSession isess, rsess;
    std::string err;
    std::thread responder([&]() {
        pqc_beacon_responder(fds[1], 2, nonce_r, rsess, 5000, err);
    });
    const int irc = pqc_beacon_initiator(fds[0], 1, nonce_i, isess, 5000, err);
    responder.join();
    if (irc != 0) {
        std::cerr << "PQC-RESULT status=FAIL stage=beacon\n";
        return 1;
    }
    const bool keys_match = std::memcmp(isess.enc_key, rsess.enc_key, 32) == 0 &&
                            std::memcmp(isess.mac_key, rsess.mac_key, 32) == 0;
    const bool tr_match = hex_encode(isess.transcript, 32) == golden_transcript &&
                          std::memcmp(isess.transcript, rsess.transcript, 32) == 0;
    std::cout << "PQC-BEACON proto=PQBC schema=1 keys_agree=" << (keys_match ? "yes" : "no")
              << " enc_key_match=" << (hex_encode(isess.enc_key, 32) == golden_enc_key ? "golden" : "MISMATCH")
              << " transcript_match=" << (tr_match ? "golden" : "MISMATCH") << "\n";

    uint8_t payload[64];
    tele_gen_probe_page(payload, sizeof(payload));
    if (pqc_transport_send(isess, fds[0], payload, sizeof(payload), 5000) != 0) {
        std::cerr << "PQC-RESULT status=FAIL stage=transport-send\n";
        return 1;
    }
    uint8_t rbuf[64];
    size_t rn = 0;
    if (pqc_transport_recv(rsess, fds[1], rbuf, sizeof(rbuf), rn, 5000) != 0 ||
        rn != sizeof(payload) || std::memcmp(rbuf, payload, sizeof(payload)) != 0) {
        std::cerr << "PQC-RESULT status=FAIL stage=transport-recv\n";
        return 1;
    }
    close(fds[0]); close(fds[1]);
    const bool ok = keys_match && tr_match;
    std::cout << "PQC-OK DATA-INTACT bytes=" << sizeof(payload) << "\n";
    std::cout << "PQC-RESULT status=" << (ok ? "PASS" : "FAIL")
              << " kem=SQKEM-ref beacon=PQBC transport=frames\n";
    return ok ? 0 : 1;
}

int main(int argc, char** argv) {
    std::string prog = argc > 0 ? argv[0] : "squfs";
    std::string cmd;
    if (prog.size() >= 11 && prog.compare(prog.size() - 11, 11, "squfs-probe") == 0) {
        cmd = "probe";
    } else if (prog.size() >= 12 && prog.compare(prog.size() - 12, 12, "squfs-verify") == 0) {
        cmd = "verify";
    } else {
        if (argc < 2) { usage(std::cerr); return 64; }
        cmd = argv[1];
        --argc; ++argv;
    }
    if (cmd == "mkimg") return cmd_mkimg(argc, argv);
    if (cmd == "kvolinit") return cmd_kvolinit(argc, argv);
    if (cmd == "genpattern") return cmd_genpattern(argc, argv);
    if (cmd == "write") return cmd_write(argc, argv);
    if (cmd == "read") return cmd_read(argc, argv);
    if (cmd == "sync") return cmd_sync(argc, argv);
    if (cmd == "verify") return cmd_verify(argc, argv);
    if (cmd == "probe") return cmd_probe(argc, argv);
    if (cmd == "abi-check") return cmd_abi_check(argc, argv);
    if (cmd == "create") return cmd_create(argc, argv);
    if (cmd == "mkdir") return cmd_mkdir(argc, argv);
    if (cmd == "link") return cmd_link(argc, argv);
    if (cmd == "unlink") return cmd_unlink(argc, argv);
    if (cmd == "rename") return cmd_rename(argc, argv);
    if (cmd == "truncate") return cmd_truncate(argc, argv);
    if (cmd == "ls") return cmd_ls(argc, argv);
    if (cmd == "stat") return cmd_stat(argc, argv);
    if (cmd == "snapshot") return cmd_snapshot(argc, argv);
    if (cmd == "rollback") return cmd_rollback(argc, argv);
    if (cmd == "qmem-selftest") return cmd_qmem_selftest(argc, argv);
    if (cmd == "tele-selftest") return cmd_tele_selftest(argc, argv);
    if (cmd == "pqc-selftest") return cmd_pqc_selftest(argc, argv);
    if (cmd == "cas-bench") return cmd_cas_bench(argc, argv);
    if (cmd == "help" || cmd == "--help" || cmd == "-h") { usage(std::cout); return 0; }
    std::cerr << "unknown subcommand: " << cmd << "\n";
    usage(std::cerr);
    return 64;
}
