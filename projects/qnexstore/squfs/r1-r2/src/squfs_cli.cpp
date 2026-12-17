// SPDX-License-Identifier: GPL-3.0
#include "squfs01.h"
#include "squfs_image.h"
#include "squfs_wal.h"
#include "squfs_verify.h"
#include "squfs_probe.h"
#include "squfs_torus.h"
#include "qnex_abi.h"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

using namespace squfs;

static void usage(std::ostream& os) {
    os << "squfs (SQUFS01 Increment R1-R2-01, synthetic regular-file images only)\n"
       << "Usage:\n"
       << "  squfs mkimg <image> --size <bytes|KiB|MiB|GiB> [--label <text>]\n"
       << "  squfs kvolinit <blkdev> --size <bytes|KiB|MiB|GiB> [--label <text>]   (disposable VM via /dev/qnex)\n"
       << "  squfs write <image|blkdev> --offset <bytes> --file <input> [--len <8192|65536>] [--crash-at <1..8>] [--via-qnex]\n"
       << "  squfs read <image|blkdev> --offset <bytes> [--len <bytes>] [--out <file>] [--via-qnex]\n"
       << "  squfs sync <image|blkdev> [--via-qnex]\n"
       << "  squfs verify <image|blkdev> [--json] [--via-qnex]\n"
       << "  squfs probe [--image <image>] [--system] [--sysfs-root <dir>] [--mountinfo <file>]\n"
       << "  squfs abi-check [--dev <path>] [--features <hex-mask>]\n"
       << "  squfs tele-selftest   (torus + reference teleportation, canon E.2.2 v1)\n";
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
    if (!ok || !f.count("--size") || !parse_size(f["--size"], size)) {
        std::cerr << "mkimg: invalid or missing --size\n";
        return 64;
    }
    std::string err;
    int rc = Image::create(argv[1], size, f.count("--label") ? f["--label"] : "squfs01", err);
    if (rc != 0) {
        std::cerr << "mkimg: " << err << " (rc=" << rc << ")\n";
        return 1;
    }
    std::cout << "created SQUFS01 image: " << argv[1] << " size=" << size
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

static int cmd_read(int argc, char** argv) {
    if (argc < 3) { usage(std::cerr); return 64; }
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
    if (cmd == "tele-selftest") return cmd_tele_selftest(argc, argv);
    if (cmd == "help" || cmd == "--help" || cmd == "-h") { usage(std::cout); return 0; }
    std::cerr << "unknown subcommand: " << cmd << "\n";
    usage(std::cerr);
    return 64;
}
