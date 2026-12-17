// SPDX-License-Identifier: GPL-3.0
// test_nfsd — end-to-end exercise of the SQUFS NFSv3 Front-End (RFC 1813) over
// 127.0.0.1 with an in-test hand-rolled XDR client (no external mount.nfs).
// Scenario per cycle (50 cycles): MNT -> GETATTR -> CREATE -> WRITE -> COMMIT ->
// READ (byte-exact vs the deterministic inheritance-matrix pattern) -> LOOKUP ->
// READDIRPLUS -> REMOVE -> GETATTR(ENOENT) -> UMNT, plus MKDIR/RENAME/RMDIR,
// SETATTR-truncate, READDIR paging, stale/bad handles, ACCESS/FSINFO/FSSTAT/
// PATHCONF smoke. Phases: readonly export, squfs stub backend (EOPNOTSUPP).
#include "squfs_nfsd.h"
#include "test_util.h"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace squfs;

namespace {

// ---- minimal ONC RPC/XDR client (self-contained, mirrors the server codec) ----
inline uint32_t get_be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}
inline uint64_t get_be64(const uint8_t* p) { return (uint64_t(get_be32(p)) << 32) | uint64_t(get_be32(p + 4)); }
inline void put_be32(uint8_t* p, uint32_t v) {
    p[0] = uint8_t(v >> 24); p[1] = uint8_t(v >> 16); p[2] = uint8_t(v >> 8); p[3] = uint8_t(v);
}
inline void put_be64(uint8_t* p, uint64_t v) { put_be32(p, uint32_t(v >> 32)); put_be32(p + 4, uint32_t(v)); }

struct XdrReader {
    const uint8_t* p; size_t n, off = 0;
    XdrReader(const uint8_t* d, size_t len) : p(d), n(len) {}
    bool u32(uint32_t& v) { if (off + 4 > n) return false; v = get_be32(p + off); off += 4; return true; }
    bool u64(uint64_t& v) { if (off + 8 > n) return false; v = get_be64(p + off); off += 8; return true; }
    bool opaque(std::vector<uint8_t>& out) {
        uint32_t l; if (!u32(l) || off + l > n) return false;
        out.assign(p + off, p + off + l);
        off += (l + 3u) & ~3u;
        return off <= n;
    }
    bool str(std::string& s) {
        std::vector<uint8_t> b; if (!opaque(b)) return false;
        s.assign(reinterpret_cast<const char*>(b.data()), b.size()); return true;
    }
    bool skip(uint32_t bytes) { if (off + bytes > n) return false; off += bytes; return true; }
};
struct XdrWriter {
    std::vector<uint8_t> b;
    void u32(uint32_t v) { size_t o = b.size(); b.resize(o + 4); put_be32(b.data() + o, v); }
    void u64(uint64_t v) { size_t o = b.size(); b.resize(o + 8); put_be64(b.data() + o, v); }
    void raw(const uint8_t* d, size_t l) { b.insert(b.end(), d, d + l); while (b.size() & 3u) b.push_back(0); }
    void opaque(const uint8_t* d, size_t l) { u32(uint32_t(l)); raw(d, l); }
    void str(const std::string& s) { opaque(reinterpret_cast<const uint8_t*>(s.data()), s.size()); }
};

int read_full(int fd, void* buf, size_t n) {
    uint8_t* p = static_cast<uint8_t*>(buf);
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r <= 0) return -1;
        got += size_t(r);
    }
    return 0;
}
int write_full(int fd, const void* buf, size_t n) {
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = write(fd, p + sent, n - sent);
        if (w <= 0) return -1;
        sent += size_t(w);
    }
    return 0;
}
int tcp_connect_port(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(fd >= 0);
    struct sockaddr_in sa {};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(connect(fd, reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa)) == 0);
    return fd;
}

struct RpcClient {
    int fd;
    uint32_t xid = 0;
    explicit RpcClient(int f) : fd(f) {}
    // returns body reader positioned after the reply header; storage kept in `storage`
    XdrReader call(uint32_t prog, uint32_t vers, uint32_t proc, const XdrWriter& args,
                   std::vector<uint8_t>& storage, uint32_t* accept_out = nullptr) {
        XdrWriter w;
        uint32_t x = ++xid;
        w.u32(x); w.u32(0); w.u32(2); w.u32(prog); w.u32(vers); w.u32(proc);
        w.u32(0); w.u32(0);   // cred: AUTH_NONE
        w.u32(0); w.u32(0);   // verf: AUTH_NONE
        w.b.insert(w.b.end(), args.b.begin(), args.b.end());
        uint8_t rm[4]; put_be32(rm, 0x80000000u | uint32_t(w.b.size()));
        CHECK(write_full(fd, rm, 4) == 0 && write_full(fd, w.b.data(), w.b.size()) == 0);
        uint8_t rrm[4];
        CHECK(read_full(fd, rrm, 4) == 0);
        uint32_t mlen = get_be32(rrm) & 0x7fffffffu;
        CHECK(mlen >= 24 && mlen <= 4 * 1024 * 1024);
        storage.resize(mlen);
        CHECK(read_full(fd, storage.data(), mlen) == 0);
        XdrReader r(storage.data(), mlen);
        uint32_t rx, mt, rs, vf, vl, as;
        CHECK(r.u32(rx) && r.u32(mt) && r.u32(rs) && r.u32(vf) && r.u32(vl) && r.u32(as));
        CHECK(rx == x);
        CHECK(mt == 1 && rs == 0);          // RPC_REPLY, MSG_ACCEPTED
        CHECK(r.skip((vl + 3u) & ~3u));     // verifier
        if (as != 0) {
            std::fprintf(stderr, "RPC reply hdr: xid=%u mt=%u rs=%u vf=%u vl=%u as=%u mlen=%u\n",
                         rx, mt, rs, vf, vl, as, mlen);
            for (size_t i = 0; i < 32 && i < mlen; ++i) std::fprintf(stderr, "%02x ", storage[i]);
            std::fprintf(stderr, "\n");
        }
        CHECK(as == 0);                     // PROC_UNAVAIL / mismatch would fail here
        if (accept_out) *accept_out = as;
        return XdrReader(storage.data() + r.off, mlen - r.off);
    }
};

// NFSv3 status codes used by the test
enum : uint32_t {
    NFS3_OK = 0, NFS3ERR_NOENT = 2, NFS3ERR_ACCES = 13, NFS3ERR_EXIST = 17,
    NFS3ERR_INVAL = 22, NFS3ERR_ROFS = 30, NFS3ERR_STALE = 70,
    NFS3ERR_BADHANDLE = 10001, NFS3ERR_NOTSUPP = 10004,
};
constexpr uint32_t PROG_NFS = 100003, PROG_MNT = 100005;

void put_fh(XdrWriter& w, const std::vector<uint8_t>& fh) { w.opaque(fh.data(), fh.size()); }

// sattr3 with mode only (for CREATE/MKDIR)
void put_sattr3_mode(XdrWriter& w, uint32_t mode) {
    w.u32(1); w.u32(mode);   // mode
    w.u32(0);                // uid
    w.u32(0);                // gid
    w.u32(0);                // size
    w.u32(0);                // atime: DONT_CHANGE
    w.u32(0);                // mtime: DONT_CHANGE
}

// Deterministic inheritance-matrix write pattern, adapted byte-wise
// (qtafs-inheritance-matrix.md §bench: w[k] = ((s+b)<<40) ^ ((lba+b)<<16) ^ k,
// emitted as native u64 words). For byte offset off: k = off/8, lba = off/512,
// b = (off/65536) % 32.
uint64_t matrix_word(uint64_t off, uint32_t s) {
    uint64_t k = off / 8, lba = off / 512;
    uint64_t b = (off / 65536) % 32;
    return ((uint64_t(s) + b) << 40) ^ ((lba + b) << 16) ^ k;
}
void fill_matrix(std::vector<uint8_t>& buf, uint32_t s) {
    size_t off = 0;
    for (; off + 8 <= buf.size(); off += 8) {
        uint64_t w = matrix_word(off, s);
        std::memcpy(buf.data() + off, &w, 8);
    }
    for (; off < buf.size(); ++off)
        buf[off] = uint8_t(matrix_word(off & ~uint64_t(7), s) >> (8 * (off & 7)));
}

// Read fattr3 from a reader positioned at the first word of fattr3.
struct Fattr { uint32_t type, mode, nlink; uint64_t size, fileid; };
bool read_fattr3(XdrReader& r, Fattr* f) {
    uint32_t uid, gid, a_s, a_n, m_s, m_n, c_s, c_n, s1, s2;
    uint64_t used, fsid;
    return r.u32(f->type) && r.u32(f->mode) && r.u32(f->nlink) &&
           r.u32(uid) && r.u32(gid) && r.u64(f->size) && r.u64(used) &&
           r.u32(s1) && r.u32(s2) && r.u64(fsid) && r.u64(f->fileid) &&
           r.u32(a_s) && r.u32(a_n) && r.u32(m_s) && r.u32(m_n) && r.u32(c_s) && r.u32(c_n);
}
bool read_post_attr(XdrReader& r, Fattr* f) {
    uint32_t present;
    if (!r.u32(present)) return false;
    return present == 0 || read_fattr3(r, f);
}
bool read_wcc(XdrReader& r) { // pre_op_attr + post_op_attr
    Fattr sink {};
    uint32_t present;
    if (!r.u32(present)) return false;
    if (present) {
        uint64_t sz; uint32_t ms, mn, cs, cn;
        if (!r.u64(sz) || !r.u32(ms) || !r.u32(mn) || !r.u32(cs) || !r.u32(cn)) return false;
    }
    return read_post_attr(r, &sink);
}

std::vector<uint8_t> mnt_root(RpcClient& mc, std::vector<uint8_t>& storage) {
    XdrWriter a; a.str("/");
    XdrReader r = mc.call(PROG_MNT, 3, 1, a, storage);
    uint32_t st;
    CHECK(r.u32(st));
    CHECK(st == 0);
    std::vector<uint8_t> fh;
    CHECK(r.opaque(fh));
    CHECK(fh.size() == 32);
    uint32_t nflavors;
    CHECK(r.u32(nflavors));
    CHECK(r.skip(nflavors * 4));
    return fh;
}

} // namespace

int main() {
    const std::string export_dir = make_temp_dir("nfsd-export");
    {
        NfsdOptions opts;
        opts.export_path = export_dir;
        opts.backend = "posix";
        opts.bind_ip = "127.0.0.1";
        opts.port = 0;
        Nfs3Server server(std::move(opts));
        std::string err;
        CHECK(server.start(&err) == 0);
        const uint16_t port = server.port();
        CHECK(port != 0);
        std::cout << "ok: server started on 127.0.0.1:" << port << " backend=posix\n";

        std::vector<uint8_t> storage;
        const size_t payload_len = 131072 + 13;   // crosses 128-KiB boundary w/ odd tail
        const uint32_t seed = 0x51;               // 'S' — SQUFS generation of the matrix seed

        for (int cycle = 0; cycle < 50; ++cycle) {
            int mc_fd = tcp_connect_port(port);
            RpcClient mc(mc_fd);
            std::vector<uint8_t> root_fh = mnt_root(mc, storage);

            int nc_fd = tcp_connect_port(port);
            RpcClient nc(nc_fd);

            // GETATTR(root)
            {
                XdrWriter a; put_fh(a, root_fh);
                XdrReader r = nc.call(PROG_NFS, 3, 1, a, storage);
                uint32_t st; Fattr f {};
                CHECK(r.u32(st) && st == 0);
                CHECK(read_fattr3(r, &f));
                CHECK(f.type == 2);
            }
            // ACCESS(root, R_OK|W_OK|X_OK)
            {
                XdrWriter a; put_fh(a, root_fh); a.u32(0x3f);
                XdrReader r = nc.call(PROG_NFS, 3, 4, a, storage);
                uint32_t st, acc; Fattr f {};
                CHECK(r.u32(st) && st == 0);
                CHECK(read_post_attr(r, &f));
                CHECK(r.u32(acc) && acc == 0x3f);
            }
            // smoke: FSSTAT / FSINFO / PATHCONF on root fh (cycle 0)
            if (cycle == 0) {
                XdrWriter a; put_fh(a, root_fh);
                XdrReader r = nc.call(PROG_NFS, 3, 18, a, storage);
                uint32_t st; Fattr f {}; uint64_t v;
                CHECK(r.u32(st) && st == 0);
                CHECK(read_post_attr(r, &f));
                for (int i = 0; i < 6; ++i) CHECK(r.u64(v));
                r = [&] { XdrWriter a2; put_fh(a2, root_fh); return nc.call(PROG_NFS, 3, 19, a2, storage); }();
                CHECK(r.u32(st) && st == 0);
                CHECK(read_post_attr(r, &f));
                uint32_t w;
                for (int i = 0; i < 7; ++i) CHECK(r.u32(w));   // rtmax..dtpref
                CHECK(r.u64(v));                                // maxfilesize
                CHECK(r.u32(w) && r.u32(w));                    // time_delta
                CHECK(r.u32(w));                                // properties
                r = [&] { XdrWriter a2; put_fh(a2, root_fh); return nc.call(PROG_NFS, 3, 20, a2, storage); }();
                CHECK(r.u32(st) && st == 0);
                CHECK(read_post_attr(r, &f));
                uint32_t name_max;
                CHECK(r.u32(w) && r.u32(name_max));
                CHECK(name_max == 255);
            }

            const std::string fname = "cyc" + std::to_string(cycle) + ".bin";
            // CREATE(root, fname, mode 0644) — UNCHECKED
            std::vector<uint8_t> obj_fh;
            {
                XdrWriter a; put_fh(a, root_fh); a.str(fname); a.u32(0); put_sattr3_mode(a, 0644);
                XdrReader r = nc.call(PROG_NFS, 3, 8, a, storage);
                uint32_t st, has_fh; Fattr f {};
                CHECK(r.u32(st) && st == 0);
                CHECK(r.u32(has_fh) && has_fh == 1);
                CHECK(r.opaque(obj_fh));
                CHECK(read_post_attr(r, &f));
                CHECK(f.type == 1 && f.size == 0 && (f.mode & 0777) == 0644);
                CHECK(read_wcc(r));
            }
            // CREATE again UNCHECKED -> must succeed on existing (no O_EXCL), then GUARDED -> EXIST
            {
                XdrWriter a; put_fh(a, root_fh); a.str(fname); a.u32(0); put_sattr3_mode(a, 0644);
                XdrReader r = nc.call(PROG_NFS, 3, 8, a, storage);
                uint32_t st; CHECK(r.u32(st) && st == 0); CHECK(read_wcc(r));
                XdrWriter a2; put_fh(a2, root_fh); a2.str(fname); a2.u32(1); put_sattr3_mode(a2, 0644);
                r = nc.call(PROG_NFS, 3, 8, a2, storage);
                CHECK(r.u32(st) && st == NFS3ERR_EXIST);
                CHECK(read_wcc(r));
            }
            // LOOKUP(root, fname) -> fh identical to CREATE's
            {
                XdrWriter a; put_fh(a, root_fh); a.str(fname);
                XdrReader r = nc.call(PROG_NFS, 3, 3, a, storage);
                uint32_t st; std::vector<uint8_t> fh; Fattr f {}, d {};
                CHECK(r.u32(st) && st == 0);
                CHECK(r.opaque(fh));
                CHECK(fh == obj_fh);
                CHECK(read_post_attr(r, &f) && read_post_attr(r, &d));
            }
            // LOOKUP nonexistent -> NOENT
            {
                XdrWriter a; put_fh(a, root_fh); a.str("no-such-file");
                XdrReader r = nc.call(PROG_NFS, 3, 3, a, storage);
                uint32_t st; Fattr d {};
                CHECK(r.u32(st) && st == NFS3ERR_NOENT);
                CHECK(read_post_attr(r, &d));
            }
            // WRITE full payload, FILE_SYNC, at unaligned offset 65533 (crosses extent boundary)
            std::vector<uint8_t> payload(payload_len);
            fill_matrix(payload, seed + uint32_t(cycle));
            const uint64_t woff = 65533;
            {
                XdrWriter a; put_fh(a, obj_fh); a.u64(woff); a.u32(uint32_t(payload.size())); a.u32(2);
                a.opaque(payload.data(), payload.size());
                XdrReader r = nc.call(PROG_NFS, 3, 7, a, storage);
                uint32_t st, count, committed; uint64_t verf;
                CHECK(r.u32(st) && st == 0);
                CHECK(read_wcc(r));
                CHECK(r.u32(count) && count == payload.size());
                CHECK(r.u32(committed) && committed == 2);
                CHECK(r.u64(verf));
            }
            // WRITE second chunk DATA_SYNC at offset 0 (odd size) -> committed 0
            std::vector<uint8_t> head(8191);
            fill_matrix(head, seed + 1000 + uint32_t(cycle));
            {
                XdrWriter a; put_fh(a, obj_fh); a.u64(0); a.u32(uint32_t(head.size())); a.u32(1);
                a.opaque(head.data(), head.size());
                XdrReader r = nc.call(PROG_NFS, 3, 7, a, storage);
                uint32_t st, count, committed;
                CHECK(r.u32(st) && st == 0);
                CHECK(read_wcc(r));
                CHECK(r.u32(count) && count == head.size());
                CHECK(r.u32(committed) && committed == 0);
            }
            // COMMIT(full range) -> verifier + durable
            {
                XdrWriter a; put_fh(a, obj_fh); a.u64(0); a.u32(uint32_t(woff + payload.size()));
                XdrReader r = nc.call(PROG_NFS, 3, 21, a, storage);
                uint32_t st; uint64_t verf;
                CHECK(r.u32(st) && st == 0);
                CHECK(read_wcc(r));
                CHECK(r.u64(verf));
            }
            // READ back both ranges, byte-exact
            {
                auto read_at = [&](uint64_t off, size_t len, std::vector<uint8_t>& out, uint32_t expect_eof) {
                    XdrWriter a; put_fh(a, obj_fh); a.u64(off); a.u32(uint32_t(len));
                    XdrReader r = nc.call(PROG_NFS, 3, 6, a, storage);
                    uint32_t st, cnt, eof; Fattr f {};
                    CHECK(r.u32(st) && st == 0);
                    CHECK(read_post_attr(r, &f));
                    CHECK(r.u32(cnt) && r.u32(eof));
                    CHECK(eof == expect_eof);
                    CHECK(r.opaque(out));
                    CHECK(out.size() == cnt);
                };
                std::vector<uint8_t> got;
                read_at(woff, payload.size(), got, 1);
                CHECK(got == payload);
                read_at(0, head.size(), got, 0);
                CHECK(got == head);
                read_at(woff + payload.size(), 4096, got, 1); // beyond EOF: empty, eof
                CHECK(got.empty());
            }
            // SETATTR size truncate to woff+payload (already that size -> no-op ok), then to 100
            {
                XdrWriter a; put_fh(a, obj_fh);
                a.u32(0); a.u32(0); a.u32(0);
                a.u32(1); a.u64(100);          // size = 100
                a.u32(0); a.u32(0);            // atime/mtime unchanged
                a.u32(0);                      // guard: no ctime check
                XdrReader r = nc.call(PROG_NFS, 3, 2, a, storage);
                uint32_t st;
                CHECK(r.u32(st) && st == 0);
                CHECK(read_wcc(r));
                XdrWriter a2; put_fh(a2, obj_fh);
                r = nc.call(PROG_NFS, 3, 1, a2, storage);
                Fattr f {};
                CHECK(r.u32(st) && st == 0);
                CHECK(read_fattr3(r, &f));
                CHECK(f.size == 100);
                // restore full size by rewriting the tail
            }
            // rewrite the file with the full deterministic image (post-truncate restore)
            {
                XdrWriter a; put_fh(a, obj_fh); a.u64(0); a.u32(uint32_t(payload.size())); a.u32(2);
                a.opaque(payload.data(), payload.size());
                XdrReader r = nc.call(PROG_NFS, 3, 7, a, storage);
                uint32_t st, count, committed;
                CHECK(r.u32(st) && st == 0);
                CHECK(read_wcc(r));
                CHECK(r.u32(count) && count == payload.size());
                CHECK(r.u32(committed) && committed == 2);
            }
            // MKDIR + RENAME file into it + READDIR paging + RMDIR after moving back
            const std::string dname = "dir" + std::to_string(cycle);
            std::vector<uint8_t> dir_fh;
            {
                XdrWriter a; put_fh(a, root_fh); a.str(dname); put_sattr3_mode(a, 0755);
                XdrReader r = nc.call(PROG_NFS, 3, 9, a, storage);
                uint32_t st, has_fh; Fattr f {};
                CHECK(r.u32(st) && st == 0);
                CHECK(r.u32(has_fh) && has_fh == 1);
                CHECK(r.opaque(dir_fh));
                CHECK(read_post_attr(r, &f) && f.type == 2);
                CHECK(read_wcc(r));
            }
            const std::string renamed = "moved" + std::to_string(cycle) + ".bin";
            {
                XdrWriter a; put_fh(a, root_fh); a.str(fname);
                put_fh(a, dir_fh); a.str(renamed);
                XdrReader r = nc.call(PROG_NFS, 3, 14, a, storage);
                uint32_t st;
                CHECK(r.u32(st) && st == 0);
                CHECK(read_wcc(r) && read_wcc(r));
                // old name gone
                XdrWriter a2; put_fh(a2, root_fh); a2.str(fname);
                r = nc.call(PROG_NFS, 3, 3, a2, storage);
                CHECK(r.u32(st) && st == NFS3ERR_NOENT);
                Fattr gone_dir {};
                CHECK(read_post_attr(r, &gone_dir));
                // move it back
                XdrWriter a3; put_fh(a3, dir_fh); a3.str(renamed);
                put_fh(a3, root_fh); a3.str(fname);
                r = nc.call(PROG_NFS, 3, 14, a3, storage);
                CHECK(r.u32(st) && st == 0);
                CHECK(read_wcc(r) && read_wcc(r));
            }
            // RMDIR the now-empty directory
            {
                XdrWriter a; put_fh(a, root_fh); a.str(dname);
                XdrReader r = nc.call(PROG_NFS, 3, 13, a, storage);
                uint32_t st;
                CHECK(r.u32(st) && st == 0);
                CHECK(read_wcc(r));
            }
            // READDIRPLUS(root) — must list the file with a usable handle
            {
                bool found = false;
                uint64_t found_fid = 0;
                std::vector<uint8_t> rdp_fh;
                uint64_t cookie = 0;
                uint8_t cv[8]; std::memset(cv, 0, sizeof(cv));
                for (;;) {
                    XdrWriter a; put_fh(a, root_fh); a.u64(cookie);
                    a.opaque(cv, 8); a.u32(4096); a.u32(4096);
                    XdrReader r = nc.call(PROG_NFS, 3, 17, a, storage);
                    uint32_t st; Fattr d {};
                    CHECK(r.u32(st) && st == 0);
                    CHECK(read_post_attr(r, &d));
                    uint64_t cv_raw;
                    CHECK(r.u64(cv_raw)); // cookieverf3: fixed 8 raw bytes
                    put_be64(cv, cv_raw);
                    for (;;) {
                        uint32_t more;
                        CHECK(r.u32(more));
                        if (!more) break;
                        uint64_t fid, ck; std::string name; Fattr ef {}; std::vector<uint8_t> efh;
                        CHECK(r.u64(fid) && r.str(name) && r.u64(ck));
                        CHECK(read_post_attr(r, &ef));
                        uint32_t has_fh;
                        CHECK(r.u32(has_fh));
                        if (has_fh) CHECK(r.opaque(efh));
                        if (name == fname) {
                            found = true;
                            found_fid = fid;
                            rdp_fh = efh;
                            CHECK(ef.type == 1);
                        }
                        cookie = ck;
                    }
                    uint32_t eof;
                    CHECK(r.u32(eof));
                    if (eof) break;
                }
                CHECK(found);
                // the READDIRPLUS handle resolves to the same file (generation may
                // differ from the CREATE-time handle: it carries ctime)
                CHECK(!rdp_fh.empty());
                XdrWriter ga; put_fh(ga, rdp_fh);
                XdrReader gr = nc.call(PROG_NFS, 3, 1, ga, storage);
                uint32_t st; Fattr f {};
                CHECK(gr.u32(st) && st == 0);
                CHECK(read_fattr3(gr, &f));
                CHECK(f.fileid == found_fid && f.type == 1);
            }
            // bad filehandle -> BADHANDLE; unknown-but-wellformed fh -> STALE
            if (cycle == 0) {
                std::vector<uint8_t> bad = root_fh;
                bad[10] ^= 0xff; // corrupt inside inode field, checksum now invalid
                XdrWriter a; put_fh(a, bad);
                XdrReader r = nc.call(PROG_NFS, 3, 1, a, storage);
                uint32_t st;
                CHECK(r.u32(st) && st == NFS3ERR_BADHANDLE);

                XdrWriter a2; a2.str("/");
                XdrReader r2 = mc.call(PROG_MNT, 3, 5, a2, storage); // EXPORT
                uint32_t listed;
                CHECK(r2.u32(listed) && listed == 1);
                std::string path;
                CHECK(r2.str(path));
                CHECK(path == export_dir);
                uint32_t term;
                CHECK(r2.u32(term) && term == 0 && r2.u32(term) && term == 0);
            }
            // REMOVE(file) -> GETATTR ENOENT
            {
                XdrWriter a; put_fh(a, root_fh); a.str(fname);
                XdrReader r = nc.call(PROG_NFS, 3, 12, a, storage);
                uint32_t st;
                CHECK(r.u32(st) && st == 0);
                CHECK(read_wcc(r));
                XdrWriter a2; put_fh(a2, obj_fh);
                r = nc.call(PROG_NFS, 3, 1, a2, storage);
                CHECK(r.u32(st) && st == NFS3ERR_STALE); // fh gone from server map
            }
            // UMNT
            {
                XdrWriter a; a.str("/");
                XdrReader r = mc.call(PROG_MNT, 3, 3, a, storage);
                (void)r;
            }
            close(nc_fd);
            close(mc_fd);
        }
        std::cout << "ok: 50 cycles MNT/GETATTR/CREATE/WRITE/COMMIT/READ/LOOKUP/READDIRPLUS/REMOVE/UMNT\n";

        // READDIR paging across many entries in one directory
        {
            int nc_fd = tcp_connect_port(port);
            RpcClient nc(nc_fd);
            int mc_fd = tcp_connect_port(port);
            RpcClient mc(mc_fd);
            std::vector<uint8_t> root_fh = mnt_root(mc, storage);
            const int nfiles = 80;
            for (int i = 0; i < nfiles; ++i) {
                XdrWriter a; put_fh(a, root_fh); a.str("page" + std::to_string(i));
                a.u32(0); put_sattr3_mode(a, 0644);
                XdrReader r = nc.call(PROG_NFS, 3, 8, a, storage);
                uint32_t st; CHECK(r.u32(st) && st == 0); CHECK(read_wcc(r));
            }
            size_t seen = 0, pages = 0;
            uint64_t cookie = 0;
            uint8_t cv[8] {}; uint32_t eof = 0;
            while (!eof) {
                XdrWriter a; put_fh(a, root_fh); a.u64(cookie); a.opaque(cv, 8); a.u32(1200);
                XdrReader r = nc.call(PROG_NFS, 3, 16, a, storage);
                uint32_t st; Fattr d {};
                CHECK(r.u32(st) && st == 0);
                CHECK(read_post_attr(r, &d));
                uint64_t cv_raw;
                CHECK(r.u64(cv_raw)); // cookieverf3: fixed 8 raw bytes
                put_be64(cv, cv_raw);
                ++pages;
                for (;;) {
                    uint32_t more;
                    CHECK(r.u32(more));
                    if (!more) break;
                    uint64_t fid, ck; std::string name;
                    CHECK(r.u64(fid) && r.str(name) && r.u64(ck));
                    CHECK(name.rfind("page", 0) == 0);
                    ++seen;
                    cookie = ck;
                }
                CHECK(r.u32(eof));
            }
            CHECK(seen == size_t(nfiles));
            CHECK(pages >= 2); // paging actually exercised
            for (int i = 0; i < nfiles; ++i) {
                XdrWriter a; put_fh(a, root_fh); a.str("page" + std::to_string(i));
                XdrReader r = nc.call(PROG_NFS, 3, 12, a, storage);
                uint32_t st; CHECK(r.u32(st) && st == 0); CHECK(read_wcc(r));
            }
            close(nc_fd); close(mc_fd);
            std::cout << "ok: READDIR paging across " << pages << " pages, " << seen << " entries\n";
        }
        server.stop();
        std::cout << "ok: server stopped cleanly\n";
    }

    // ---- readonly export phase ----
    {
        const std::string ro_dir = make_temp_dir("nfsd-ro");
        NfsdOptions opts;
        opts.export_path = ro_dir;
        opts.bind_ip = "127.0.0.1";
        opts.port = 0;
        opts.readonly = true;
        Nfs3Server server(std::move(opts));
        std::string err;
        CHECK(server.start(&err) == 0);
        int mc_fd = tcp_connect_port(server.port());
        RpcClient mc(mc_fd);
        std::vector<uint8_t> storage;
        std::vector<uint8_t> root_fh = mnt_root(mc, storage);
        int nc_fd = tcp_connect_port(server.port());
        RpcClient nc(nc_fd);
        // GETATTR fine
        {
            XdrWriter a; put_fh(a, root_fh);
            XdrReader r = nc.call(PROG_NFS, 3, 1, a, storage);
            uint32_t st; Fattr f {};
            CHECK(r.u32(st) && st == 0);
            CHECK(read_fattr3(r, &f));
        }
        // CREATE / MKDIR / REMOVE / WRITE / SETATTR -> ROFS (30)
        auto expect_rofs = [&](uint32_t proc, XdrWriter& a) {
            XdrReader r = nc.call(PROG_NFS, 3, proc, a, storage);
            uint32_t st;
            CHECK(r.u32(st));
            CHECK(st == NFS3ERR_ROFS);
        };
        {
            XdrWriter a; put_fh(a, root_fh); a.str("x"); a.u32(0); put_sattr3_mode(a, 0644);
            expect_rofs(8, a);
            XdrWriter a2; put_fh(a2, root_fh); a2.str("d"); put_sattr3_mode(a2, 0755);
            expect_rofs(9, a2);
            XdrWriter a3; put_fh(a3, root_fh); a3.str("x");
            expect_rofs(12, a3);
            // SETATTR on root
            XdrWriter a4; put_fh(a4, root_fh);
            a4.u32(1); a4.u32(0644); a4.u32(0); a4.u32(0); a4.u32(0); a4.u32(0); a4.u32(0);
            a4.u32(0); // guard
            expect_rofs(2, a4);
        }
        close(nc_fd); close(mc_fd);
        server.stop();
        remove_tree(ro_dir);
        std::cout << "ok: readonly export rejects mutations with NFS3ERR_ROFS (30)\n";
    }

    // ---- squfs stub backend phase: MNT -> NOTSUPP ----
    {
        NfsdOptions opts;
        opts.export_path = "/unused";
        opts.backend = "squfs";
        opts.bind_ip = "127.0.0.1";
        opts.port = 0;
        Nfs3Server server(std::move(opts));
        std::string err;
        CHECK(server.start(&err) == 0);
        int mc_fd = tcp_connect_port(server.port());
        RpcClient mc(mc_fd);
        std::vector<uint8_t> storage;
        XdrWriter a; a.str("/");
        XdrReader r = mc.call(PROG_MNT, 3, 1, a, storage);
        uint32_t st;
        CHECK(r.u32(st));
        CHECK(st == NFS3ERR_NOTSUPP);
        close(mc_fd);
        server.stop();
        std::cout << "ok: squfs stub backend answers MNT with MNT3ERR_NOTSUPP (IExportFs contract)\n";
    }

    remove_tree(export_dir);
    std::cout << "TEST-NFSD-SUMMARY: ALL PASS\n";
    return 0;
}
