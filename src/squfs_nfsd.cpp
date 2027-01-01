// SPDX-License-Identifier: GPL-3.0
#include "squfs_nfsd.h"
#include "squfs_crypto.h"

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <mutex>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <set>
#include <signal.h>
#include <string>
#include <sys/socket.h>
#include <sys/statvfs.h>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace squfs {

namespace {

// ---- big-endian helpers (self-contained, no external XDR/RPC libraries) ----
inline uint32_t get_be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}
inline uint64_t get_be64(const uint8_t* p) {
    return (uint64_t(get_be32(p)) << 32) | uint64_t(get_be32(p + 4));
}
inline void put_be32(uint8_t* p, uint32_t v) {
    p[0] = uint8_t(v >> 24); p[1] = uint8_t(v >> 16); p[2] = uint8_t(v >> 8); p[3] = uint8_t(v);
}
inline void put_be64(uint8_t* p, uint64_t v) {
    put_be32(p, uint32_t(v >> 32)); put_be32(p + 4, uint32_t(v));
}

// ---- blocking I/O primitives with poll-based deadlines (qtafs inheritance matrix:
// "network :143-191", vetted under iSCSI/NFS/FC load) ----
int wait_fd(int fd, short events, int tmo_ms) {
    struct pollfd pfd { fd, events, 0 };
    int rc;
    do { rc = poll(&pfd, 1, tmo_ms); } while (rc < 0 && errno == EINTR);
    return rc > 0 ? 0 : -1;
}
int read_full_to(int fd, void* buf, size_t n, int tmo_ms) {
    uint8_t* p = static_cast<uint8_t*>(buf);
    size_t got = 0;
    while (got < n) {
        if (wait_fd(fd, POLLIN, tmo_ms) != 0) return -1;
        ssize_t r = read(fd, p + got, n - got);
        if (r <= 0) return -1;
        got += size_t(r);
    }
    return 0;
}
int write_full_to(int fd, const void* buf, size_t n, int tmo_ms) {
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    size_t sent = 0;
    while (sent < n) {
        if (wait_fd(fd, POLLOUT, tmo_ms) != 0) return -1;
        ssize_t w = write(fd, p + sent, n - sent);
        if (w <= 0) return -1;
        sent += size_t(w);
    }
    return 0;
}
int tcp_listen_on(const std::string& ip, uint16_t port, int backlog, std::string* err) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { if (err) *err = "socket: " + std::string(strerror(errno)); return -1; }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa {};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (inet_pton(AF_INET, ip.c_str(), &sa.sin_addr) != 1) sa.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa)) != 0) {
        if (err) *err = "bind " + ip + ":" + std::to_string(port) + ": " + strerror(errno);
        close(fd); return -1;
    }
    if (listen(fd, backlog) != 0) { if (err) *err = "listen: " + std::string(strerror(errno)); close(fd); return -1; }
    return fd;
}

// ---- XDR (RFC 4506), hand-rolled like qtafs ----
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

// ---- NFSv3 status codes (RFC 1813 §4.6) ----
enum : uint32_t {
    NFS3_OK = 0,
    NFS3ERR_PERM = 1, NFS3ERR_NOENT = 2, NFS3ERR_IO = 5, NFS3ERR_NXIO = 6,
    NFS3ERR_ACCES = 13, NFS3ERR_EXIST = 17, NFS3ERR_XDEV = 18, NFS3ERR_NODEV = 19,
    NFS3ERR_NOTDIR = 20, NFS3ERR_ISDIR = 21, NFS3ERR_INVAL = 22, NFS3ERR_FBIG = 27,
    NFS3ERR_NOSPC = 28, NFS3ERR_ROFS = 30, NFS3ERR_MLINK = 31, NFS3ERR_NAMETOOLONG = 63,
    NFS3ERR_NOTEMPTY = 66, NFS3ERR_DQUOT = 69, NFS3ERR_STALE = 70,
    NFS3ERR_BADHANDLE = 10001, NFS3ERR_NOT_SYNC = 10002, NFS3ERR_BAD_COOKIE = 10003,
    NFS3ERR_NOTSUPP = 10004, NFS3ERR_TOOSMALL = 10005, NFS3ERR_SERVERFAULT = 10006,
    NFS3ERR_BADTYPE = 10007, NFS3ERR_JUKEBOX = 10008,
};
enum : uint32_t { MNT3_OK = 0, MNT3ERR_PERM = 1, MNT3ERR_NOENT = 2, MNT3ERR_IO = 5,
                  MNT3ERR_ACCES = 13, MNT3ERR_NOTDIR = 20, MNT3ERR_INVAL = 22,
                  MNT3ERR_NAMETOOLONG = 63, MNT3ERR_NOTSUPP = 10004, MNT3ERR_SERVERFAULT = 10006 };

uint32_t errno_to_nfs(int e) {
    switch (e) {
        case EPERM: return NFS3ERR_PERM; case ENOENT: return NFS3ERR_NOENT;
        case EIO: return NFS3ERR_IO; case ENXIO: return NFS3ERR_NXIO;
        case EACCES: return NFS3ERR_ACCES; case EEXIST: return NFS3ERR_EXIST;
        case EXDEV: return NFS3ERR_XDEV; case ENODEV: return NFS3ERR_NODEV;
        case ENOTDIR: return NFS3ERR_NOTDIR; case EISDIR: return NFS3ERR_ISDIR;
        case EINVAL: return NFS3ERR_INVAL; case EFBIG: return NFS3ERR_FBIG;
        case ENOSPC: return NFS3ERR_NOSPC; case EROFS: return NFS3ERR_ROFS;
        case EMLINK: return NFS3ERR_MLINK; case ENAMETOOLONG: return NFS3ERR_NAMETOOLONG;
        case ENOTEMPTY: return NFS3ERR_NOTEMPTY; case EDQUOT: return NFS3ERR_DQUOT;
        case ESTALE: return NFS3ERR_STALE; case ELOOP: return NFS3ERR_NOTSUPP;
        case EOPNOTSUPP: return NFS3ERR_NOTSUPP;
        default: return NFS3ERR_SERVERFAULT;
    }
}
uint32_t errno_to_mnt(int e) {
    switch (e) {
        case EPERM: return MNT3ERR_PERM; case ENOENT: return MNT3ERR_NOENT;
        case EIO: return MNT3ERR_IO; case EACCES: return MNT3ERR_ACCES;
        case ENOTDIR: return MNT3ERR_NOTDIR; case EINVAL: return MNT3ERR_INVAL;
        case ENAMETOOLONG: return MNT3ERR_NAMETOOLONG; case EOPNOTSUPP: return MNT3ERR_NOTSUPP;
        default: return MNT3ERR_SERVERFAULT;
    }
}

constexpr uint32_t RPC_PROG_NFS = 100003, RPC_PROG_MNT = 100005;
constexpr uint32_t RPC_CALL = 0, RPC_REPLY = 1, RPC_VERS = 2;
constexpr uint32_t RPC_MSG_ACCEPTED = 0;
constexpr uint32_t RPC_ACCEPT_SUCCESS = 0, RPC_PROG_UNAVAIL = 1, RPC_PROG_MISMATCH = 2, RPC_PROC_UNAVAIL = 3;
constexpr size_t RPC_MAX_MSG = 4 * 1024 * 1024;   // qtafs limit
constexpr uint32_t FH_MAGIC = 0x53514E46;        // "SQNF"
constexpr size_t FH_LEN = 32;
constexpr uint64_t WRITEVERF = 0x5351465357000001ULL;  // "SQFSW"++ : server write verifier
constexpr uint64_t COOKIEVERF = 0x53514E4600000003ULL; // "SQNF" + v3
constexpr uint64_t FSID_BASE = 0x5351465300000000ULL;  // "SQFS"
constexpr uint32_t RTMAX = 1024 * 1024, WTMAX = 1024 * 1024, RTPREF = 64 * 1024, WTPREF = 64 * 1024;
constexpr uint32_t MULT = 4096, DTPREF = 64 * 1024;

void trace(const char* fmt, ...) {
    if (!getenv("SQNFSD_TRACE")) return;
    va_list ap; va_start(ap, fmt);
    std::vfprintf(stderr, fmt, ap); std::fputc('\n', stderr);
    va_end(ap);
}

} // namespace

// ===========================================================================
// Posix backend — exports an existing host directory through POSIX API.
// Symlinks inside the export are NOT followed (ELOOP -> NOTSUPP): the export
// boundary is a hard boundary; NFSv3 has no READLINK in this v1 server.
// ===========================================================================
class PosixExportFs : public IExportFs {
public:
    PosixExportFs(std::string root, bool ro) : root_(std::move(root)), ro_(ro) {}
    const char* name() const override { return "posix"; }

    std::string join(const std::string& rel) const {
        return rel.empty() ? root_ : root_ + "/" + rel;
    }
    static std::string child_rel_of(const std::string& rel, const std::string& name) {
        return rel.empty() ? name : rel + "/" + name;
    }
    static int fill_attr(const struct stat& st, ExportAttr* out) {
        if (S_ISLNK(st.st_mode)) return -EOPNOTSUPP;
        out->file_id = uint64_t(st.st_ino);
        out->generation = uint32_t(st.st_ctim.tv_sec);
        out->type = S_ISDIR(st.st_mode) ? 2 : (S_ISREG(st.st_mode) ? 1 : 0);
        if (out->type == 0) return -EOPNOTSUPP;
        out->mode = uint32_t(st.st_mode) & 07777u;
        out->nlink = st.st_nlink ? uint32_t(st.st_nlink) : 1;
        out->uid = st.st_uid; out->gid = st.st_gid;
        out->size = uint64_t(st.st_size);
        out->used = uint64_t(st.st_blocks) * 512ULL;
        out->atime_sec = st.st_atim.tv_sec; out->atime_nsec = int32_t(st.st_atim.tv_nsec);
        out->mtime_sec = st.st_mtim.tv_sec; out->mtime_nsec = int32_t(st.st_mtim.tv_nsec);
        out->ctime_sec = st.st_ctim.tv_sec; out->ctime_nsec = int32_t(st.st_ctim.tv_nsec);
        return 0;
    }
    int stat(const std::string& rel, ExportAttr* out) override {
        struct stat st {};
        if (lstat(join(rel).c_str(), &st) != 0) return -errno;
        return fill_attr(st, out);
    }
    int open(const std::string& rel, int flags, uint32_t mode) override {
        if (ro_ && (flags & O_ACCMODE) != O_RDONLY) return -EROFS;
        int fd = ::open(join(rel).c_str(), flags | O_CLOEXEC | O_NOFOLLOW, mode_t(mode & 07777u));
        return fd >= 0 ? fd : -errno;
    }
    ssize_t read(int fh, uint64_t off, void* buf, size_t len) override {
        ssize_t r = pread(fh, buf, len, off_t(off));
        return r < 0 ? -errno : r;
    }
    ssize_t write(int fh, uint64_t off, const void* buf, size_t len) override {
        if (ro_) return -EROFS;
        ssize_t r = pwrite(fh, buf, len, off_t(off));
        return r < 0 ? -errno : r;
    }
    int flush(int fh) override { return fdatasync(fh) == 0 ? 0 : -errno; }
    int close(int fh) override { return ::close(fh) == 0 ? 0 : -errno; }
    int create(const std::string& rel, uint32_t mode, bool exclusive) override {
        if (ro_) return -EROFS;
        int flags = O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | (exclusive ? O_EXCL : 0);
        int fd = ::open(join(rel).c_str(), flags, mode_t(mode & 07777u));
        if (fd < 0) return -errno;
        ::close(fd);
        return 0;
    }
    int mkdir(const std::string& rel, uint32_t mode) override {
        if (ro_) return -EROFS;
        return ::mkdir(join(rel).c_str(), mode_t(mode & 07777u)) == 0 ? 0 : -errno;
    }
    int remove(const std::string& rel) override {
        if (ro_) return -EROFS;
        return ::unlink(join(rel).c_str()) == 0 ? 0 : -errno;
    }
    int rmdir(const std::string& rel) override {
        if (ro_) return -EROFS;
        return ::rmdir(join(rel).c_str()) == 0 ? 0 : -errno;
    }
    int rename(const std::string& from, const std::string& to) override {
        if (ro_) return -EROFS;
        return ::rename(join(from).c_str(), join(to).c_str()) == 0 ? 0 : -errno;
    }
    int setattr(const std::string& rel, const ExportSetattr& sa) override {
        if (ro_) return -EROFS;
        const std::string full = join(rel);
        if (sa.set_size && truncate(full.c_str(), off_t(sa.size)) != 0) return -errno;
        if (sa.set_mode && chmod(full.c_str(), mode_t(sa.mode & 07777u)) != 0) return -errno;
        if (sa.set_uid || sa.set_gid) {
            if (chown(full.c_str(), sa.set_uid ? uid_t(sa.uid) : uid_t(-1),
                      sa.set_gid ? gid_t(sa.gid) : gid_t(-1)) != 0) return -errno;
        }
        if (sa.set_atime || sa.set_mtime) {
            struct timespec ts[2];
            struct stat cur {};
            if (::stat(full.c_str(), &cur) != 0) return -errno;
            ts[0] = cur.st_atim; ts[1] = cur.st_mtim;
            if (sa.set_atime) { ts[0].tv_sec = sa.atime_sec; ts[0].tv_nsec = sa.atime_nsec; }
            if (sa.set_mtime) { ts[1].tv_sec = sa.mtime_sec; ts[1].tv_nsec = sa.mtime_nsec; }
            if (utimensat(AT_FDCWD, full.c_str(), ts, 0) != 0) return -errno;
        }
        return 0;
    }
    int readdir(const std::string& rel, std::vector<ExportDirent>* out) override {
        DIR* dp = opendir(join(rel).c_str());
        if (!dp) return -errno;
        out->clear();
        while (struct dirent* de = ::readdir(dp)) {
            std::string n = de->d_name;
            if (n == "." || n == "..") continue;
            ExportDirent e;
            e.name = std::move(n);
            struct stat st {};
            if (lstat(join(child_rel_of(rel, e.name)).c_str(), &st) == 0)
                e.file_id = uint64_t(st.st_ino);
            out->push_back(std::move(e));
        }
        closedir(dp);
        std::sort(out->begin(), out->end(), [](const ExportDirent& a, const ExportDirent& b) { return a.name < b.name; });
        return 0;
    }
private:
    std::string root_;
    bool ro_;
};

// ===========================================================================
// SQUFS stub backend — the increment 04 FS layer will implement IExportFs
// against the real SQUFS namespace; until then every call fails with
// -EOPNOTSUPP (surfaced to clients as NFS3ERR_NOTSUPP).
// ===========================================================================
class SqufsStubExportFs : public IExportFs {
public:
    const char* name() const override { return "squfs"; }
    int stat(const std::string&, ExportAttr*) override { return -EOPNOTSUPP; }
    int open(const std::string&, int, uint32_t) override { return -EOPNOTSUPP; }
    ssize_t read(int, uint64_t, void*, size_t) override { return -EOPNOTSUPP; }
    ssize_t write(int, uint64_t, const void*, size_t) override { return -EOPNOTSUPP; }
    int flush(int) override { return -EOPNOTSUPP; }
    int close(int) override { return 0; }
    int create(const std::string&, uint32_t, bool) override { return -EOPNOTSUPP; }
    int mkdir(const std::string&, uint32_t) override { return -EOPNOTSUPP; }
    int remove(const std::string&) override { return -EOPNOTSUPP; }
    int rmdir(const std::string&) override { return -EOPNOTSUPP; }
    int rename(const std::string&, const std::string&) override { return -EOPNOTSUPP; }
    int setattr(const std::string&, const ExportSetattr&) override { return -EOPNOTSUPP; }
    int readdir(const std::string&, std::vector<ExportDirent>*) override { return -EOPNOTSUPP; }
};

std::unique_ptr<IExportFs> make_export_fs(const std::string& backend, const std::string& root,
                                          bool readonly, std::string* err) {
    if (backend == "posix") {
        struct stat st {};
        if (::stat(root.c_str(), &st) != 0) {
            if (err) *err = "export path '" + root + "': " + strerror(errno);
            return nullptr;
        }
        if (!S_ISDIR(st.st_mode)) {
            if (err) *err = "export path '" + root + "' is not a directory";
            return nullptr;
        }
        return std::make_unique<PosixExportFs>(root, readonly);
    }
    if (backend == "squfs")
        return std::make_unique<SqufsStubExportFs>();
    if (err) *err = "unknown backend '" + backend + "' (posix|squfs)";
    return nullptr;
}

// ===========================================================================
// Nfs3Server implementation
// ===========================================================================
struct Nfs3Server::Impl {
    explicit Impl(NfsdOptions o) : opts(std::move(o)) {}

    NfsdOptions opts;
    std::unique_ptr<IExportFs> fs;
    uint32_t export_id = 1;
    uint16_t bound_port = 0;
    std::atomic<bool> stop { false };
    int tcp_l = -1, udp_s = -1;
    std::thread accept_th, udp_th;
    std::mutex conns_mu;
    std::set<int> conns;
    std::vector<std::thread> conn_ths;
    std::mutex map_mu;   // inode -> {rel path, generation}; secondary fh validation
    std::unordered_map<uint64_t, std::pair<std::string, uint32_t>> paths;

    int stat_rel(const std::string& rel, ExportAttr* a) { return fs->stat(rel, a); }

    // ---- filehandle codec: 32 bytes, Streebog-256 truncated checksum ----
    void encode_fh(XdrWriter& w, const ExportAttr& a) const {
        uint8_t fh[FH_LEN];
        put_be32(fh + 0, FH_MAGIC);
        put_be32(fh + 4, export_id);
        put_be64(fh + 8, a.file_id);
        put_be32(fh + 16, a.generation);
        put_be32(fh + 20, 0);
        uint8_t h[32];
        streebog256(fh, 24, h);
        std::memcpy(fh + 24, h, 8);
        w.opaque(fh, FH_LEN);
    }
    // 0 = ok, -1 = bad handle (checksum/magic/export), -2 = stale
    int decode_fh(const std::vector<uint8_t>& fh, ExportAttr* out, std::string* rel) {
        if (fh.size() != FH_LEN || get_be32(fh.data()) != FH_MAGIC) return -1;
        if (get_be32(fh.data() + 4) != export_id) return -1;
        uint8_t h[32];
        streebog256(fh.data(), 24, h);
        if (std::memcmp(fh.data() + 24, h, 8) != 0) return -1;
        const uint64_t ino = get_be64(fh.data() + 8);
        std::lock_guard<std::mutex> lk(map_mu);
        auto it = paths.find(ino);
        if (it == paths.end()) return -2;
        ExportAttr a;
        int rc = fs->stat(it->second.first, &a);
        // Stale when the path no longer resolves or the inode was replaced
        // (delete+recreate, including out-of-band). Generation is carried in the
        // handle for the squfs backend but not compared on posix: ctime changes
        // on every setattr and must not invalidate the handle.
        if (rc != 0 || a.file_id != ino) {
            paths.erase(it);
            return -2;
        }
        if (out) *out = a;
        if (rel) *rel = it->second.first;
        return 0;
    }
    void map_insert(const ExportAttr& a, const std::string& rel) {
        std::lock_guard<std::mutex> lk(map_mu);
        paths[a.file_id] = { rel, a.generation };
    }
    void map_erase(uint64_t ino) {
        std::lock_guard<std::mutex> lk(map_mu);
        paths.erase(ino);
    }

    // ---- attribute encoders ----
    void put_fattr3(XdrWriter& w, const ExportAttr& a) const {
        w.u32(a.type);
        w.u32(a.mode);
        w.u32(a.nlink ? a.nlink : 1);
        w.u32(a.uid); w.u32(a.gid);
        w.u64(a.size); w.u64(a.used);
        w.u32(0); w.u32(0); // rdev
        w.u64(FSID_BASE | export_id);
        w.u64(a.file_id);
        w.u32(uint32_t(a.atime_sec)); w.u32(uint32_t(a.atime_nsec));
        w.u32(uint32_t(a.mtime_sec)); w.u32(uint32_t(a.mtime_nsec));
        w.u32(uint32_t(a.ctime_sec)); w.u32(uint32_t(a.ctime_nsec));
    }
    void put_post_attr(XdrWriter& w, const ExportAttr* a) {
        if (!a) { w.u32(0); return; }
        w.u32(1);
        put_fattr3(w, *a);
    }
    static void put_wcc_attr(XdrWriter& w, const ExportAttr* a) {
        if (!a) { w.u32(0); return; }
        w.u32(1);
        w.u64(a->size);
        w.u32(uint32_t(a->mtime_sec)); w.u32(uint32_t(a->mtime_nsec));
        w.u32(uint32_t(a->ctime_sec)); w.u32(uint32_t(a->ctime_nsec));
    }
    void put_wcc(XdrWriter& w, const ExportAttr* pre, const ExportAttr* post) {
        put_wcc_attr(w, pre);
        put_post_attr(w, post);
    }

    static bool valid_name(const std::string& name) {
        return !name.empty() && name != "." && name != ".." && name.size() <= 255 &&
               name.find('/') == std::string::npos && name.find('\0') == std::string::npos;
    }
    static std::string child_rel(const std::string& parent, const std::string& name) {
        return parent.empty() ? name : parent + "/" + name;
    }
    static void stamp_now(int64_t* sec, int32_t* nsec) {
        struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
        *sec = ts.tv_sec; *nsec = int32_t(ts.tv_nsec);
    }

    // ---- sattr3 decode (SETATTR / CREATE / MKDIR) ----
    bool read_sattr3(XdrReader& r, ExportSetattr* sa) {
        auto sv = [&](bool& set, uint32_t& val) {
            uint32_t s; if (!r.u32(s)) return false;
            set = s != 0;
            return !set || r.u32(val);
        };
        if (!sv(sa->set_mode, sa->mode)) return false;
        if (!sv(sa->set_uid, sa->uid)) return false;
        if (!sv(sa->set_gid, sa->gid)) return false;
        uint32_t ss;
        if (!r.u32(ss)) return false;
        sa->set_size = ss != 0;
        if (sa->set_size && !r.u64(sa->size)) return false;
        auto tv = [&](bool& set, int64_t& sec, int32_t& nsec) {
            uint32_t how; if (!r.u32(how)) return false;
            if (how == 2) {
                uint32_t s, ns; if (!r.u32(s) || !r.u32(ns)) return false;
                set = true; sec = s; nsec = int32_t(ns);
            } else if (how == 1) {
                set = true; sec = 0; nsec = 0; // SET_TO_SERVER_TIME -> stamp below
            }
            return true;
        };
        if (!tv(sa->set_atime, sa->atime_sec, sa->atime_nsec)) return false;
        if (!tv(sa->set_mtime, sa->mtime_sec, sa->mtime_nsec)) return false;
        return true;
    }

    uint32_t ro_check() const { return opts.readonly ? NFS3ERR_ROFS : NFS3_OK; }

    // ---- NFS program 100003 v3 (body starts empty; handlers append results) ----
    void nfs3_proc(uint32_t proc, XdrReader& r, XdrWriter& body, uint32_t* accept) {
        *accept = RPC_ACCEPT_SUCCESS;
        std::vector<uint8_t> fhv;
        std::string rel;
        ExportAttr a {};
        auto read_fh = [&]() -> uint32_t {
            if (!r.opaque(fhv)) return NFS3ERR_INVAL;
            int d = decode_fh(fhv, &a, &rel);
            if (d == -1) return NFS3ERR_BADHANDLE;
            if (d == -2) return NFS3ERR_STALE;
            return NFS3_OK;
        };
        switch (proc) {
        case 0: // NULL
            return;
        case 1: { // GETATTR
            uint32_t st = read_fh();
            body.u32(st);
            if (st == NFS3_OK) put_fattr3(body, a);
            return;
        }
        case 2: { // SETATTR
            ExportSetattr sa {};
            uint32_t guard = 0;
            uint32_t st = read_fh();
            uint32_t g_sec = 0, g_nsec = 0;
            if (st == NFS3_OK && (!read_sattr3(r, &sa) || !r.u32(guard))) st = NFS3ERR_INVAL;
            if (st == NFS3_OK && guard && (!r.u32(g_sec) || !r.u32(g_nsec))) st = NFS3ERR_INVAL;
            ExportAttr pre = a, post {};
            const bool fh_ok = (st == NFS3_OK);
            if (st == NFS3_OK && guard && (a.ctime_sec != int64_t(g_sec) || a.ctime_nsec != int32_t(g_nsec)))
                st = NFS3ERR_NOT_SYNC;
            if (st == NFS3_OK) st = ro_check();
            if (st == NFS3_OK) {
                if (sa.set_atime && sa.atime_sec == 0 && sa.atime_nsec == 0) stamp_now(&sa.atime_sec, &sa.atime_nsec);
                if (sa.set_mtime && sa.mtime_sec == 0 && sa.mtime_nsec == 0) stamp_now(&sa.mtime_sec, &sa.mtime_nsec);
                int rc = fs->setattr(rel, sa);
                if (rc != 0) st = errno_to_nfs(-rc);
            }
            if (stat_rel(rel, &post) != 0) post = pre;
            body.u32(st);
            put_wcc(body, fh_ok ? &pre : nullptr, fh_ok ? &post : nullptr);
            return;
        }
        case 3: { // LOOKUP
            std::string name;
            uint32_t st = read_fh();
            if (st == NFS3_OK && !r.str(name)) st = NFS3ERR_INVAL;
            if (st == NFS3_OK && !valid_name(name)) st = NFS3ERR_INVAL;
            ExportAttr obj {}, dirpost {};
            if (st == NFS3_OK) {
                const std::string child = child_rel(rel, name);
                int rc = fs->stat(child, &obj);
                if (rc != 0) st = errno_to_nfs(-rc);
                else map_insert(obj, child);
            }
            stat_rel(rel, &dirpost);
            body.u32(st);
            if (st == NFS3_OK) {
                encode_fh(body, obj);
                put_post_attr(body, &obj);
                put_post_attr(body, &dirpost);
            } else {
                put_post_attr(body, st == NFS3ERR_NOENT ? &a : nullptr);
            }
            return;
        }
        case 4: { // ACCESS
            uint32_t mode = 0;
            uint32_t st = read_fh();
            if (st == NFS3_OK && !r.u32(mode)) st = NFS3ERR_INVAL;
            body.u32(st);
            if (st == NFS3_OK) { put_post_attr(body, &a); body.u32(mode & 0x3fu); }
            return;
        }
        case 6: { // READ
            uint64_t off; uint32_t cnt;
            uint32_t st = read_fh();
            if (st == NFS3_OK && (!r.u64(off) || !r.u32(cnt))) st = NFS3ERR_INVAL;
            if (st == NFS3_OK) {
                cnt = std::min(cnt, RTMAX);
                int fd = fs->open(rel, O_RDONLY, 0);
                if (fd < 0) st = errno_to_nfs(-fd);
                else {
                    std::vector<uint8_t> buf(cnt);
                    ssize_t got = fs->read(fd, off, buf.data(), buf.size());
                    fs->close(fd);
                    if (got < 0) st = errno_to_nfs(int(-got));
                    else {
                        stat_rel(rel, &a);
                        body.u32(NFS3_OK);
                        put_post_attr(body, &a);
                        body.u32(uint32_t(got));
                        body.u32(off + uint64_t(got) >= a.size ? 1 : 0);
                        body.opaque(buf.data(), size_t(got));
                        return;
                    }
                }
            }
            body.u32(st);
            put_post_attr(body, nullptr);
            return;
        }
        case 7: { // WRITE
            uint64_t off; uint32_t cnt, stable;
            std::vector<uint8_t> data;
            uint32_t st = read_fh();
            if (st == NFS3_OK && (!r.u64(off) || !r.u32(cnt) || !r.u32(stable) || !r.opaque(data)))
                st = NFS3ERR_INVAL;
            ExportAttr pre = a, post {};
            const bool fh_ok = (st == NFS3_OK);
            if (st == NFS3_OK) st = ro_check();
            ssize_t wr = -1;
            uint32_t committed = 0;
            if (st == NFS3_OK) {
                int fd = fs->open(rel, O_WRONLY, 0);
                if (fd < 0) st = errno_to_nfs(-fd);
                else {
                    wr = fs->write(fd, off, data.data(), data.size());
                    if (wr >= 0 && stable == 2) {
                        if (fs->flush(fd) != 0) st = NFS3ERR_IO;
                        else committed = 2;
                    }
                    fs->close(fd);
                }
                if (st == NFS3_OK && wr < 0) st = errno_to_nfs(int(-wr));
            }
            if (stat_rel(rel, &post) != 0) post = pre;
            body.u32(st);
            put_wcc(body, fh_ok ? &pre : nullptr, fh_ok ? &post : nullptr);
            if (st == NFS3_OK) {
                body.u32(uint32_t(wr));
                body.u32(committed);
                body.u64(WRITEVERF);
            }
            return;
        }
        case 8: { // CREATE
            std::string name;
            uint32_t how = 0;
            uint32_t st = read_fh();
            if (st == NFS3_OK && (!r.str(name) || !r.u32(how))) st = NFS3ERR_INVAL;
            ExportSetattr sa {};
            uint64_t verf = 0;
            if (st == NFS3_OK) {
                if (how == 2) {
                    if (!r.u64(verf)) st = NFS3ERR_INVAL;
                } else if (!read_sattr3(r, &sa)) {
                    st = NFS3ERR_INVAL;
                }
            }
            ExportAttr pre {}, post {}, obj {};
            bool have_pre = false;
            if (st == NFS3_OK) { st = ro_check(); have_pre = stat_rel(rel, &pre) == 0; }
            if (st == NFS3_OK && !valid_name(name)) st = NFS3ERR_INVAL;
            if (st == NFS3_OK) {
                const std::string child = child_rel(rel, name);
                const uint32_t mode = sa.set_mode ? sa.mode : 0644u;
                // how: 0 UNCHECKED (open-or-create), 1 GUARDED / 2 EXCLUSIVE (O_EXCL).
                // EXCLUSIVE verifier persistence is deferred to the squfs backend
                // (xattr/verf slot), ADR-112 §2.4; retry-after-crash sees EXIST.
                int rc = fs->create(child, mode, how != 0);
                if (rc != 0) st = errno_to_nfs(-rc);
                else {
                    if (sa.set_uid || sa.set_gid) {
                        ExportSetattr own {};
                        own.set_uid = sa.set_uid; own.uid = sa.uid;
                        own.set_gid = sa.set_gid; own.gid = sa.gid;
                        fs->setattr(child, own);
                    }
                    if (fs->stat(child, &obj) == 0) map_insert(obj, child);
                }
            }
            const bool have_post = stat_rel(rel, &post) == 0;
            body.u32(st);
            if (st == NFS3_OK) {
                body.u32(1); // object handle follows
                encode_fh(body, obj);
                put_post_attr(body, &obj);
            } else {
                body.u32(0);
                put_post_attr(body, nullptr);
            }
            put_wcc(body, have_pre ? &pre : nullptr, have_post ? &post : nullptr);
            return;
        }
        case 9: { // MKDIR
            std::string name;
            uint32_t st = read_fh();
            ExportSetattr sa {};
            if (st == NFS3_OK && (!r.str(name) || !read_sattr3(r, &sa))) st = NFS3ERR_INVAL;
            ExportAttr pre {}, post {}, obj {};
            bool have_pre = false;
            if (st == NFS3_OK) { st = ro_check(); have_pre = stat_rel(rel, &pre) == 0; }
            if (st == NFS3_OK && !valid_name(name)) st = NFS3ERR_INVAL;
            if (st == NFS3_OK) {
                const std::string child = child_rel(rel, name);
                int rc = fs->mkdir(child, sa.set_mode ? sa.mode : 0755u);
                if (rc != 0) st = errno_to_nfs(-rc);
                else if (fs->stat(child, &obj) == 0) map_insert(obj, child);
            }
            const bool have_post = stat_rel(rel, &post) == 0;
            body.u32(st);
            if (st == NFS3_OK) {
                body.u32(1);
                encode_fh(body, obj);
                put_post_attr(body, &obj);
            } else {
                body.u32(0);
                put_post_attr(body, nullptr);
            }
            put_wcc(body, have_pre ? &pre : nullptr, have_post ? &post : nullptr);
            return;
        }
        case 12: // REMOVE
        case 13: { // RMDIR
            std::string name;
            uint32_t st = read_fh();
            if (st == NFS3_OK && !r.str(name)) st = NFS3ERR_INVAL;
            ExportAttr pre = a, post {};
            const bool fh_ok = (st == NFS3_OK);
            if (st == NFS3_OK && !valid_name(name)) st = NFS3ERR_INVAL;
            if (st == NFS3_OK) st = ro_check();
            ExportAttr victim {};
            bool have_victim = false;
            if (st == NFS3_OK) {
                const std::string child = child_rel(rel, name);
                if (fs->stat(child, &victim) == 0) have_victim = true;
                int rc = proc == 13 ? fs->rmdir(child) : fs->remove(child);
                if (rc != 0) st = errno_to_nfs(-rc);
            }
            if (st == NFS3_OK && have_victim) map_erase(victim.file_id);
            if (stat_rel(rel, &post) != 0) post = pre;
            body.u32(st);
            put_wcc(body, fh_ok ? &pre : nullptr, fh_ok ? &post : nullptr);
            return;
        }
        case 14: { // RENAME
            std::string from_name, to_name;
            std::vector<uint8_t> tfhv;
            uint32_t st = read_fh();
            ExportAttr fpre {}, fpost {}, tpre {}, tpost {};
            std::string from_rel, to_rel;
            bool have_fpre = false, have_tpre = false;
            if (st == NFS3_OK) { from_rel = rel; fpre = a; have_fpre = true; }
            if (st == NFS3_OK && !r.str(from_name)) st = NFS3ERR_INVAL;
            if (st == NFS3_OK) {
                ExportAttr ta {};
                int d = r.opaque(tfhv) ? decode_fh(tfhv, &ta, &to_rel) : -1;
                if (d == -1) st = NFS3ERR_BADHANDLE; else if (d == -2) st = NFS3ERR_STALE;
                else { tpre = ta; have_tpre = true; }
            }
            if (st == NFS3_OK && !r.str(to_name)) st = NFS3ERR_INVAL;
            if (st == NFS3_OK && (!valid_name(from_name) || !valid_name(to_name))) st = NFS3ERR_INVAL;
            if (st == NFS3_OK) st = ro_check();
            if (st == NFS3_OK) {
                const std::string from = child_rel(from_rel, from_name);
                const std::string to = child_rel(to_rel, to_name);
                int rc = fs->rename(from, to);
                if (rc != 0) st = errno_to_nfs(-rc);
                else {
                    ExportAttr moved {};
                    if (fs->stat(to, &moved) == 0) map_insert(moved, to);
                }
            }
            const bool have_fpost = !from_rel.empty() && stat_rel(from_rel, &fpost) == 0;
            const bool have_tpost = !to_rel.empty() && stat_rel(to_rel, &tpost) == 0;
            body.u32(st);
            put_wcc(body, have_fpre ? &fpre : nullptr, have_fpost ? &fpost : nullptr);
            put_wcc(body, have_tpre ? &tpre : nullptr, have_tpost ? &tpost : nullptr);
            return;
        }
        case 16: // READDIR
        case 17: { // READDIRPLUS
            uint64_t cookie = 0; uint32_t cnt = 0, dircount = 0;
            std::vector<uint8_t> verf_in;
            uint32_t st = read_fh();
            if (st == NFS3_OK && (!r.u64(cookie) || !r.opaque(verf_in))) st = NFS3ERR_INVAL;
            if (st == NFS3_OK && proc == 17) {
                if (!r.u32(dircount) || !r.u32(cnt)) st = NFS3ERR_INVAL;
            } else if (st == NFS3_OK) {
                if (!r.u32(cnt)) st = NFS3ERR_INVAL;
            }
            if (st == NFS3_OK && a.type != 2) st = NFS3ERR_NOTDIR;
            if (st == NFS3_OK && cookie != 0 &&
                (verf_in.size() != 8 || get_be64(verf_in.data()) != COOKIEVERF))
                st = NFS3ERR_BAD_COOKIE;
            ExportAttr dirpost = a;
            std::vector<ExportDirent> ents;
            if (st == NFS3_OK) {
                int rc = fs->readdir(rel, &ents);
                if (rc != 0) st = errno_to_nfs(-rc);
            }
            body.u32(st);
            put_post_attr(body, st == NFS3_OK ? &dirpost : &a);
            if (st != NFS3_OK) return;
            uint8_t cv[8]; put_be64(cv, COOKIEVERF);
            body.raw(cv, 8);
            // cookie = index of the next entry (cookie 0 = start of listing)
            const size_t total = ents.size();
            const size_t start = size_t(std::min<uint64_t>(cookie, uint64_t(total)));
            const size_t budget = cnt; // RFC 1813: reply must not exceed count bytes
            auto entry_size = [&](size_t i) {
                size_t esz = 8 + 8 + ((ents[i].name.size() + 3u) & ~3u) + 4; // fid, cookie, name, nextentry
                if (proc == 17)
                    esz += (4 + 84) + (4 + 4 + FH_LEN); // post_op_attr + post_op_fh3
                return esz;
            };
            size_t used = 0, page_end = start;
            while (page_end < total) {
                size_t esz = entry_size(page_end);
                if (used + esz > budget && page_end > start) break;
                used += esz;
                ++page_end;
            }
            body.u32(page_end > start ? 1 : 0); // entries list pointer
            for (size_t i = start; i < page_end; ++i) {
                ExportAttr ea {};
                const std::string cr = child_rel(rel, ents[i].name);
                bool have = fs->stat(cr, &ea) == 0;
                body.u64(have ? ea.file_id : ents[i].file_id);
                body.str(ents[i].name);
                body.u64(i + 1);
                if (proc == 17) {
                    if (have) {
                        put_post_attr(body, &ea);
                        map_insert(ea, cr);
                        body.u32(1);
                        encode_fh(body, ea);
                    } else {
                        body.u32(0); // name_attributes
                        body.u32(0); // name_handle
                    }
                }
                body.u32(i + 1 < page_end ? 1 : 0);
            }
            body.u32(page_end >= total ? 1 : 0);
            trace("SQNFSD readdir%s rel=%s entries=%zu page=[%zu,%zu) eof=%d", proc == 17 ? "plus" : "",
                  rel.c_str(), total, start, page_end, int(page_end >= total));
            return;
        }
        case 18: { // FSSTAT
            uint32_t st = read_fh();
            struct statvfs sv {};
            if (st == NFS3_OK && statvfs(opts.export_path.c_str(), &sv) != 0) st = NFS3ERR_IO;
            body.u32(st);
            if (st == NFS3_OK) {
                stat_rel(rel, &a);
                put_post_attr(body, &a);
                uint64_t bsize = sv.f_frsize ? sv.f_frsize : sv.f_bsize;
                body.u64(uint64_t(sv.f_blocks) * bsize);
                body.u64(uint64_t(sv.f_bfree) * bsize);
                body.u64(uint64_t(sv.f_bavail) * bsize);
                body.u64(sv.f_files);
                body.u64(sv.f_ffree);
                body.u64(sv.f_favail);
            } else {
                put_post_attr(body, nullptr);
            }
            return;
        }
        case 19: { // FSINFO
            uint32_t st = read_fh();
            body.u32(st);
            if (st == NFS3_OK) {
                stat_rel(rel, &a);
                put_post_attr(body, &a);
                body.u32(RTMAX); body.u32(RTPREF); body.u32(MULT);
                body.u32(WTMAX); body.u32(WTPREF); body.u32(MULT);
                body.u32(DTPREF);
                body.u64(0x7fffffffffffffffULL);
                body.u32(1); body.u32(0);   // time_delta
                body.u32(0x18);             // FSF_HOMOGENEOUS | FSF_CANSETTIME
            } else {
                put_post_attr(body, nullptr);
            }
            return;
        }
        case 20: { // PATHCONF
            uint32_t st = read_fh();
            body.u32(st);
            if (st == NFS3_OK) {
                stat_rel(rel, &a);
                put_post_attr(body, &a);
                body.u32(1);    // linkmax (LINK unsupported in v1)
                body.u32(255);  // name_max
                body.u32(1);    // no_trunc
                body.u32(0);    // chown_restricted
                body.u32(0);    // case_insensitive
                body.u32(1);    // case_preserving
            } else {
                put_post_attr(body, nullptr);
            }
            return;
        }
        case 21: { // COMMIT
            uint64_t off; uint32_t cnt;
            uint32_t st = read_fh();
            if (st == NFS3_OK && (!r.u64(off) || !r.u32(cnt))) st = NFS3ERR_INVAL;
            ExportAttr pre = a, post {};
            const bool fh_ok = (st == NFS3_OK);
            if (st == NFS3_OK) st = ro_check();
            if (st == NFS3_OK) {
                int fd = fs->open(rel, O_WRONLY, 0);
                if (fd < 0) st = errno_to_nfs(-fd);
                else {
                    if (fs->flush(fd) != 0) st = NFS3ERR_IO;
                    fs->close(fd);
                }
            }
            if (stat_rel(rel, &post) != 0) post = pre;
            body.u32(st);
            put_wcc(body, fh_ok ? &pre : nullptr, fh_ok ? &post : nullptr);
            if (st == NFS3_OK) body.u64(WRITEVERF);
            return;
        }
        default:
            *accept = RPC_PROC_UNAVAIL;
            return;
        }
    }

    // ---- MOUNT program 100005 v3 ----
    void mnt3_proc(uint32_t proc, XdrReader& r, XdrWriter& body, uint32_t* accept) {
        *accept = RPC_ACCEPT_SUCCESS;
        switch (proc) {
        case 0:
            return;
        case 1: { // MNT
            std::string path;
            if (!r.str(path)) { body.u32(MNT3ERR_INVAL); return; }
            std::string want = opts.export_path;
            while (want.size() > 1 && want.back() == '/') want.pop_back();
            std::string norm = path;
            while (norm.size() > 1 && norm.back() == '/') norm.pop_back();
            if (norm != want && norm != "/") { body.u32(MNT3ERR_ACCES); return; }
            ExportAttr root {};
            int rc = fs->stat("", &root);
            if (rc != 0) { body.u32(errno_to_mnt(-rc)); return; }
            map_insert(root, "");
            body.u32(MNT3_OK);
            encode_fh(body, root);
            body.u32(2); body.u32(1); body.u32(0); // auth_flavors: AUTH_UNIX, AUTH_NONE
            return;
        }
        case 2: // DUMP
            body.u32(0);
            return;
        case 3: // UMNT
        case 4: // UMNTALL
            return;
        case 5: { // EXPORT
            body.u32(1);
            body.str(opts.export_path);
            body.u32(0); // groups terminator
            body.u32(0); // exports terminator
            return;
        }
        default:
            *accept = RPC_PROC_UNAVAIL;
            return;
        }
    }

    // Returns RPC accept status; `body` carries procedure results (or the
    // low/high version pair for PROG_MISMATCH).
    uint32_t dispatch(uint32_t prog, uint32_t vers, uint32_t proc, XdrReader& r, XdrWriter& body) {
        uint32_t accept = RPC_ACCEPT_SUCCESS;
        if (prog == RPC_PROG_NFS) {
            if (vers != 3) { body.u32(3); body.u32(3); return RPC_PROG_MISMATCH; }
            nfs3_proc(proc, r, body, &accept);
        } else if (prog == RPC_PROG_MNT) {
            if (vers != 3) { body.u32(3); body.u32(3); return RPC_PROG_MISMATCH; }
            mnt3_proc(proc, r, body, &accept);
        } else {
            return RPC_PROG_UNAVAIL;
        }
        return accept;
    }

    // false -> malformed RPC: caller drops the connection without a reply (qtafs model)
    bool handle_request(const uint8_t* req, size_t len, XdrWriter& out) {
        XdrReader r(req, len);
        uint32_t xid = 0, mt = 0, rv = 0, prog = 0, vers = 0, proc = 0;
        if (!r.u32(xid) || !r.u32(mt) || !r.u32(rv) || !r.u32(prog) || !r.u32(vers) || !r.u32(proc) ||
            mt != RPC_CALL || rv != RPC_VERS)
            return false;
        // credentials + verifier: parsed and skipped (AUTH_NONE/AUTH_UNIX accepted)
        for (int i = 0; i < 2; ++i) {
            uint32_t f = 0, l = 0;
            if (!r.u32(f) || !r.u32(l) || !r.skip((l + 3u) & ~3u)) return false;
        }
        XdrWriter body;
        uint32_t accept = dispatch(prog, vers, proc, r, body);
        out.b.clear();
        out.u32(xid); out.u32(RPC_REPLY); out.u32(RPC_MSG_ACCEPTED);
        out.u32(0); out.u32(0); // verifier: AUTH_NONE, len 0
        out.u32(accept);
        out.b.insert(out.b.end(), body.b.begin(), body.b.end());
        trace("SQNFSD rpc prog=%u vers=%u proc=%u accept=%u reply=%zu bytes", prog, vers, proc, accept, out.b.size());
        return true;
    }

    void serve_conn(int c) {
        {
            std::lock_guard<std::mutex> lk(conns_mu);
            conns.insert(c);
        }
        uint8_t rm[4];
        while (!stop.load()) {
            if (read_full_to(c, rm, 4, 15000) != 0) break;
            uint32_t m = get_be32(rm), mlen = m & 0x7fffffffu;
            if (!(m & 0x80000000u) || mlen < 24 || mlen > RPC_MAX_MSG) break;
            std::vector<uint8_t> req(mlen);
            if (read_full_to(c, req.data(), mlen, 10000) != 0) break;
            XdrWriter out;
            if (!handle_request(req.data(), mlen, out)) break; // garbage -> drop
            uint8_t out_rm[4];
            put_be32(out_rm, 0x80000000u | uint32_t(out.b.size()));
            if (write_full_to(c, out_rm, 4, 3000) != 0 || write_full_to(c, out.b.data(), out.b.size(), 15000) != 0) break;
        }
        close(c);
        std::lock_guard<std::mutex> lk(conns_mu);
        conns.erase(c);
    }

    void udp_loop() {
        std::vector<uint8_t> buf(65536);
        while (!stop.load()) {
            if (wait_fd(udp_s, POLLIN, 200) != 0) continue;
            struct sockaddr_in peer {};
            socklen_t plen = sizeof(peer);
            ssize_t n = recvfrom(udp_s, buf.data(), buf.size(), MSG_TRUNC,
                                 reinterpret_cast<struct sockaddr*>(&peer), &plen);
            if (n <= 0) continue;
            if (size_t(n) > buf.size()) continue; // truncated datagram: drop
            XdrWriter out;
            if (!handle_request(buf.data(), size_t(n), out)) continue;
            sendto(udp_s, out.b.data(), out.b.size(), 0,
                   reinterpret_cast<struct sockaddr*>(&peer), plen);
        }
    }

    void accept_loop() {
        while (!stop.load()) {
            if (wait_fd(tcp_l, POLLIN, 200) != 0) continue;
            int c = accept4(tcp_l, nullptr, nullptr, SOCK_CLOEXEC);
            if (c < 0) continue;
            int one = 1;
            setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            std::lock_guard<std::mutex> lk(conns_mu);
            conn_ths.emplace_back([this, c] { serve_conn(c); });
        }
    }

    int start(std::string* err) {
        std::string e;
        if (opts.export_fs) {
            // ownership transfers to the server (same lifetime as a built one)
            fs = std::unique_ptr<IExportFs>(opts.export_fs);
        } else {
            fs = make_export_fs(opts.backend, opts.export_path, opts.readonly, &e);
        }
        if (!fs) { if (err) *err = e; return -1; }
        tcp_l = tcp_listen_on(opts.bind_ip, opts.port, 64, &e);
        if (tcp_l < 0) { if (err) *err = e; return -1; }
        udp_s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (udp_s >= 0) {
            int one = 1;
            setsockopt(udp_s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            struct sockaddr_in sa {};
            sa.sin_family = AF_INET;
            sa.sin_port = htons(opts.port);
            if (inet_pton(AF_INET, opts.bind_ip.c_str(), &sa.sin_addr) != 1) sa.sin_addr.s_addr = htonl(INADDR_ANY);
            if (bind(udp_s, reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa)) != 0) {
                close(udp_s); udp_s = -1;
            }
        }
        if (udp_s < 0) {
            if (err) *err = "udp bind " + opts.bind_ip + ":" + std::to_string(opts.port) + " failed";
            close(tcp_l); tcp_l = -1;
            return -1;
        }
        struct sockaddr_in la {};
        socklen_t ll = sizeof(la);
        if (getsockname(tcp_l, reinterpret_cast<struct sockaddr*>(&la), &ll) == 0)
            bound_port = ntohs(la.sin_port);
        signal(SIGPIPE, SIG_IGN);
        accept_th = std::thread([this] { accept_loop(); });
        udp_th = std::thread([this] { udp_loop(); });
        std::fprintf(stderr, "SQNFSD-READY port=%u backend=%s export=%s readonly=%d\n",
                     unsigned(bound_port), fs->name(), opts.export_path.c_str(), int(opts.readonly));
        return 0;
    }

    void stop_all() {
        if (stop.exchange(true)) return;
        if (tcp_l >= 0) { shutdown(tcp_l, SHUT_RDWR); close(tcp_l); tcp_l = -1; }
        if (udp_s >= 0) { shutdown(udp_s, SHUT_RDWR); close(udp_s); udp_s = -1; }
        {
            std::lock_guard<std::mutex> lk(conns_mu);
            for (int c : conns) shutdown(c, SHUT_RDWR);
        }
        if (accept_th.joinable()) accept_th.join();
        if (udp_th.joinable()) udp_th.join();
        std::vector<std::thread> ths;
        {
            std::lock_guard<std::mutex> lk(conns_mu);
            ths.swap(conn_ths);
        }
        for (auto& t : ths) if (t.joinable()) t.join();
    }
};

Nfs3Server::Nfs3Server(NfsdOptions opts) : impl_(new Impl(std::move(opts))) {}
Nfs3Server::~Nfs3Server() { impl_->stop_all(); delete impl_; }
int Nfs3Server::start(std::string* err) { return impl_->start(err); }
void Nfs3Server::stop() { impl_->stop_all(); }
bool Nfs3Server::running() const { return impl_->tcp_l >= 0 && !impl_->stop.load(); }
uint16_t Nfs3Server::port() const { return impl_->bound_port; }
const NfsdOptions& Nfs3Server::options() const { return impl_->opts; }

} // namespace squfs
