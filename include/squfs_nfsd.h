// SPDX-License-Identifier: GPL-3.0
#pragma once
// SQUFS NFSv3 userspace server (RFC 1813) + MOUNTv3 — Front-End gateway of the
// SQUFS target layer (Canon G.1, know-how QTAFS §1). Rewritten from the battle-tested
// qtafs Nfs3Server (qnexstor.cpp:1276-1785, gate M5) for the SQUFS tree:
//   * 32-byte self-verifying filehandle {magic, export-id, inode/key, generation,
//     reserved, Streebog-256/64-truncated checksum} (Canon A.4: GOST inside the contour);
//   * storage access isolated behind IExportFs — `posix` backend exports a host
//     directory today; the `squfs` stub returns -EOPNOTSUPP until increment 04
//     (SQUFS FS layer) plugs in behind the same signatures;
//   * TCP (default, port 2049) and UDP; one connection = one thread (qtafs model).
#include <cstdint>
#include <memory>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <vector>

namespace squfs {

// ---------------------------------------------------------------------------
// Export filesystem adapter (contract for the increment 04 FS layer).
// Paths are always relative to the export root and consist of exactly one
// component: the NFSd layer rejects any name containing '/', so path
// traversal outside the export is impossible by construction.
// All methods return 0 on success or -errno on failure.
// ---------------------------------------------------------------------------
struct ExportAttr {
    uint64_t file_id = 0;     // inode (posix) / object key (squfs)
    uint32_t generation = 0;  // changes when the object metadata is replaced (stale detection)
    uint32_t type = 0;        // NF3REG=1, NF3DIR=2, NF3LNK=5 (as in fattr3)
    uint32_t mode = 0;        // permission bits only (07777)
    uint32_t nlink = 1;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint64_t size = 0;
    uint64_t used = 0;        // bytes allocated for the object
    int64_t atime_sec = 0; int32_t atime_nsec = 0;
    int64_t mtime_sec = 0; int32_t mtime_nsec = 0;
    int64_t ctime_sec = 0; int32_t ctime_nsec = 0;
};

struct ExportDirent {
    std::string name;         // single path component, "." / ".." excluded by the backend
    uint64_t file_id = 0;     // filled by backend->stat() when serving READDIRPLUS
};

struct ExportSetattr {
    bool set_mode = false;  uint32_t mode = 0;
    bool set_uid = false;   uint32_t uid = 0;
    bool set_gid = false;   uint32_t gid = 0;
    bool set_size = false;  uint64_t size = 0;
    bool set_atime = false; int64_t atime_sec = 0; int32_t atime_nsec = 0;
    bool set_mtime = false; int64_t mtime_sec = 0; int32_t mtime_nsec = 0;
};

class IExportFs {
public:
    virtual ~IExportFs() = default;
    virtual const char* name() const = 0;

    virtual int stat(const std::string& rel, ExportAttr* out) = 0;
    // open() returns a backend file handle (>= 0) or -errno. flags: O_RDONLY / O_WRONLY.
    virtual int open(const std::string& rel, int flags, uint32_t mode) = 0;
    virtual ssize_t read(int fh, uint64_t offset, void* buf, size_t len) = 0;
    virtual ssize_t write(int fh, uint64_t offset, const void* buf, size_t len) = 0;
    virtual int flush(int fh) = 0;   // COMMIT / WRITE stable=FILE_SYNC
    virtual int close(int fh) = 0;

    virtual int create(const std::string& rel, uint32_t mode, bool exclusive) = 0; // O_CREAT[|O_EXCL]
    virtual int mkdir(const std::string& rel, uint32_t mode) = 0;
    virtual int remove(const std::string& rel) = 0;
    virtual int rmdir(const std::string& rel) = 0;
    virtual int rename(const std::string& from, const std::string& to) = 0;
    virtual int setattr(const std::string& rel, const ExportSetattr& sa) = 0;
    // Full directory listing, sorted by name; the server pages it by cookie index.
    virtual int readdir(const std::string& rel, std::vector<ExportDirent>* out) = 0;
};

// Factory. "posix" — export an existing host directory. "squfs" — stub returning
// -EOPNOTSUPP on every call until the increment 04 FS layer provides a real backend.
std::unique_ptr<IExportFs> make_export_fs(const std::string& backend, const std::string& root,
                                          bool readonly, std::string* err);

// ---------------------------------------------------------------------------
// NFSv3 / MOUNTv3 server.
// Serves programs 100003 v3 and 100005 v3 on the same TCP and UDP listeners;
// no rpcbind dependency (clients pass -o port=<p>,mountport=<p>).
// ---------------------------------------------------------------------------
struct NfsdOptions {
    std::string export_path;              // path handed to the backend as root
    std::string backend = "posix";
    std::string bind_ip = "0.0.0.0";
    uint16_t port = 2049;                 // port 0 = ephemeral (tests)
    bool readonly = false;
    // Release-audit wave: optional injected storage adapter (e.g. a
    // domain-guarded IExportFs). When null the server builds one from
    // backend/export_path as before. Ownership transfers to the server at start().
    IExportFs* export_fs = nullptr;
};

class Nfs3Server {
public:
    explicit Nfs3Server(NfsdOptions opts);
    ~Nfs3Server();
    Nfs3Server(const Nfs3Server&) = delete;
    Nfs3Server& operator=(const Nfs3Server&) = delete;

    int start(std::string* err);
    void stop();
    bool running() const;
    uint16_t port() const;                // actual bound port (after start)
    const NfsdOptions& options() const;

private:
    struct Impl;
    Impl* impl_;                          // pimpl: keeps <thread>/<mutex> out of the header
};

} // namespace squfs
