// SPDX-License-Identifier: GPL-3.0
#pragma once
// SQUFS SMB2.1 userspace server (MS-SMB2 dialect 0x0210) — Front-End gateway of
// the SQUFS target layer (Canon G.1, know-how QTAFS §1), the CIFS/SMB entry of
// the target matrix next to NFSv3 (squfs_nfsd, ADR-112).
//   * storage access behind the SAME IExportFs adapter as NFSv3 (squfs_nfsd.h):
//     `posix` backend exports a host directory today; the `squfs` stub returns
//     -EOPNOTSUPP until the FS layer plugs in behind the same signatures;
//   * minimal SMB2.1: NEGOTIATE, SESSION_SETUP (raw NTLMSSP, anonymous/guest
//     context — no secrets are kept or checked anywhere, Canon: no secrets in
//     the contour), TREE_CONNECT, CREATE, READ, WRITE, CLOSE, FLUSH, ECHO,
//     QUERY_DIRECTORY, QUERY_INFO, LOGOFF, TREE_DISCONNECT; delete is served
//     by CREATE(FILE_DELETE_ON_CLOSE)+CLOSE;
//   * TCP port 445 by default (0 = ephemeral for tests), NetBIOS session
//     framing (NBSS type 0x00); one connection = one thread (qtafs/NFSd model).
#include <cstdint>
#include <memory>
#include <string>
#include <sys/types.h>

namespace squfs {

class IExportFs; // squfs_nfsd.h — the shared storage adapter contract

struct SmbdOptions {
    std::string export_path;              // path handed to the backend as root
    std::string backend = "posix";
    std::string bind_ip = "0.0.0.0";
    uint16_t port = 445;                  // port 0 = ephemeral (tests)
    bool readonly = false;
    std::string share_name = "squfs";     // the single exported tree name
    // Release-audit wave: optional injected storage adapter (same contract as
    // the NFSv3 front-end; e.g. a domain-guarded IExportFs). When null the
    // server builds one from backend/export_path as before. Ownership transfers to the server at start().
    IExportFs* export_fs = nullptr;
};

class Smb2Server {
public:
    explicit Smb2Server(SmbdOptions opts);
    ~Smb2Server();
    Smb2Server(const Smb2Server&) = delete;
    Smb2Server& operator=(const Smb2Server&) = delete;

    int start(std::string* err);
    void stop();
    bool running() const;
    uint16_t port() const;                // actual bound port (after start)
    const SmbdOptions& options() const;

private:
    struct Impl;
    Impl* impl_;                          // pimpl: keeps <thread>/<mutex> out of the header
};

} // namespace squfs
