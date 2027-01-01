// SPDX-License-Identifier: GPL-3.0
// squfs-nfsd — SQUFS NFSv3 Front-End daemon (RFC 1813 + MOUNTv3, userspace).
//
//   squfs-nfsd --export <path> [--backend posix|squfs] [--port 2049]
//              [--bind 0.0.0.0] [--readonly]
//
// Serves programs 100003/100005 v3 on one TCP+UDP port pair; no rpcbind needed
// (clients: mount -o proto=tcp,port=<p>,mountport=<p> ...). Default port 2049
// requires root or CAP_NET_BIND_SERVICE on the target host.
#include "squfs_nfsd.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <signal.h>
#include <string>
#include <unistd.h>

namespace {

std::atomic<bool> g_stop { false };

void on_signal(int) { g_stop.store(true); }

void usage(FILE* f) {
    std::fprintf(f,
        "squfs-nfsd — SQUFS NFSv3 userspace server (RFC 1813 + MOUNTv3, Front-End per Canon G.1)\n"
        "usage: squfs-nfsd --export <path> [options]\n"
        "  --export <path>        directory to export (posix backend)\n"
        "  --backend posix|squfs  export backend (default: posix; squfs = stub, EOPNOTSUPP)\n"
        "  --port <n>             TCP/UDP port, default 2049 (0 = ephemeral)\n"
        "  --bind <ip>            listen address, default 0.0.0.0\n"
        "  --readonly             reject all mutating operations with NFS3ERR_ROFS\n"
        "  --help                 this text\n"
        "env: SQNFSD_TRACE=1      per-RPC trace to stderr\n");
}

} // namespace

int main(int argc, char** argv) {
    squfs::NfsdOptions opts;
    opts.port = 2049;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&](const char* what) -> const char* {
            if (i + 1 >= argc) { std::fprintf(stderr, "squfs-nfsd: missing value for %s\n", what); std::exit(2); }
            return argv[++i];
        };
        if (a == "--export") opts.export_path = next("--export");
        else if (a == "--backend") opts.backend = next("--backend");
        else if (a == "--port") opts.port = uint16_t(std::atoi(next("--port")));
        else if (a == "--bind") opts.bind_ip = next("--bind");
        else if (a == "--readonly") opts.readonly = true;
        else if (a == "--help") { usage(stdout); return 0; }
        else { std::fprintf(stderr, "squfs-nfsd: unknown argument '%s'\n", a.c_str()); usage(stderr); return 2; }
    }
    if (opts.export_path.empty()) {
        std::fprintf(stderr, "squfs-nfsd: --export is required\n");
        usage(stderr);
        return 2;
    }

    squfs::Nfs3Server server(std::move(opts));
    std::string err;
    if (server.start(&err) != 0) {
        std::fprintf(stderr, "squfs-nfsd: start failed: %s\n", err.c_str());
        return 1;
    }
    struct sigaction sa {};
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
    std::fprintf(stderr, "squfs-nfsd: running (pid %d), Ctrl-C to stop\n", int(getpid()));
    while (!g_stop.load()) pause();
    server.stop();
    std::fprintf(stderr, "squfs-nfsd: stopped\n");
    return 0;
}
