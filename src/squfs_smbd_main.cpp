// SPDX-License-Identifier: GPL-3.0
// squfs-smbd — SQUFS SMB2.1 Front-End daemon (MS-SMB2 dialect 0x0210, userspace).
//
//   squfs-smbd --export <path> [--backend posix|squfs] [--share <name>]
//              [--port 445] [--bind 0.0.0.0] [--readonly]
//
// Storage access behind the same IExportFs adapter as squfs-nfsd (ADR-112);
// NTLMSSP anonymous/guest context only — no secrets are kept or checked.
// Default port 445 requires root or CAP_NET_BIND_SERVICE on the target host.
#include "squfs_smbd.h"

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
        "squfs-smbd — SQUFS SMB2.1 userspace server (MS-SMB2, Front-End per Canon G.1)\n"
        "usage: squfs-smbd --export <path> [options]\n"
        "  --export <path>        directory to export (posix backend)\n"
        "  --backend posix|squfs  export backend (default: posix; squfs = stub, EOPNOTSUPP)\n"
        "  --share <name>         exported tree name (default: squfs)\n"
        "  --port <n>             TCP port, default 445 (0 = ephemeral)\n"
        "  --bind <ip>            listen address, default 0.0.0.0\n"
        "  --readonly             reject all mutating operations with STATUS_MEDIA_WRITE_PROTECTED\n"
        "  --help                 this text\n"
        "env: SQSMBD_TRACE=1      per-message trace to stderr\n");
}

} // namespace

int main(int argc, char** argv) {
    squfs::SmbdOptions opts;
    opts.port = 445;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&](const char* what) -> const char* {
            if (i + 1 >= argc) { std::fprintf(stderr, "squfs-smbd: missing value for %s\n", what); std::exit(2); }
            return argv[++i];
        };
        if (a == "--export") opts.export_path = next("--export");
        else if (a == "--backend") opts.backend = next("--backend");
        else if (a == "--share") opts.share_name = next("--share");
        else if (a == "--port") opts.port = uint16_t(std::atoi(next("--port")));
        else if (a == "--bind") opts.bind_ip = next("--bind");
        else if (a == "--readonly") opts.readonly = true;
        else if (a == "--help") { usage(stdout); return 0; }
        else { std::fprintf(stderr, "squfs-smbd: unknown argument '%s'\n", a.c_str()); usage(stderr); return 2; }
    }
    if (opts.export_path.empty()) {
        std::fprintf(stderr, "squfs-smbd: --export is required\n");
        usage(stderr);
        return 2;
    }

    squfs::Smb2Server server(std::move(opts));
    std::string err;
    if (server.start(&err) != 0) {
        std::fprintf(stderr, "squfs-smbd: start failed: %s\n", err.c_str());
        return 1;
    }
    struct sigaction sa {};
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
    std::fprintf(stderr, "squfs-smbd: running (pid %d), Ctrl-C to stop\n", int(getpid()));
    while (!g_stop.load()) pause();
    server.stop();
    std::fprintf(stderr, "squfs-smbd: stopped\n");
    return 0;
}
