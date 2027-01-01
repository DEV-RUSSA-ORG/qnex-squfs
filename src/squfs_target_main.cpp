// SPDX-License-Identifier: GPL-3.0
// squfs-target — SQUFS target daemon (ЭТАП 3, Canon G.1 Front-End gateway).
//
// Usage:
//   squfs-target iscsi://<ip>:<port> --backend <image-or-blockdev> [--readonly] [--buffered]
//
// Backend is a raw image file or a block device (e.g. /dev/qnex-bound device).
// Default mode is RW with O_DIRECT; --buffered disables O_DIRECT, --readonly
// opens the device read-only (writes answer DATA PROTECT sense).
#include "squfs_target_iscsi.h"
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <signal.h>
#include <time.h>

namespace {

std::atomic<bool> g_stop { false };

void on_signal(int) {
    g_stop.store(true);
}

void usage(const char* argv0) {
    std::fprintf(stderr,
                 "usage: %s iscsi://<ip>:<port> --backend <path> [--readonly] [--buffered] [--product <name>]\n",
                 argv0);
}

} // namespace

int main(int argc, char** argv) {
    std::string listen_spec, backend, product = "SQUFS TARGET    ";
    bool readonly = false, buffered = false;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--backend" && i + 1 < argc) {
            backend = argv[++i];
        } else if (a == "--readonly") {
            readonly = true;
        } else if (a == "--buffered") {
            buffered = true;
        } else if (a == "--product" && i + 1 < argc) {
            product = argv[++i];
        } else if (a.rfind("iscsi://", 0) == 0) {
            listen_spec = a.substr(8);
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (listen_spec.empty() || backend.empty()) {
        usage(argv[0]);
        return 2;
    }
    const size_t col = listen_spec.rfind(':');
    if (col == std::string::npos) {
        usage(argv[0]);
        return 2;
    }
    const std::string ip = listen_spec.substr(0, col);
    const int port = std::atoi(listen_spec.c_str() + col + 1);
    if (port <= 0 || port > 65535) {
        std::fprintf(stderr, "squfs-target: invalid port in '%s'\n", listen_spec.c_str());
        return 2;
    }

    squfs::FileBlockDev dev;
    std::string err;
    if (dev.open(backend, !readonly, !buffered, err) != 0) {
        std::fprintf(stderr, "TARGET-BACKEND-FAIL %s\n", err.c_str());
        return 1;
    }
    const squfs::BlockDevInfo bi = dev.info();
    if (bi.total_blocks == 0) {
        std::fprintf(stderr, "TARGET-BACKEND-FAIL %s: empty device\n", backend.c_str());
        return 1;
    }

    squfs::NoFence fence;
    squfs::IscsiTarget target(&dev, &fence, product);
    if (target.init(ip, (uint16_t)port, err) != 0) {
        std::fprintf(stderr, "TARGET-LISTEN-FAIL %s\n", err.c_str());
        return 1;
    }

    struct sigaction sa {};
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);

    std::printf("SQUFS-TARGET-READY proto=iscsi ip=%s port=%u blocks=%llu ro=%d direct=%d backend=%s\n",
                ip.c_str(), (unsigned)target.port(), (unsigned long long)bi.total_blocks,
                readonly ? 1 : 0, buffered ? 0 : 1, backend.c_str());
    std::fflush(stdout);

    std::thread srv([&] { target.run(); });
    while (!g_stop.load()) {
        struct timespec ts { 0, 200000000 };
        nanosleep(&ts, nullptr);
    }
    target.request_stop();
    srv.join();
    std::printf("SQUFS-TARGET-STOPPED blocks=%llu ro=%d\n",
                (unsigned long long)bi.total_blocks, readonly ? 1 : 0);
    return 0;
}
