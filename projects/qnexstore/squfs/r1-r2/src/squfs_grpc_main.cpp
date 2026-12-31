// SPDX-License-Identifier: GPL-3.0
// Release-audit wave: squfs-grpcd daemon — the real gRPC serving side of
// idl/squfs.proto (SqufsManager) over a unix socket or TCP. Every SQUFS01
// image under --root is served through the manager API.
#include "squfs_grpc_server.h"

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

namespace {
volatile std::sig_atomic_t g_stop = 0;
void on_sig(int) { g_stop = 1; }
} // namespace

int main(int argc, char** argv) {
    std::string root = ".";
    std::string listen = "unix:./squfs-manager.sock";
    uint32_t rep_n = 0;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--root" && i + 1 < argc) root = argv[++i];
        else if (a == "--listen" && i + 1 < argc) listen = argv[++i];
        else if (a == "--rep-n" && i + 1 < argc) rep_n = static_cast<uint32_t>(std::atoi(argv[++i]));
        else {
            std::fprintf(stderr, "usage: squfs-grpcd --root <dir> [--listen unix:<path>|host:port] [--rep-n <n>]\n");
            return 64;
        }
    }
    struct stat st {};
    if (::stat(root.c_str(), &st) != 0) {
        std::fprintf(stderr, "squfs-grpcd: root %s: %s\n", root.c_str(), std::strerror(errno));
        return 1;
    }
    squfs::GrpcManagerServer srv(root, rep_n);
    std::string err;
    if (srv.start(listen, err) != 0) {
        std::fprintf(stderr, "squfs-grpcd: start: %s\n", err.c_str());
        return 1;
    }
    std::signal(SIGINT, on_sig);
    std::signal(SIGTERM, on_sig);
    std::printf("squfs-grpcd listening on %s root=%s\n", listen.c_str(), root.c_str());
    std::fflush(stdout);
    while (!g_stop) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    srv.stop();
    std::printf("squfs-grpcd stopped\n");
    return 0;
}
