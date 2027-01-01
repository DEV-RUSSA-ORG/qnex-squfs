// SPDX-License-Identifier: GPL-3.0
// ЭТАП 5 (task b): squfs-rest daemon — embedded REST gateway (squfs_rest).
// Serves every SQUFS01 image found under --root through the /v1 API.
#include "squfs_rest.h"

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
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
    uint16_t port = 8080;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--root" && i + 1 < argc) root = argv[++i];
        else if (a == "--port" && i + 1 < argc) port = static_cast<uint16_t>(std::atoi(argv[++i]));
        else {
            std::fprintf(stderr, "usage: squfs-rest --root <dir> [--port <n>]\n");
            return 64;
        }
    }
    struct stat st {};
    if (::stat(root.c_str(), &st) != 0) {
        std::fprintf(stderr, "squfs-rest: root %s: %s\n", root.c_str(), std::strerror(errno));
        return 1;
    }
    squfs::RestServer srv(root);
    std::string err;
    if (srv.start(port, err) != 0) {
        std::fprintf(stderr, "squfs-rest: start: %s\n", err.c_str());
        return 1;
    }
    std::signal(SIGINT, on_sig);
    std::signal(SIGTERM, on_sig);
    std::printf("squfs-rest listening on %s root=%s\n", srv.base_url().c_str(), root.c_str());
    std::fflush(stdout);
    while (!g_stop) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    srv.stop();
    std::printf("squfs-rest stopped\n");
    return 0;
}
