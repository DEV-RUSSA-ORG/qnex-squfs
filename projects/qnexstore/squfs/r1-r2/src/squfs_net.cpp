// SPDX-License-Identifier: GPL-3.0
#include "squfs_net.h"
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

namespace squfs {

uint64_t now_ms() {
    struct timeval tv {};
    gettimeofday(&tv, nullptr);
    return (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)tv.tv_usec / 1000ULL;
}

int read_full_to(int fd, void* buf, size_t n, int tmo_ms) {
    uint8_t* p = (uint8_t*)buf;
    uint64_t dl = now_ms() + (uint64_t)tmo_ms;
    while (n > 0) {
        uint64_t now = now_ms();
        if (now >= dl) return -1;
        struct pollfd pfd { fd, POLLIN, 0 };
        int r = poll(&pfd, 1, (int)(dl - now));
        if (r <= 0 || (pfd.revents & (POLLERR | POLLNVAL))) return -1;
        ssize_t k = ::read(fd, p, n);
        if (k <= 0) { if (k < 0 && errno == EINTR) continue; return -1; }
        p += k; n -= (size_t)k;
    }
    return 0;
}

int write_full_to(int fd, const void* buf, size_t n, int tmo_ms) {
    const uint8_t* p = (const uint8_t*)buf;
    uint64_t dl = now_ms() + (uint64_t)tmo_ms;
    while (n > 0) {
        uint64_t now = now_ms();
        if (now >= dl) return -1;
        struct pollfd pfd { fd, POLLOUT, 0 };
        int r = poll(&pfd, 1, (int)(dl - now));
        if (r <= 0 || (pfd.revents & (POLLERR | POLLNVAL))) return -1;
        ssize_t k = ::write(fd, p, n);
        if (k <= 0) { if (k < 0 && errno == EINTR) continue; return -1; }
        p += k; n -= (size_t)k;
    }
    return 0;
}

int tcp_listen(int port, const char* ip, int backlog) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa {};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) { close(fd); return -1; }
    if (bind(fd, (struct sockaddr*)&sa, sizeof(sa)) != 0 || listen(fd, backlog) != 0) { close(fd); return -1; }
    return fd;
}

int tcp_connect(const char* ip, int port, int tmo_ms) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in sa {};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) { close(fd); return -1; }

    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0) { close(fd); return -1; }
    int rc = connect(fd, (struct sockaddr*)&sa, sizeof(sa));
    if (rc != 0 && errno == EINPROGRESS) {
        struct pollfd pfd { fd, POLLOUT, 0 };
        rc = poll(&pfd, 1, tmo_ms);
        if (rc > 0) {
            int soerr = 0;
            socklen_t sl = sizeof(soerr);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) == 0 && soerr == 0) rc = 0;
            else { errno = soerr ? soerr : ECONNREFUSED; rc = -1; }
        } else {
            rc = -1;
        }
    } else if (rc != 0) {
        rc = -1;
    }
    if (rc != 0) { close(fd); return -1; }
    fcntl(fd, F_SETFL, fl);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    return fd;
}

} // namespace squfs
