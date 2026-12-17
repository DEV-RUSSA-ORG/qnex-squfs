// SPDX-License-Identifier: GPL-3.0
#pragma once
#include <cstddef>
#include <cstdint>

namespace squfs {

uint64_t now_ms();

// Blocking I/O primitives with poll-based deadlines (qtafs tcp helpers, inheritance matrix:
// "network :143-191" — vetted under iSCSI/NFS/FC load; foundation of the future PQC transport).
// All return 0 on success and -1 on timeout/error.
int read_full_to(int fd, void* buf, size_t n, int tmo_ms);
int write_full_to(int fd, const void* buf, size_t n, int tmo_ms);

int tcp_listen(int port, const char* ip = "0.0.0.0", int backlog = 64);
int tcp_connect(const char* ip, int port, int tmo_ms = 3000);

} // namespace squfs
