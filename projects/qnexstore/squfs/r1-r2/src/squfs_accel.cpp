// SPDX-License-Identifier: GPL-3.0
// SQUFS ЭТАП 6 (stage6): accelerator plugin framework — registry, init-time
// selection, dispatchers. Selection rule: among registered plugins prefer
// hardware caps (popcount of caps mask), tie-break by registration order;
// SQUFS_ACCEL pins the choice for differential tests. The framework itself
// is portable; the NASM plugin registers only on x86_64.
#include "squfs_accel.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
namespace squfs {

// Implemented by the plugin TUs (squfs_accel_c.cpp + squfs_accel_nasm.cpp).
void accel_register_builtin_plugins();

namespace {

constexpr size_t kMaxPlugins = 8;
const IAccel* g_plugins[kMaxPlugins];
size_t g_plugin_count = 0;
std::mutex g_registry_mu;
std::atomic<const IAccel*> g_current{nullptr};

const IAccel* select_locked() {
    const char* env = std::getenv("SQUFS_ACCEL");
    if (env && env[0]) {
        for (size_t i = 0; i < g_plugin_count; ++i)
            if (std::strcmp(g_plugins[i]->name, env) == 0) return g_plugins[i];
        std::fprintf(stderr, "squfs-accel: SQUFS_ACCEL='%s' unknown, using default selection\n", env);
    }
    const IAccel* best = nullptr;
    uint64_t best_caps = 0;
    for (size_t i = 0; i < g_plugin_count; ++i) {
        uint64_t c = g_plugins[i]->caps;
        if (!best || c > best_caps) { best = g_plugins[i]; best_caps = c; }
    }
    return best;
}

} // namespace

void accel_register(const IAccel* plugin) {
    if (!plugin) return;
    std::lock_guard<std::mutex> lk(g_registry_mu);
    if (g_plugin_count >= kMaxPlugins) {
        std::fprintf(stderr, "squfs-accel: plugin table full, '%s' ignored\n", plugin->name);
        return;
    }
    for (size_t i = 0; i < g_plugin_count; ++i)
        if (g_plugins[i] == plugin) return;  // idempotent
    g_plugins[g_plugin_count++] = plugin;
}

void accel_init() {
    static std::once_flag once;
    std::call_once(once, [] {
        // Registration is mutex-safe on its own; the registry lock is taken
        // only for the final selection.
        accel_register_builtin_plugins();
        std::lock_guard<std::mutex> lk(g_registry_mu);
        const IAccel* best = select_locked();
        if (!best) {
            std::fprintf(stderr, "squfs-accel: no plugins registered\n");
            std::abort();
        }
        g_current.store(best, std::memory_order_release);
    });
}

const IAccel* accel_current() {
    const IAccel* p = g_current.load(std::memory_order_acquire);
    if (!p) {
        accel_init();
        p = g_current.load(std::memory_order_acquire);
    }
    return p;
}

const IAccel* accel_find(const char* name) {
    accel_init();
    std::lock_guard<std::mutex> lk(g_registry_mu);
    for (size_t i = 0; i < g_plugin_count; ++i)
        if (std::strcmp(g_plugins[i]->name, name) == 0) return g_plugins[i];
    return nullptr;
}

uint32_t accel_crc32c(const void* data, size_t len) { return accel_current()->crc32c(data, len); }

void accel_copy(void* dst, const void* src, size_t len) {
    accel_current()->copy(dst, src, len);
}

void accel_xor_blocks(uint8_t* dst, const uint8_t* a, const uint8_t* b, size_t len) {
    accel_current()->xor_blocks(dst, a, b, len);
}

void accel_gf2_mul64(uint64_t a, uint64_t b, uint64_t out[2]) {
    accel_current()->gf2_mul64(a, b, out);
}

void accel_pair(const uint8_t h1[64], uint8_t twin[64], const uint16_t perm[512]) {
    accel_current()->pair(h1, twin, perm);
}

void accel_unpair(const uint8_t twin[64], uint8_t h1[64], const uint16_t inv_perm[512]) {
    accel_current()->unpair(twin, h1, inv_perm);
}

} // namespace squfs
