// МИНЕРАЛ v0.1 — майнер Роя (C++20). Повелитель Рой, 2026-11-21.
// Режимы: --selftest (SHA-256 вектор) | --bench [с] (hashrate) | --run (балансировщик+телеметрия)
// Потребитель токенов: Kimi Code. Приоритеты: инференс > зерлинги > МИНЕРАЛ.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <thread>
#include <atomic>
#include <chrono>
#include <fstream>
#include <sstream>
#include <unistd.h>

extern "C" void sha256_compress(uint32_t *state, const uint8_t *block);

static const uint32_t H0[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                               0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};

static std::string sha256_hex(const std::string &msg) {
    uint32_t st[8]; memcpy(st, H0, sizeof(st));
    std::vector<uint8_t> m(msg.begin(), msg.end());
    uint64_t bitlen = (uint64_t)m.size() * 8;
    m.push_back(0x80);
    while (m.size() % 64 != 56) m.push_back(0);
    for (int i = 7; i >= 0; --i) m.push_back((bitlen >> (i * 8)) & 0xff);
    for (size_t off = 0; off < m.size(); off += 64)
        sha256_compress(st, m.data() + off);
    char buf[65];
    for (int i = 0; i < 8; i++) snprintf(buf + i * 8, 9, "%08x", st[i]);
    return std::string(buf, 64);
}

// hashrate-ядро: двойное сжатие на счётчике (горячий цикл v0.1; RandomX — этап 2)
static void mine_cycles(std::atomic<uint64_t> &cyc, std::atomic<bool> &run,
                        std::atomic<bool> &pause, uint32_t seed) {
    uint32_t st[8]; uint8_t blk[64];
    memset(blk, 0, sizeof(blk)); memcpy(blk, &seed, 4);
    while (run.load()) {
        if (pause.load()) { usleep(200000); continue; }
        for (int i = 0; i < 100000 && run.load(); i++) {
            memcpy(st, H0, sizeof(st)); sha256_compress(st, blk);
            memcpy(st, H0, sizeof(st)); sha256_compress(st, blk);
            cyc.fetch_add(1);
        }
    }
}

static double load1() {
    std::ifstream f("/proc/loadavg"); std::string l;
    if (!std::getline(f, l)) return 99.0;
    return std::stod(l.substr(0, l.find(' ')));
}

static void telemetry(const std::string &line) {
    const char *root = getenv("SWARM_ROOT"); if (!root) root = "/swarm";
    std::string p = std::string(root) + "/telemetry/mineral.jsonl";
    std::ofstream f(p, std::ios::app); f << line << "\n";
}

int main(int argc, char **argv) {
    std::string mode = argc > 1 ? argv[1] : "--selftest";
    if (mode == "--selftest") {
        auto h = sha256_hex("abc");
        const char *ref = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        printf("sha256(\"abc\") = %s\n", h.c_str());
        if (h == ref) { printf("SELFTEST PASS\n"); return 0; }
        printf("SELFTEST FAIL (ref %s)\n", ref); return 1;
    }
    if (mode == "--bench") {
        int secs = argc > 2 ? atoi(argv[2]) : 5;
        std::atomic<uint64_t> cyc{0}; std::atomic<bool> run{true}, pause{false};
        std::thread t(mine_cycles, std::ref(cyc), std::ref(run), std::ref(pause), 0x514e4558u);
        usleep(secs * 1000000);
        run = false; t.join();
        printf("hashrate(sha256d) = %.0f H/s (%lu cycles)\n",
               (double)cyc.load() / secs, (unsigned long)cyc.load());
        return 0;
    }
    if (mode == "--run") {
        double thr = argc > 2 ? atof(argv[2]) : 1.5;
        std::atomic<uint64_t> cyc{0}; std::atomic<bool> run{true}, pause{false};
        std::thread t(mine_cycles, std::ref(cyc), std::ref(run), std::ref(pause), 0x514e4558u);
        nice(19);
        uint64_t last = 0;
        while (run.load()) {
            double l1 = load1();
            bool want = l1 < thr;
            pause.store(!want);
            uint64_t now = cyc.load();
            char buf[256];
            snprintf(buf, sizeof(buf),
                "{\"ts\":%ld,\"mode\":\"run\",\"load1\":%.2f,\"cyc\":%lu,\"paused_by\":\"%s\"}",
                (long)time(nullptr), l1, (unsigned long)now, want ? "-" : "load");
            telemetry(buf);
            printf("ts=%ld load1=%.2f cyc=%lu pause=%d\n", (long)time(nullptr), l1,
                   (unsigned long)now, (int)!want);
            sleep(5);
        }
        t.join(); return 0;
    }
    printf("usage: mineral --selftest | --bench [с] | --run [load_thr]\n");
    return 2;
}
