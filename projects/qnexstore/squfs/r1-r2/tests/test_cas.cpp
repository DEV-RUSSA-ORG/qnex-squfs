// SPDX-License-Identifier: GPL-3.0
#include "squfs_cas.h"
#include "squfs_crypto.h"
#include "test_util.h"
#include <cstring>
#include <iostream>
#include <string>
#include <algorithm>
#include <sys/stat.h>
#include <vector>

using namespace squfs;

static uint64_t sm64_next(uint64_t& s) {
    uint64_t z = (s += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void fill_random(uint8_t* buf, size_t len, uint64_t& state) {
    size_t i = 0;
    while (i + 8 <= len) {
        uint64_t v = sm64_next(state);
        std::memcpy(buf + i, &v, 8);
        i += 8;
    }
    if (i < len) {
        uint64_t v = sm64_next(state);
        std::memcpy(buf + i, &v, len - i);
    }
}

static void expect_bytes(const std::vector<uint8_t>& got, const uint8_t* want, size_t len, const char* what) {
    if (got.size() != len || std::memcmp(got.data(), want, len) != 0) {
        std::fprintf(stderr, "CHECK FAILED byte-exact: %s\n", what);
        std::exit(1);
    }
}

int main() {
    crypto_init();

    // --- 1. roundtrip: 10 000 random 8 KiB quanta + 128 random 64 KiB extents
    {
        CasStore store;
        std::vector<uint8_t> buf(SQUFS_QUANTUM_BYTES);
        uint64_t state = 0xCA5A0001ULL;
        for (size_t i = 0; i < 10000; ++i) {
            fill_random(buf.data(), buf.size(), state);
            CasAddr addr;
            CHECK(store.put(buf.data(), buf.size(), addr));
            std::vector<uint8_t> out;
            CHECK(store.get(addr, out));
            expect_bytes(out, buf.data(), buf.size(), "roundtrip quantum 10000");
        }
        CHECK(store.entry_count() == 10000);
        std::vector<uint8_t> ext(SQUFS_EXTENT_BYTES);
        for (size_t i = 0; i < 128; ++i) {
            fill_random(ext.data(), ext.size(), state);
            CasAddr addr;
            CHECK(store.put(ext.data(), ext.size(), addr));
            std::vector<uint8_t> out;
            CHECK(store.get(addr, out));
            expect_bytes(out, ext.data(), ext.size(), "roundtrip extent 128");
        }
        CHECK(store.entry_count() == 10128);
        CHECK(store.stats().dedup_hits == 0);
        // invalid geometry is rejected (canon A.1: only 8 KiB / 64 KiB)
        CasAddr junk;
        CHECK(!store.put(buf.data(), 4096, junk));
        std::cout << "ok: roundtrip 10000 quanta + 128 extents, entry_count=" << store.entry_count() << "\n";
    }

    // --- 2. dedup: 4 copies of one quantum -> one address, ref=4
    {
        CasStore store;
        std::vector<uint8_t> buf(SQUFS_QUANTUM_BYTES);
        uint64_t state = 0xCA5A0002ULL;
        fill_random(buf.data(), buf.size(), state);
        CasAddr a1, a2, a3, a4;
        CHECK(store.put(buf.data(), buf.size(), a1));
        CHECK(store.put(buf.data(), buf.size(), a2));
        CHECK(store.put(buf.data(), buf.size(), a3));
        CHECK(store.put(buf.data(), buf.size(), a4));
        CHECK(a1 == a2 && a2 == a3 && a3 == a4);
        CHECK(store.entry_count() == 1);
        CHECK(store.ref_count(a1) == 4);
        CHECK(store.stored_bytes() == SQUFS_QUANTUM_BYTES);
        CHECK(store.stats().dedup_hits == 3);
        std::vector<uint8_t> out;
        CHECK(store.get(a4, out));
        expect_bytes(out, buf.data(), buf.size(), "dedup 4 copies -> ref=4, 1 address");
    }

    // --- 3. zero-elision: 1000 zero quanta -> ZERO stub, 0 physical bytes
    {
        CasStore store;
        std::vector<uint8_t> zeros(SQUFS_QUANTUM_BYTES, 0);
        const CasAddr& stub = CasStore::zero_addr_quantum();
        for (size_t i = 0; i < 1000; ++i) {
            CasAddr addr;
            CHECK(store.put(zeros.data(), zeros.size(), addr));
            CHECK(addr == stub);
        }
        CHECK(store.entry_count() == 0);
        CHECK(store.stored_bytes() == 0);
        CHECK(store.contains(stub));
        CHECK(store.ref_count(stub) == 0);
        CHECK(store.inc_ref(stub) && store.dec_ref(stub));
        std::vector<uint8_t> out;
        CHECK(store.get(stub, out));
        expect_bytes(out, zeros.data(), zeros.size(), "zero-elision: 1000 zero quanta, 0 bytes stored");
        std::vector<uint8_t> zext(SQUFS_EXTENT_BYTES, 0);
        CasAddr estub;
        CHECK(store.put(zext.data(), zext.size(), estub));
        CHECK(estub == CasStore::zero_addr_extent());
        CHECK(store.get(estub, out));
        expect_bytes(out, zext.data(), zext.size(), "zero-elision: 64 KiB extent stub");

        // image with 50% zero quanta occupies well under 50% of space
        CasStore img;
        std::vector<std::vector<uint8_t>> pool(64, std::vector<uint8_t>(SQUFS_QUANTUM_BYTES));
        uint64_t state = 0xCA5A0003ULL;
        for (auto& pq : pool) fill_random(pq.data(), pq.size(), state);
        for (size_t i = 0; i < 512; ++i) {
            CasAddr addr;
            if (i % 2 == 0) {
                CHECK(img.put(zeros.data(), zeros.size(), addr));
            } else {
                CHECK(img.put(pool[(i / 2) % 64].data(), SQUFS_QUANTUM_BYTES, addr));
            }
        }
        const uint64_t logical = 512ULL * SQUFS_QUANTUM_BYTES;
        CHECK(img.stored_bytes() < logical / 2);
        std::cout << "ok: 50%-zero image stores " << img.stored_bytes() << " of "
                  << logical << " bytes (<50%)\n";
    }

    // --- 4. operators: const / repeat / xor_blocks on 512 vectors each
    {
        CasStore store;
        std::vector<uint8_t> buf(SQUFS_QUANTUM_BYTES);
        uint64_t state = 0xCA5A0004ULL;

        for (size_t i = 0; i < 512; ++i) {
            const uint8_t v = static_cast<uint8_t>(1 + sm64_next(state) % 255); // nonzero
            std::memset(buf.data(), v, buf.size());
            CasAddr addr;
            CHECK(store.put(buf.data(), buf.size(), addr));
            CHECK(addr.kind == static_cast<uint8_t>(CasKind::OpConst));
            std::vector<uint8_t> out;
            CHECK(store.get(addr, out));
            expect_bytes(out, buf.data(), buf.size(), "operator const");
        }

        for (size_t i = 0; i < 512; ++i) {
            const size_t p = 2 + static_cast<size_t>(sm64_next(state) % 63); // 2..64
            std::vector<uint8_t> tmpl(p);
            fill_random(tmpl.data(), tmpl.size(), state);
            if (std::all_of(tmpl.begin(), tmpl.end(), [](uint8_t x) { return x == 0; })) tmpl[0] = 1;
            for (size_t b = 0; b < buf.size(); ++b) buf[b] = tmpl[b % p];
            CasAddr addr;
            CHECK(store.put(buf.data(), buf.size(), addr));
            CHECK(addr.kind == static_cast<uint8_t>(CasKind::OpRepeat));
            std::vector<uint8_t> out;
            CHECK(store.get(addr, out));
            expect_bytes(out, buf.data(), buf.size(), "operator repeat(T, period<=64)");
        }

        for (size_t i = 0; i < 512; ++i) {
            const unsigned k = 2 + static_cast<unsigned>(sm64_next(state) % 7); // 2..8 bases
            const size_t bs = SQUFS_QUANTUM_BYTES >> k;
            std::vector<uint8_t> bases((static_cast<size_t>(k) + 1) * bs);
            fill_random(bases.data(), bases.size(), state);
            // affine Sylvester: block[0] = A; block[i] = A ^ XOR of B[j] over bits j of i
            std::memcpy(buf.data(), bases.data(), bs);
            for (size_t bi = 1; bi < (size_t{1} << k); ++bi) {
                uint8_t* dst = buf.data() + bi * bs;
                std::memcpy(dst, bases.data(), bs);
                for (unsigned j = 0; j < k; ++j) {
                    if ((bi >> j) & 1) {
                        const uint8_t* base = bases.data() + (static_cast<size_t>(j) + 1) * bs;
                        for (size_t b = 0; b < bs; ++b) dst[b] ^= base[b];
                    }
                }
            }
            CasAddr addr;
            CHECK(store.put(buf.data(), buf.size(), addr));
            CHECK(addr.kind == static_cast<uint8_t>(CasKind::OpXorBlocks));
            std::vector<uint8_t> out;
            CHECK(store.get(addr, out));
            expect_bytes(out, buf.data(), buf.size(), "operator xor_blocks (affine Sylvester)");
        }

        // identical operator quanta dedup to one operator address (fresh store:
        // byte value 0x5a already occurred in the const loop above)
        CasStore ds;
        std::memset(buf.data(), 0x5a, buf.size());
        CasAddr o1, o2;
        CHECK(ds.put(buf.data(), buf.size(), o1));
        CHECK(ds.put(buf.data(), buf.size(), o2));
        CHECK(o1 == o2 && o1.kind == static_cast<uint8_t>(CasKind::OpConst));
        CHECK(ds.ref_count(o1) == 2);
        CHECK(ds.stats().operator_hits == 1 && ds.stats().dedup_hits == 1);

        // near miss: period 65 must NOT be taken for an operator
        std::vector<uint8_t> t65(65);
        fill_random(t65.data(), t65.size(), state);
        for (size_t b = 0; b < buf.size(); ++b) buf[b] = t65[b % 65];
        CasAddr nm;
        CHECK(store.put(buf.data(), buf.size(), nm));
        CHECK(nm.kind == static_cast<uint8_t>(CasKind::Content));

        // operator representation on a 64 KiB extent
        std::vector<uint8_t> ext(SQUFS_EXTENT_BYTES);
        std::vector<uint8_t> t17(17);
        fill_random(t17.data(), t17.size(), state);
        for (size_t b = 0; b < ext.size(); ++b) ext[b] = t17[b % 17];
        CasAddr ea;
        CHECK(store.put(ext.data(), ext.size(), ea));
        CHECK(ea.kind == static_cast<uint8_t>(CasKind::OpRepeat));
        std::vector<uint8_t> out;
        CHECK(store.get(ea, out));
        expect_bytes(out, ext.data(), ext.size(), "operator repeat on 64 KiB extent");
        std::cout << "ok: operators const/repeat/xor_blocks, 512 vectors each, byte-exact\n";
    }

    // --- 5. GC mark-sweep: dead entries swept, live marked entries survive
    {
        CasStore store;
        std::vector<uint8_t> qA(SQUFS_QUANTUM_BYTES), qB(SQUFS_QUANTUM_BYTES),
            qC(SQUFS_QUANTUM_BYTES), qD(SQUFS_QUANTUM_BYTES);
        uint64_t state = 0xCA5A0005ULL;
        fill_random(qA.data(), qA.size(), state);
        fill_random(qB.data(), qB.size(), state);
        fill_random(qC.data(), qC.size(), state);
        fill_random(qD.data(), qD.size(), state);
        CasAddr a, b, c, d;
        CHECK(store.put(qA.data(), qA.size(), a));   // A ref=1
        CHECK(store.put(qB.data(), qB.size(), b));   // B ref=1
        CHECK(store.put(qA.data(), qA.size(), a));   // dedup A ref=2
        CHECK(store.dec_ref(a));                     // A ref=1
        CHECK(store.put(qC.data(), qC.size(), c));   // C ref=1
        CHECK(store.dec_ref(b));                     // B ref=0 (GC candidate)
        CHECK(store.dec_ref(a));                     // A ref=0 (GC candidate)
        CHECK(store.put(qD.data(), qD.size(), d));   // D ref=1
        CHECK(store.entry_count() == 4);

        store.gc_reset_marks();                      // everything unreachable
        CHECK(store.gc_mark(c));                     // live roots: C and D
        CHECK(store.gc_mark(d));
        CHECK(store.gc_mark(a));                     // marked but ref=0: still swept
        const size_t removed = store.gc_sweep();     // deterministic bucket order
        CHECK(removed == 2);
        CHECK(store.entry_count() == 2);
        CHECK(!store.contains(a));
        CHECK(!store.contains(b));
        CHECK(store.contains(c) && store.contains(d));
        std::vector<uint8_t> out;
        CHECK(store.get(c, out));
        expect_bytes(out, qC.data(), qC.size(), "GC: live C survives sweep");
        CHECK(store.get(d, out));
        expect_bytes(out, qD.data(), qD.size(), "GC: live D survives sweep");
        CHECK(store.gc_sweep() == 0);                // idempotent
        std::cout << "ok: GC mark-sweep removes dead, keeps live (removed=2)\n";
    }

    // --- 6. Streebog addressing: 1-bit-flip pairs give distinct addresses
    {
        CasStore store;
        std::vector<uint8_t> q(SQUFS_QUANTUM_BYTES);
        uint64_t state = 0xCA5A0006ULL;
        for (size_t i = 0; i < 512; ++i) {
            fill_random(q.data(), q.size(), state);
            CasAddr a1, a2;
            CHECK(store.put(q.data(), q.size(), a1));
            const size_t bit = static_cast<size_t>(sm64_next(state) % (q.size() * 8));
            q[bit / 8] ^= static_cast<uint8_t>(1u << (bit % 8));
            CHECK(store.put(q.data(), q.size(), a2));
            CHECK(!(a1 == a2));
            uint8_t digest[32];
            streebog256(q.data(), q.size(), digest);
            CHECK(std::memcmp(a2.digest, digest, 32) == 0); // address == Streebog-256(data)
        }
        std::cout << "ok: Streebog-256 addressing, 512 one-bit-flip pairs distinct\n";
    }

    // --- 7. optional file index: save/load roundtrip + crc corruption detect
    {
        CasStore store;
        std::vector<uint8_t> buf(SQUFS_QUANTUM_BYTES, 0);
        uint64_t state = 0xCA5A0007ULL;
        for (size_t i = 0; i < 100; ++i) {
            CasAddr addr;
            if (i % 10 == 0) {
                std::memset(buf.data(), static_cast<int>(i + 1), buf.size());
            } else if (i % 10 == 1) {
                buf.assign(buf.size(), 0);
            } else {
                buf.assign(SQUFS_QUANTUM_BYTES, 0);
                fill_random(buf.data(), buf.size(), state);
            }
            CHECK(store.put(buf.data(), buf.size(), addr));
        }
        CHECK(store.entry_count() == 90); // 10 zero quanta elided
        const std::string dir = make_temp_dir("casidx");
        const std::string path = dir + "/index.bin";
        std::string err;
        CHECK(store.save_index(path, err) == 0);
        CasStore loaded;
        CHECK(loaded.load_index(path, err) == 0);
        CHECK(loaded.entry_count() == store.entry_count());
        const auto addrs = store.list_entries();
        CHECK(addrs.size() == store.entry_count());
        for (const auto& addr : addrs) {
            std::vector<uint8_t> o1, o2;
            CHECK(store.get(addr, o1));
            CHECK(loaded.get(addr, o2));
            CHECK(o1 == o2);
        }
        std::cout << "ok: file index save/load roundtrip (" << addrs.size() << " entries)\n";

        // corruption of a payload byte is detected via crc32c
        struct stat st;
        CHECK(::stat(path.c_str(), &st) == 0);
        pwrite_raw(path, static_cast<uint64_t>(st.st_size) - 1, "X", 1);
        CasStore bad;
        CHECK(bad.load_index(path, err) != 0);
        std::cout << "ok: index corruption detected: \"" << err << "\"\n";
        remove_tree(dir);
    }

    std::cout << "ALL CAS TESTS PASSED\n";
    return 0;
}
