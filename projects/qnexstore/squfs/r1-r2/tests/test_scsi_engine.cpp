// SPDX-License-Identifier: GPL-3.0
#include "squfs_scsi.h"
#include "test_util.h"
#include <cstring>
#include <iostream>
#include <vector>

using namespace squfs;

namespace {

class MemBlockDev final : public IBlockDev {
public:
    explicit MemBlockDev(uint64_t nblk, bool ro = false) : data_((size_t)nblk * SQUFS_SCSI_BLOCK), ro_(ro) {}
    BlockDevInfo info() const override {
        BlockDevInfo bi;
        bi.total_blocks = data_.size() / SQUFS_SCSI_BLOCK;
        bi.block_size = SQUFS_SCSI_BLOCK;
        bi.read_only = ro_;
        return bi;
    }
    int read_blocks(uint64_t lba, uint32_t nblk, uint8_t* out) override {
        std::memcpy(out, data_.data() + (size_t)lba * SQUFS_SCSI_BLOCK, (size_t)nblk * SQUFS_SCSI_BLOCK);
        return 0;
    }
    int write_blocks(uint64_t lba, uint32_t nblk, const uint8_t* in) override {
        std::memcpy(data_.data() + (size_t)lba * SQUFS_SCSI_BLOCK, in, (size_t)nblk * SQUFS_SCSI_BLOCK);
        return 0;
    }
    int flush() override {
        ++flushes;
        return flush_ok ? 0 : -1;
    }
    std::vector<uint8_t> data_;
    bool ro_ = false;
    int flushes = 0;
    bool flush_ok = true;
};

class ToggleFence final : public IFence {
public:
    int fenced_check() override { return fenced ? 1 : 0; }
    bool fenced = false;
};

void put_cdb10(uint8_t* cdb, uint8_t op, uint32_t lba, uint16_t nblk) {
    std::memset(cdb, 0, 16);
    cdb[0] = op;
    cdb[2] = (uint8_t)(lba >> 24);
    cdb[3] = (uint8_t)(lba >> 16);
    cdb[4] = (uint8_t)(lba >> 8);
    cdb[5] = (uint8_t)lba;
    cdb[7] = (uint8_t)(nblk >> 8);
    cdb[8] = (uint8_t)nblk;
}

void put_cdb16(uint8_t* cdb, uint8_t op, uint64_t lba, uint32_t nblk) {
    std::memset(cdb, 0, 16);
    cdb[0] = op;
    for (int i = 0; i < 8; ++i) cdb[2 + i] = (uint8_t)(lba >> (56 - 8 * i));
    cdb[10] = (uint8_t)(nblk >> 24);
    cdb[11] = (uint8_t)(nblk >> 16);
    cdb[12] = (uint8_t)(nblk >> 8);
    cdb[13] = (uint8_t)nblk;
}

uint32_t be32(const uint8_t* p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
uint64_t be64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

} // namespace

int main() {
    // INQUIRY, TEST UNIT READY, capacity commands.
    {
        MemBlockDev dev(4096);
        NoFence fence;
        ScsiEngine eng(&dev, &fence, "UNIT-TEST-LUN");

        uint8_t cdb[16];
        put_cdb10(cdb, SCSI_OP_TEST_UNIT_READY, 0, 0);
        ScsiResult r = eng.execute(cdb, nullptr, 0);
        CHECK(r.status == SCSI_ST_GOOD && r.data.empty());

        std::memset(cdb, 0, 16);
        cdb[0] = SCSI_OP_INQUIRY;
        cdb[4] = 36;
        r = eng.execute(cdb, nullptr, 0);
        CHECK(r.status == SCSI_ST_GOOD);
        CHECK(r.data.size() == 36);
        CHECK(r.data[0] == 0x00 && r.data[2] == 0x05 && r.data[3] == 0x02 && r.data[4] == 31);
        CHECK(std::memcmp(r.data.data() + 8, "QNEX    ", 8) == 0);
        CHECK(std::memcmp(r.data.data() + 16, "UNIT-TEST-LUN   ", 16) == 0);
        CHECK(std::memcmp(r.data.data() + 32, "1.0 ", 4) == 0);

        std::memset(cdb, 0, 16);
        cdb[0] = SCSI_OP_READ_CAPACITY_10;
        r = eng.execute(cdb, nullptr, 0);
        CHECK(r.status == SCSI_ST_GOOD && r.data.size() == 8);
        CHECK(be32(r.data.data()) == 4095);
        CHECK(be32(r.data.data() + 4) == SQUFS_SCSI_BLOCK);

        std::memset(cdb, 0, 16);
        cdb[0] = SCSI_OP_SERVICE_ACTION_IN_16;
        cdb[1] = 0x10;
        r = eng.execute(cdb, nullptr, 0);
        CHECK(r.status == SCSI_ST_GOOD && r.data.size() == 32);
        CHECK(be64(r.data.data()) == 4095);
        CHECK(be32(r.data.data() + 8) == SQUFS_SCSI_BLOCK);
        CHECK(r.data[12] == 0x10);

        std::memset(cdb, 0, 16);
        cdb[0] = SCSI_OP_MODE_SENSE_6;
        r = eng.execute(cdb, nullptr, 0);
        CHECK(r.status == SCSI_ST_GOOD && r.data.size() == 4 && r.data[1] == 0x3a);

        std::memset(cdb, 0, 16);
        cdb[0] = SCSI_OP_REPORT_LUNS;
        r = eng.execute(cdb, nullptr, 0);
        CHECK(r.status == SCSI_ST_GOOD && r.data.size() == 16 && be32(r.data.data()) == 8);
        std::cout << "ok: INQUIRY/TUR/READ-CAPACITY-10-16/MODE-SENSE-6/REPORT-LUNS\n";
    }

    // READ10/WRITE10 round trip, zero-length, LBA boundaries, unsupported CDB, sense format.
    {
        MemBlockDev dev(256);
        NoFence fence;
        ScsiEngine eng(&dev, &fence, "ROUNDTRIP");

        std::vector<uint8_t> w(8 * SQUFS_SCSI_BLOCK);
        fill_pattern(w.data(), w.size(), 0x1234);
        uint8_t cdb[16];
        put_cdb10(cdb, SCSI_OP_WRITE_10, 100, 8);
        ScsiResult r = eng.execute(cdb, w.data(), w.size());
        CHECK(r.status == SCSI_ST_GOOD);

        put_cdb10(cdb, SCSI_OP_READ_10, 100, 8);
        r = eng.execute(cdb, nullptr, 0);
        CHECK(r.status == SCSI_ST_GOOD);
        CHECK(r.data.size() == w.size());
        CHECK(std::memcmp(r.data.data(), w.data(), w.size()) == 0);

        // zero transfer length is a successful no-op
        put_cdb10(cdb, SCSI_OP_READ_10, 999999, 0);
        r = eng.execute(cdb, nullptr, 0);
        CHECK(r.status == SCSI_ST_GOOD && r.data.empty());

        // LBA past the end: CHECK CONDITION, ILLEGAL REQUEST, ASC 0x21
        put_cdb10(cdb, SCSI_OP_READ_10, 250, 8);
        r = eng.execute(cdb, nullptr, 0);
        CHECK(r.status == SCSI_ST_CHECK_CONDITION);
        CHECK(r.sense_key == SCSI_SK_ILLEGAL_REQUEST && r.asc == SCSI_ASC_LBA_RANGE);

        put_cdb10(cdb, SCSI_OP_WRITE_10, 300, 4);
        r = eng.execute(cdb, w.data(), w.size());
        CHECK(r.status == SCSI_ST_CHECK_CONDITION && r.sense_key == SCSI_SK_ILLEGAL_REQUEST && r.asc == SCSI_ASC_LBA_RANGE);

        // unsupported CDB: ASC 0x20, sense buffer 0x70 format
        std::memset(cdb, 0, 16);
        cdb[0] = 0x2f; // VERIFY(10) is not implemented
        r = eng.execute(cdb, nullptr, 0);
        CHECK(r.status == SCSI_ST_CHECK_CONDITION);
        CHECK(r.sense_key == SCSI_SK_ILLEGAL_REQUEST && r.asc == SCSI_ASC_INVALID_CDB);
        const std::vector<uint8_t> s = make_sense(r);
        CHECK(s.size() == 18);
        CHECK(s[0] == 0x70 && s[2] == SCSI_SK_ILLEGAL_REQUEST && s[12] == SCSI_ASC_INVALID_CDB);
        CHECK(((uint32_t)s[6] << 8 | s[7]) == 0x000a);
        std::cout << "ok: READ10/WRITE10 round trip, bounds, unsupported-CDB sense (0x70)\n";
    }

    // READ16/WRITE16 large-LBA addressing.
    {
        MemBlockDev dev(16); // small device; 16-byte CDBs still parse 64-bit LBA
        NoFence fence;
        ScsiEngine eng(&dev, &fence, "RW16");

        std::vector<uint8_t> w(2 * SQUFS_SCSI_BLOCK);
        fill_pattern(w.data(), w.size(), 7);
        uint8_t cdb[16];
        put_cdb16(cdb, SCSI_OP_WRITE_16, 4, 2);
        ScsiResult r = eng.execute(cdb, w.data(), w.size());
        CHECK(r.status == SCSI_ST_GOOD);
        put_cdb16(cdb, SCSI_OP_READ_16, 4, 2);
        r = eng.execute(cdb, nullptr, 0);
        CHECK(r.status == SCSI_ST_GOOD && r.data == w);

        put_cdb16(cdb, SCSI_OP_READ_16, 0xffffffffULL + 10, 1);
        r = eng.execute(cdb, nullptr, 0);
        CHECK(r.status == SCSI_ST_CHECK_CONDITION && r.sense_key == SCSI_SK_ILLEGAL_REQUEST && r.asc == SCSI_ASC_LBA_RANGE);
        std::cout << "ok: READ16/WRITE16 addressing and >32-bit LBA rejection\n";
    }

    // SYNCHRONIZE CACHE success and flush failure mapping.
    {
        MemBlockDev dev(64);
        NoFence fence;
        ScsiEngine eng(&dev, &fence, "SYNC");
        uint8_t cdb[16];
        std::memset(cdb, 0, 16);
        cdb[0] = SCSI_OP_SYNCHRONIZE_CACHE;
        ScsiResult r = eng.execute(cdb, nullptr, 0);
        CHECK(r.status == SCSI_ST_GOOD && dev.flushes == 1);
        dev.flush_ok = false;
        r = eng.execute(cdb, nullptr, 0);
        CHECK(r.status == SCSI_ST_CHECK_CONDITION && r.sense_key == SCSI_SK_MEDIUM_ERROR);
        std::cout << "ok: SYNCHRONIZE CACHE maps flush success/failure\n";
    }

    // Read-only backend rejects writes with DATA PROTECT / ASC 0x27.
    {
        MemBlockDev dev(64, /*ro=*/true);
        NoFence fence;
        ScsiEngine eng(&dev, &fence, "RO-LUN");
        std::vector<uint8_t> w(SQUFS_SCSI_BLOCK, 0xaa);
        uint8_t cdb[16];
        put_cdb10(cdb, SCSI_OP_WRITE_10, 0, 1);
        ScsiResult r = eng.execute(cdb, w.data(), w.size());
        CHECK(r.status == SCSI_ST_CHECK_CONDITION);
        CHECK(r.sense_key == SCSI_SK_DATA_PROTECT && r.asc == SCSI_ASC_WRITE_PROTECTED);
        put_cdb10(cdb, SCSI_OP_READ_10, 0, 1);
        r = eng.execute(cdb, nullptr, 0);
        CHECK(r.status == SCSI_ST_GOOD && r.data.size() == SQUFS_SCSI_BLOCK);
        std::cout << "ok: read-only backend rejects WRITE10 with DATA PROTECT, reads stay GOOD\n";
    }

    // Fencing projection: write and synchronize answer status 0x18 / ASC 0x2c when
    // the ownership epoch moved; reads are not fenced (qtafs semantics).
    {
        MemBlockDev dev(64);
        ToggleFence fence;
        ScsiEngine eng(&dev, &fence, "FENCED-LUN");
        std::vector<uint8_t> w(SQUFS_SCSI_BLOCK, 0x5a);
        uint8_t cdb[16];

        fence.fenced = true;
        put_cdb10(cdb, SCSI_OP_WRITE_10, 0, 1);
        ScsiResult r = eng.execute(cdb, w.data(), w.size());
        CHECK(r.status == SCSI_ST_RESERVATION_CONFLICT);
        CHECK(r.sense_key == 0x06 && r.asc == SCSI_ASC_FENCED);
        const std::vector<uint8_t> s1 = make_sense(r);
        CHECK(s1[0] == 0x70 && s1[2] == 0x06 && s1[12] == SCSI_ASC_FENCED);

        std::memset(cdb, 0, 16);
        cdb[0] = SCSI_OP_SYNCHRONIZE_CACHE;
        r = eng.execute(cdb, nullptr, 0);
        CHECK(r.status == SCSI_ST_RESERVATION_CONFLICT && r.sense_key == 0x06 && r.asc == SCSI_ASC_FENCED);
        CHECK(dev.flushes == 0); // fenced owner must not touch the medium

        put_cdb10(cdb, SCSI_OP_READ_10, 0, 1);
        r = eng.execute(cdb, nullptr, 0);
        CHECK(r.status == SCSI_ST_GOOD);

        fence.fenced = false;
        put_cdb10(cdb, SCSI_OP_WRITE_10, 0, 1);
        r = eng.execute(cdb, w.data(), w.size());
        CHECK(r.status == SCSI_ST_GOOD);
        std::cout << "ok: fencing status 0x18/ASC 0x2c on WRITE10+SYNCHRONIZE when epoch moved, reads unaffected\n";
    }

    std::cout << "test_scsi_engine: ALL OK\n";
    return 0;
}
