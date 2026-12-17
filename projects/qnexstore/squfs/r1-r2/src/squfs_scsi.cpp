// SPDX-License-Identifier: GPL-3.0
#include "squfs_scsi.h"
#include <algorithm>
#include <cstring>

namespace squfs {

static void put_be16(uint8_t* p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put_be32(uint8_t* p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static void put_be64(uint8_t* p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (56 - 8 * i)); }
static uint32_t get_be32(const uint8_t* p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static uint16_t get_be16(const uint8_t* p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint64_t get_be64(const uint8_t* p) { uint64_t v = 0; for (int i = 0; i < 8; ++i) v = (v << 8) | p[i]; return v; }

std::vector<uint8_t> make_sense(const ScsiResult& sr) {
    std::vector<uint8_t> s(18, 0);
    s[0] = 0x70;
    s[2] = sr.sense_key;
    put_be16(s.data() + 6, 0x000a);
    s[12] = sr.asc;
    return s;
}

ScsiResult ScsiEngine::execute(const uint8_t* cdb, const uint8_t* wdata, size_t wlen) {
    ScsiResult r;
    const uint8_t op = cdb[0];
    const BlockDevInfo bi = dev_->info();

    if (op == SCSI_OP_TEST_UNIT_READY) return r;

    if (op == SCSI_OP_INQUIRY) {
        const uint32_t alloc = get_be16(cdb + 3);
        const uint32_t len = std::min<uint32_t>(36, alloc);
        r.data.assign(len, 0);
        if (len >= 36) {
            r.data[2] = 0x05; // SPC-3
            r.data[3] = 0x02;
            r.data[4] = 31;
        }
        if (len > 8) {
            const uint32_t n = std::min<uint32_t>(8, len - 8);
            std::memcpy(r.data.data() + 8, "QNEX    ", n);
        }
        if (len > 16) {
            std::string prod = product_;
            prod.resize(16, ' ');
            const uint32_t n = std::min<uint32_t>(16, len - 16);
            std::memcpy(r.data.data() + 16, prod.data(), n);
        }
        if (len > 32) {
            const uint32_t n = std::min<uint32_t>(4, len - 32);
            std::memcpy(r.data.data() + 32, "1.0 ", n);
        }
        return r;
    }

    if (op == SCSI_OP_READ_CAPACITY_10) {
        const uint64_t last = bi.total_blocks ? bi.total_blocks - 1 : 0;
        r.data.assign(8, 0);
        put_be32(r.data.data(), last > 0xffffffffULL ? 0xffffffffu : (uint32_t)last);
        put_be32(r.data.data() + 4, bi.block_size);
        return r;
    }

    if (op == SCSI_OP_SERVICE_ACTION_IN_16 && cdb[1] == 0x10) { // READ CAPACITY(16)
        r.data.assign(32, 0);
        put_be64(r.data.data(), bi.total_blocks ? bi.total_blocks - 1 : 0);
        put_be32(r.data.data() + 8, bi.block_size);
        r.data[12] = 0x10;
        return r;
    }

    if (op == SCSI_OP_MODE_SENSE_6) {
        r.data.assign(4, 0);
        r.data[1] = 0x3a;
        return r;
    }

    if (op == SCSI_OP_REPORT_LUNS) {
        r.data.assign(16, 0);
        put_be32(r.data.data(), 8);
        return r;
    }

    if (op == SCSI_OP_READ_10 || op == SCSI_OP_READ_16 ||
        op == SCSI_OP_WRITE_10 || op == SCSI_OP_WRITE_16) {
        const bool is16 = (op == SCSI_OP_READ_16 || op == SCSI_OP_WRITE_16);
        const bool is_write = (op == SCSI_OP_WRITE_10 || op == SCSI_OP_WRITE_16);
        const uint64_t lba = is16 ? get_be64(cdb + 2) : get_be32(cdb + 2);
        const uint32_t nblk = is16 ? get_be32(cdb + 10) : get_be16(cdb + 7);
        if (nblk == 0) return r;
        if (lba + nblk > bi.total_blocks || nblk > 65536) {
            r.status = SCSI_ST_CHECK_CONDITION;
            r.sense_key = SCSI_SK_ILLEGAL_REQUEST;
            r.asc = SCSI_ASC_LBA_RANGE;
            return r;
        }
        if (is_write) {
            if (fence_ && fence_->fenced_check() != 0) {
                r.status = SCSI_ST_RESERVATION_CONFLICT;
                r.sense_key = SK_VENDOR_FENCE;
                r.asc = SCSI_ASC_FENCED;
                return r;
            }
            const size_t need = (size_t)nblk * bi.block_size;
            if (wlen < need || bi.read_only) {
                r.status = SCSI_ST_CHECK_CONDITION;
                r.sense_key = bi.read_only ? SCSI_SK_DATA_PROTECT : SCSI_SK_MEDIUM_ERROR;
                r.asc = SCSI_ASC_WRITE_PROTECTED;
                return r;
            }
            if (dev_->write_blocks(lba, nblk, wdata) != 0) {
                r.status = SCSI_ST_CHECK_CONDITION;
                r.sense_key = SCSI_SK_MEDIUM_ERROR;
                r.asc = SCSI_ASC_WRITE_FAULT;
                return r;
            }
        } else {
            r.data.resize((size_t)nblk * bi.block_size);
            if (dev_->read_blocks(lba, nblk, r.data.data()) != 0) {
                r.data.clear();
                r.status = SCSI_ST_CHECK_CONDITION;
                r.sense_key = SCSI_SK_MEDIUM_ERROR;
                r.asc = SCSI_ASC_UNRECOVERED_READ;
                return r;
            }
        }
        return r;
    }

    if (op == SCSI_OP_SYNCHRONIZE_CACHE) {
        if (fence_ && fence_->fenced_check() != 0) {
            r.status = SCSI_ST_RESERVATION_CONFLICT;
            r.sense_key = SK_VENDOR_FENCE;
            r.asc = SCSI_ASC_FENCED;
            return r;
        }
        if (dev_->flush() != 0) {
            r.status = SCSI_ST_CHECK_CONDITION;
            r.sense_key = SCSI_SK_MEDIUM_ERROR;
        }
        return r;
    }

    r.status = SCSI_ST_CHECK_CONDITION;
    r.sense_key = SCSI_SK_ILLEGAL_REQUEST;
    r.asc = SCSI_ASC_INVALID_CDB;
    return r;
}

} // namespace squfs
