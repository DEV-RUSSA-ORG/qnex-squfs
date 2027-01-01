// SPDX-License-Identifier: GPL-3.0
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace squfs {

// Target layer works in classic 512-byte sectors (qtafs BLK_SIZE); SQUFS 8K/64K geometry
// lives inside the volume format, not on the SAN boundary.
constexpr uint32_t SQUFS_SCSI_BLOCK = 512;

// CDB opcodes (SPC/SBC).
constexpr uint8_t SCSI_OP_TEST_UNIT_READY = 0x00;
constexpr uint8_t SCSI_OP_INQUIRY = 0x12;
constexpr uint8_t SCSI_OP_MODE_SENSE_6 = 0x1a;
constexpr uint8_t SCSI_OP_READ_CAPACITY_10 = 0x25;
constexpr uint8_t SCSI_OP_READ_10 = 0x28;
constexpr uint8_t SCSI_OP_WRITE_10 = 0x2a;
constexpr uint8_t SCSI_OP_SYNCHRONIZE_CACHE = 0x35;
constexpr uint8_t SCSI_OP_READ_16 = 0x88;
constexpr uint8_t SCSI_OP_WRITE_16 = 0x8a;
constexpr uint8_t SCSI_OP_SERVICE_ACTION_IN_16 = 0x9e;
constexpr uint8_t SCSI_OP_REPORT_LUNS = 0xa0;

// Status bytes.
constexpr uint8_t SCSI_ST_GOOD = 0x00;
constexpr uint8_t SCSI_ST_CHECK_CONDITION = 0x02;
constexpr uint8_t SCSI_ST_RESERVATION_CONFLICT = 0x18; // qtafs fencing projection of ownership epochs

// Sense keys and ASC values used by the engine.
constexpr uint8_t SCSI_SK_MEDIUM_ERROR = 0x03;
constexpr uint8_t SCSI_SK_ILLEGAL_REQUEST = 0x05;
constexpr uint8_t SCSI_SK_UNIT_ATTENTION = 0x06;
constexpr uint8_t SK_VENDOR_FENCE = 0x06; // same numeric key as UNIT_ATTENTION, per qtafs
constexpr uint8_t SCSI_SK_DATA_PROTECT = 0x07;

constexpr uint8_t SCSI_ASC_INVALID_CDB = 0x20;
constexpr uint8_t SCSI_ASC_LBA_RANGE = 0x21;
constexpr uint8_t SCSI_ASC_FENCED = 0x2c;
constexpr uint8_t SCSI_ASC_WRITE_PROTECTED = 0x27;
constexpr uint8_t SCSI_ASC_WRITE_FAULT = 0x0c;
constexpr uint8_t SCSI_ASC_UNRECOVERED_READ = 0x11;

struct BlockDevInfo {
    uint64_t total_blocks = 0;
    uint32_t block_size = SQUFS_SCSI_BLOCK;
    bool read_only = false;
};

// Minimal block-device contract for the target layer: a raw image file or a
// /dev block device behind the same interface (qtafs IBlockBackend contract,
// inheritance matrix row "IBlockBackend").
class IBlockDev {
public:
    virtual ~IBlockDev() = default;
    virtual BlockDevInfo info() const = 0;
    virtual int read_blocks(uint64_t lba, uint32_t nblk, uint8_t* out) = 0;
    virtual int write_blocks(uint64_t lba, uint32_t nblk, const uint8_t* in) = 0;
    virtual int flush() = 0;
};

// Ownership-epoch fencing hook (Canon invariant 2; ЭТАП 4 wires the cluster arbiter).
// fenced_check() returns 0 while the served epoch is current and non-zero once the
// volume ownership moved elsewhere; write and synchronize paths then answer with
// status 0x18 / ASC 0x2c, the qtafs projection of ownership epochs into SAN semantics.
class IFence {
public:
    virtual ~IFence() = default;
    virtual int fenced_check() = 0;
};

class NoFence final : public IFence {
public:
    int fenced_check() override { return 0; }
};

struct ScsiResult {
    uint8_t status = SCSI_ST_GOOD;
    uint8_t sense_key = 0;
    uint8_t asc = 0;
    std::vector<uint8_t> data;
};

// Fixed-format sense descriptor (response code 0x70), 18 bytes.
std::vector<uint8_t> make_sense(const ScsiResult& sr);

class ScsiEngine {
public:
    ScsiEngine(IBlockDev* dev, IFence* fence, std::string product)
        : dev_(dev), fence_(fence), product_(std::move(product)) {}
    ScsiResult execute(const uint8_t* cdb, const uint8_t* wdata, size_t wlen);
private:
    IBlockDev* dev_;
    IFence* fence_;
    std::string product_;
};

} // namespace squfs
