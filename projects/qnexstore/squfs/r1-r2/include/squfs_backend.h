// SPDX-License-Identifier: GPL-3.0
#pragma once
// SQUFS target-layer storage backends (Stage 3, task d): a block-addressed
// IBackend contract (pread/pwrite/flush/trim) with implementations:
//   * file     — posix regular file (O_DIRECT optional, buffered fallback);
//   * block    — block device (blkdev, O_DIRECT optional; in tests a loop/file
//                emulation stands in for the device);
//   * tape-stub — sequential LTO-style medium: records are appended at the
//                current position, reads position through an in-memory index
//                (LOCATE by record number), trim invalidates the index entry.
// Task c (tiering) lands the interface together with the file backend; the
// block and tape-stub implementations complete the matrix in task d.
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <sys/types.h>

namespace squfs {

class IBackend {
public:
    virtual ~IBackend() = default;
    virtual const char* name() const = 0;
    // bytes transferred or -errno
    virtual ssize_t pread(uint64_t offset, void* buf, size_t len) = 0;
    virtual ssize_t pwrite(uint64_t offset, const void* buf, size_t len) = 0;
    virtual int flush() = 0;                       // durable commit of written data
    virtual int trim(uint64_t offset, size_t len) = 0;  // deallocate range (punch/discard)
    virtual uint64_t size() const = 0;
    virtual bool direct() const { return false; }  // O_DIRECT actually active (file/block)
};

// posix file backend. direct=true requests O_DIRECT; when the underlying fs
// refuses (tmpfs/overlay), the backend falls back to buffered and reports
// direct()==false (the fallback is visible, never silent).
std::unique_ptr<IBackend> make_file_backend(const std::string& path, bool direct, std::string* err);

// block backend: opens an existing block device or a regular-file emulation
// (loop image). direct=true requests O_DIRECT alignment rules; the backend
// rounds the transfer to the device logical block size.
std::unique_ptr<IBackend> make_block_backend(const std::string& dev, bool direct, std::string* err);

// tape-stub backend: sequential medium. Writes append records at the current
// position; pread/pwrite position via an index of record offsets (LTO LOCATE);
// trim invalidates; flush fsyncs the medium.
std::unique_ptr<IBackend> make_tape_stub_backend(const std::string& path, std::string* err);

} // namespace squfs
