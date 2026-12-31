// SPDX-License-Identifier: GPL-3.0
// SQUFS domain enforcement in the data path (release-audit wave, ADR-121
// sec. 2.1 follow-up): DomainGuardFs wraps any IExportFs (the NFSv3/SMB2
// front-end storage adapter) and checks every operation against the domain
// access graph before forwarding. This is the seam stage 5 explicitly left
// policy-only; here the policy reaches the bytes.
//
//   - the export serves one actor domain over one volume; the volume must be
//     registered in the graph (owner or foreign-with-grant);
//   - a denied op returns -EACCES to the front-end (NFSv3 -> NFS3ERR_ACCES,
//     SMB2 -> STATUS_ACCESS_DENIED), is recorded in the graph's structured
//     denial audit (DomainGraph::denials, monotonic seq) and, when a log
//     stream is attached, appended as one deterministic line;
//   - permission mapping: stat/readdir/open-ro/read -> Read; write-path
//     (open-rw/create/write/flush) -> Write; namespace/admin
//     (mkdir/rmdir/remove/rename/setattr) -> Manage;
//   - one-way bridges and extent refinements behave exactly as the graph
//     decides (the guard adds no policy of its own).
#pragma once
#include "squfs_domains.h"
#include "squfs_nfsd.h"

#include <cstdint>
#include <memory>
#include <ostream>
#include <string>

namespace squfs {

class DomainGuardFs : public IExportFs {
public:
    // Takes ownership of `inner`. `graph` must outlive the guard. `audit_log`
    // (optional, unowned) receives one line per denial.
    DomainGuardFs(std::unique_ptr<IExportFs> inner, DomainGraph* graph, DomainId actor,
                  std::string volume, std::ostream* audit_log = nullptr);

    const char* name() const override { return "domguard"; }
    DomainId actor() const { return actor_; }
    const std::string& volume() const { return volume_; }

    int stat(const std::string& rel, ExportAttr* out) override;
    int open(const std::string& rel, int flags, uint32_t mode) override;
    ssize_t read(int fh, uint64_t offset, void* buf, size_t len) override;
    ssize_t write(int fh, uint64_t offset, const void* buf, size_t len) override;
    int flush(int fh) override;
    int close(int fh) override;
    int create(const std::string& rel, uint32_t mode, bool exclusive) override;
    int mkdir(const std::string& rel, uint32_t mode) override;
    int remove(const std::string& rel) override;
    int rmdir(const std::string& rel) override;
    int rename(const std::string& from, const std::string& to) override;
    int setattr(const std::string& rel, const ExportSetattr& sa) override;
    int readdir(const std::string& rel, std::vector<ExportDirent>* out) override;

private:
    bool check(DomainPerm p, const std::string& op);

    std::unique_ptr<IExportFs> inner_;
    DomainGraph* graph_;
    DomainId actor_;
    std::string volume_;
    std::ostream* log_;
};

} // namespace squfs
