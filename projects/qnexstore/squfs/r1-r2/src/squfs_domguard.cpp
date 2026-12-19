// SPDX-License-Identifier: GPL-3.0
// Реализация: squfs::DomainGuardFs — доменная ACL в data path (см. заголовок).
#include "squfs_domguard.h"

#include <cerrno>
#include <fcntl.h>
#include <string>
#include <utility>
#include <vector>

namespace squfs {

namespace {

const char* perm_letter(DomainPerm p) {
    switch (p) {
        case DomainPerm::Read: return "R";
        case DomainPerm::Write: return "W";
        case DomainPerm::Manage: return "M";
        default: return "-";
    }
}

} // namespace

DomainGuardFs::DomainGuardFs(std::unique_ptr<IExportFs> inner, DomainGraph* graph, DomainId actor,
                             std::string volume, std::ostream* audit_log)
    : inner_(std::move(inner)), graph_(graph), actor_(actor), volume_(std::move(volume)),
      log_(audit_log) {}

bool DomainGuardFs::check(DomainPerm p, const std::string& op) {
    DomainDeny why = DomainDeny::None;
    if (graph_->allow(actor_, volume_, p, &why)) return true;
    if (log_) {
        uint64_t seq = graph_->denials().empty() ? 0 : graph_->denials().back().seq;
        *log_ << "squfs-domguard: deny actor=" << actor_.name() << " vol=" << volume_
              << " op=" << op << " perm=" << perm_letter(p) << " reason=" << domain_deny_str(why)
              << " seq=" << seq << "\n";
        log_->flush();
    }
    return false;
}

int DomainGuardFs::stat(const std::string& rel, ExportAttr* out) {
    if (!check(DomainPerm::Read, "stat")) return -EACCES;
    return inner_->stat(rel, out);
}

int DomainGuardFs::open(const std::string& rel, int flags, uint32_t mode) {
    const bool want_write = (flags & O_WRONLY) || (flags & O_RDWR);
    if (!check(want_write ? DomainPerm::Write : DomainPerm::Read, "open")) return -EACCES;
    return inner_->open(rel, flags, mode);
}

ssize_t DomainGuardFs::read(int fh, uint64_t offset, void* buf, size_t len) {
    if (!check(DomainPerm::Read, "read")) return -EACCES;
    return inner_->read(fh, offset, buf, len);
}

ssize_t DomainGuardFs::write(int fh, uint64_t offset, const void* buf, size_t len) {
    if (!check(DomainPerm::Write, "write")) return -EACCES;
    return inner_->write(fh, offset, buf, len);
}

int DomainGuardFs::flush(int fh) {
    if (!check(DomainPerm::Write, "flush")) return -EACCES;
    return inner_->flush(fh);
}

int DomainGuardFs::close(int fh) { return inner_->close(fh); } // no data disclosure

int DomainGuardFs::create(const std::string& rel, uint32_t mode, bool exclusive) {
    if (!check(DomainPerm::Write, "create")) return -EACCES;
    return inner_->create(rel, mode, exclusive);
}

int DomainGuardFs::mkdir(const std::string& rel, uint32_t mode) {
    if (!check(DomainPerm::Manage, "mkdir")) return -EACCES;
    return inner_->mkdir(rel, mode);
}

int DomainGuardFs::remove(const std::string& rel) {
    if (!check(DomainPerm::Manage, "remove")) return -EACCES;
    return inner_->remove(rel);
}

int DomainGuardFs::rmdir(const std::string& rel) {
    if (!check(DomainPerm::Manage, "rmdir")) return -EACCES;
    return inner_->rmdir(rel);
}

int DomainGuardFs::rename(const std::string& from, const std::string& to) {
    if (!check(DomainPerm::Manage, "rename")) return -EACCES;
    return inner_->rename(from, to);
}

int DomainGuardFs::setattr(const std::string& rel, const ExportSetattr& sa) {
    if (!check(DomainPerm::Manage, "setattr")) return -EACCES;
    return inner_->setattr(rel, sa);
}

int DomainGuardFs::readdir(const std::string& rel, std::vector<ExportDirent>* out) {
    if (!check(DomainPerm::Read, "readdir")) return -EACCES;
    return inner_->readdir(rel, out);
}

} // namespace squfs
