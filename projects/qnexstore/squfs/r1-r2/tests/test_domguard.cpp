// SPDX-License-Identifier: GPL-3.0
// test_domguard — SQUFS domain enforcement in the data path (release-audit
// wave): DomainGuardFs over the posix IExportFs backend. Covers the
// permission mapping (Read/Write/Manage), foreign-domain denial (-EACCES),
// the structured graph audit (reasons, monotonic seq), the human-readable
// denial log, one-way bridges (read passes, write denied least-privilege),
// direct volume ACLs, and the owner-sovereign baseline.
#include "squfs_domguard.h"
#include "test_util.h"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

using namespace squfs;

namespace {

void seed_file(const std::string& root, const std::string& name, const std::string& bytes) {
    int fd = ::open((root + "/" + name).c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0);
    CHECK(::write(fd, bytes.data(), bytes.size()) == static_cast<ssize_t>(bytes.size()));
    ::close(fd);
}

} // namespace

int main() {
    const std::string dir = make_temp_dir("domguard");
    seed_file(dir, "note.txt", "hello-domains");

    DomainGraph g;
    std::string err;
    for (uint8_t i = 0; i < 3; ++i)
        CHECK(g.domain_add(DomainId{i}, "D" + std::to_string(i), err) == 0);
    CHECK(g.volume_add("vol0", DomainId{0}, err) == 0);
    CHECK(g.volume_add("vol1", DomainId{1}, err) == 0);

    // audit log stream
    std::ostringstream audit;

    auto make_guard = [&](DomainId actor, const char* vol) {
        std::string e;
        auto inner = make_export_fs("posix", dir, false, &e);
        CHECK(inner != nullptr);
        return std::make_unique<DomainGuardFs>(std::move(inner), &g, actor, vol, &audit);
    };

    // ---- owner is sovereign: full data path, no denials ----------------------
    {
        auto guard = make_guard(DomainId{0}, "vol0");
        ExportAttr at {};
        CHECK(guard->stat("note.txt", &at) == 0);
        CHECK(at.size == 13);
        std::vector<ExportDirent> ents;
        CHECK(guard->readdir("", &ents) == 0);
        CHECK(ents.size() == 1 && ents[0].name == "note.txt");
        const int fh = guard->open("note.txt", O_RDONLY, 0);
        CHECK(fh >= 0);
        char buf[13]{};
        CHECK(guard->read(fh, 0, buf, sizeof(buf)) == 13);
        CHECK(std::string(buf, 13) == "hello-domains");
        CHECK(guard->close(fh) == 0);
        CHECK(guard->create("new.txt", 0644, false) == 0);
        CHECK(guard->mkdir("sub", 0755) == 0);
        CHECK(guard->remove("new.txt") == 0);
        CHECK(guard->rmdir("sub") == 0);
        CHECK(audit.str().empty()); // owner passes produce no audit noise
        std::cout << "ok: owner sovereign (read/write/manage, no denials)\n";
    }

    // ---- foreign domain without grant: every op denied -EACCES -------------
    {
        auto guard = make_guard(DomainId{1}, "vol0");
        ExportAttr at {};
        CHECK(guard->stat("note.txt", &at) == -EACCES);
        CHECK(guard->open("note.txt", O_RDONLY, 0) == -EACCES);
        CHECK(guard->create("x.txt", 0644, false) == -EACCES);
        CHECK(guard->mkdir("d", 0755) == -EACCES);
        CHECK(guard->remove("note.txt") == -EACCES);
        CHECK(guard->rename("note.txt", "renamed") == -EACCES);
        ExportSetattr sa {};
        sa.set_size = true;
        sa.size = 1;
        CHECK(guard->setattr("note.txt", sa) == -EACCES);
        std::vector<ExportDirent> ents;
        CHECK(guard->readdir("", &ents) == -EACCES);
        // structured audit: 8 denials, monotonic seq, reason NO_BRIDGE
        CHECK(g.denials().size() == 8);
        for (size_t i = 0; i < g.denials().size(); ++i) {
            CHECK(g.denials()[i].seq == i + 1);
            CHECK(g.denials()[i].reason == DomainDeny::NoBridge);
            CHECK(g.denials()[i].actor.v == 1);
            CHECK(g.denials()[i].volume == "vol0");
        }
        // human-readable log lines mirror the structured audit
        const std::string log = audit.str();
        CHECK(log.find("squfs-domguard: deny actor=D1 vol=vol0 op=open perm=R reason=NO_BRIDGE") !=
              std::string::npos);
        CHECK(log.find("op=mkdir perm=M") != std::string::npos);
        CHECK(log.find("seq=8") != std::string::npos);
        std::cout << "ok: foreign domain denied (-EACCES, structured+text audit)\n";
    }

    // ---- one-way bridge D1->D0 with Read: read passes, write denied ---------
    {
        CHECK(g.bridge_add(DomainId{1}, DomainId{0}, static_cast<uint8_t>(DomainPerm::Read), err) == 0);
        auto guard = make_guard(DomainId{1}, "vol0");
        const int fh = guard->open("note.txt", O_RDONLY, 0);
        CHECK(fh >= 0);
        char buf[5]{};
        CHECK(guard->read(fh, 0, buf, sizeof(buf)) == 5);
        CHECK(guard->close(fh) == 0);
        CHECK(guard->open("note.txt", O_WRONLY, 0) == -EACCES);  // bridge carries no W
        CHECK(guard->create("y.txt", 0644, false) == -EACCES);
        CHECK(guard->mkdir("d2", 0755) == -EACCES);              // Manage not carried
        // the bridge is one-way and one-hop: D0 gains nothing on vol1
        auto guard_d0 = make_guard(DomainId{0}, "vol1");
        CHECK(guard_d0->stat("note.txt", nullptr) == -EACCES);
        const size_t denials_before = g.denials().size();
        CHECK(g.bridge_remove(DomainId{1}, DomainId{0}, err) == 0);
        auto guard2 = make_guard(DomainId{1}, "vol0");
        CHECK(guard2->stat("note.txt", nullptr) == -EACCES); // bridge removed
        CHECK(g.denials().size() == denials_before + 1);
        std::cout << "ok: one-way bridge (read carried, write/manage denied, no reverse flow)\n";
    }

    // ---- direct volume ACL: Read|Write without Manage ------------------------
    {
        CHECK(g.acl_grant("vol0", DomainId{2}, DomainPerm::Read | DomainPerm::Write, err) == 0);
        auto guard = make_guard(DomainId{2}, "vol0");
        const int fh = guard->open("note.txt", O_RDONLY, 0);
        CHECK(fh >= 0);
        CHECK(guard->close(fh) == 0);
        CHECK(guard->create("w.txt", 0644, false) == 0);
        CHECK(guard->mkdir("d3", 0755) == -EACCES); // Manage not granted
        CHECK(g.denials().back().reason == DomainDeny::PermMissing);
        CHECK(guard->remove("w.txt") == -EACCES);   // remove is Manage, not Write
        CHECK(g.denials().back().reason == DomainDeny::PermMissing);
        std::cout << "ok: direct ACL (read/write granted, manage denied PERM_MISSING)\n";
    }

    // ---- unknown volume / unknown domain: honest reasons ----------------------
    {
        auto guard = make_guard(DomainId{0}, "no-such-vol");
        CHECK(guard->stat("note.txt", nullptr) == -EACCES);
        CHECK(g.denials().back().reason == DomainDeny::NoVolume);
        auto guard_nd = make_guard(DomainId{7}, "vol0");
        CHECK(guard_nd->stat("note.txt", nullptr) == -EACCES);
        CHECK(g.denials().back().reason == DomainDeny::NoDomain);
        std::cout << "ok: unknown volume/domain audited (NO_VOLUME / NO_DOMAIN)\n";
    }

    remove_tree(dir);
    std::cout << "TEST-DOMGUARD-SUMMARY: ALL PASS\n";
    return 0;
}
