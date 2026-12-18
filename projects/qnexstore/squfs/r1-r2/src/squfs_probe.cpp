// SPDX-License-Identifier: GPL-3.0
#include "squfs_probe.h"
#include "squfs_image.h"
#include "squfs_snap.h"
#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace squfs {

static std::string json_escape(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c == '"' || c == '\\') { out += '\\'; out += c; }
        else if (static_cast<unsigned char>(c) < 0x20) { out += ' '; }
        else out += c;
    }
    return out;
}

static std::string trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

static bool read_small(const std::string& p, std::string& out) {
    int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[512];
    ssize_t n = ::read(fd, buf, sizeof(buf) - 1);
    ::close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    out = trim(buf);
    return true;
}

static std::string classify_transport(const std::string& name, const std::string& link) {
    if (name.rfind("nvme", 0) == 0 || link.find("/nvme/") != std::string::npos) return "NVMe";
    if (name.rfind("loop", 0) == 0) return "loop";
    if (name.rfind("dm-", 0) == 0) return "device-mapper";
    if (link.find("/iscsi/") != std::string::npos) return "iSCSI";
    if (link.find("/fcoe/") != std::string::npos || link.find("/fibrechannel/") != std::string::npos ||
        link.find("/lpfc/") != std::string::npos || link.find("/qla2xxx/") != std::string::npos) return "FC";
    if (link.find("/usb") != std::string::npos) return "USB";
    if (link.find("/virtio") != std::string::npos) return "virtio";
    if (link.find("/ata") != std::string::npos) return "SATA";
    if (link.find("/scsi") != std::string::npos || link.find("/sas") != std::string::npos) return "SAS";
    return "unknown";
}

std::string probe_json(const ProbeOptions& opt) {
    std::ostringstream os;
    std::map<std::string, std::vector<std::string>> caps;
    const char* classes[] = {"SATA", "SAS", "NVMe", "LTO", "iSCSI", "FC", "Gluster", "Ceph", "NFS", "CIFS_SMB"};
    for (const char* c : classes) caps[c] = {};

    os << "{\n  \"schema\": \"squfs-probe/1\",\n  \"read_only\": true,\n"
       << "  \"pool_assignment\": \"none\",\n  \"auto_assign\": false,\n";

    if (!opt.image_path.empty()) {
        struct stat st{};
        os << "  \"image\": {\n";
        if (::stat(opt.image_path.c_str(), &st) != 0) {
            os << "    \"path\": \"" << json_escape(opt.image_path) << "\",\n"
               << "    \"status\": \"not_found\"\n  },\n";
        } else if (S_ISBLK(st.st_mode)) {
            os << "    \"path\": \"" << json_escape(opt.image_path) << "\",\n"
               << "    \"target_type\": \"block_device\",\n"
               << "    \"status\": \"unsupported\",\n"
               << "    \"reason\": \"block devices are forbidden in increment-01\"\n  },\n";
        } else if (!S_ISREG(st.st_mode)) {
            os << "    \"path\": \"" << json_escape(opt.image_path) << "\",\n"
               << "    \"target_type\": \"non_regular\",\n"
               << "    \"status\": \"unsupported\"\n  },\n";
        } else {
            Image img;
            std::string err;
            int rc = img.open_ro(opt.image_path, err);
            os << "    \"path\": \"" << json_escape(opt.image_path) << "\",\n"
               << "    \"target_type\": \"regular_file\",\n"
               << "    \"size_bytes\": " << static_cast<uint64_t>(st.st_size) << ",\n";
            if (rc == 0) {
                const auto& sb = img.info().sb;
                os << "    \"format\": \"SQUFS01\",\n"
                   << "    \"status\": \"detected\",\n"
                   << "    \"used_backup\": " << (img.info().used_backup ? "true" : "false") << ",\n"
                   << "    \"geometry\": {\"quantum_bytes\": " << sb.quantum_bytes
                   << ", \"extent_bytes\": " << sb.extent_bytes << "},\n"
                   << "    \"extent_64k_alignment\": \"native\",\n"
                   << "    \"format_version\": " << sb.version << ",\n"
                   << "    \"metadata_rev\": " << sb.meta.meta_rev << ",\n";
                // ---- feature detection (Stage 3 capability matrix) ----
                // wal: the SQUFS01 format always carries the WAL area.
                // snapshots: a valid SnapAnchorV1 image in the A/B double buffer
                //   means the snapshot chain was initialized on this volume.
                // cas/zero-elision/qmem/tiering: MetaLayoutV1.flags bits written
                //   by the activating tooling; pre-rev1 images cannot carry them.
                const bool rev1 = sb.meta.meta_rev >= SQUFS_META_REV1;
                uint32_t snap_count = 0;
                bool snap_active = false;
                {
                    uint32_t best_seq = 0;
                    for (uint64_t off : {SQUFS_SNAP_ANCHOR_A, SQUFS_SNAP_ANCHOR_B}) {
                        SnapAnchorV1 a {};
                        if (img.read_at(off, &a, sizeof(a)) != 0) continue;
                        if (!snap_validate_anchor(a)) continue;
                        if (!snap_active || a.seq > best_seq) { best_seq = a.seq; snap_count = a.snap_count; }
                        snap_active = true;
                    }
                }
                auto flag_state = [&](uint32_t bit) -> const char* {
                    if (!rev1) return "unknown";
                    return (sb.meta.flags & bit) ? "active" : "available";
                };
                os << "    \"features\": {\n"
                   << "      \"wal\": {\"state\": \"active\"},\n"
                   << "      \"snapshots\": {\"state\": \"" << (snap_active ? "active" : (rev1 ? "available" : "unknown"))
                   << "\", \"snap_count\": " << snap_count << "},\n"
                   << "      \"cas\": {\"state\": \"" << flag_state(SQUFS_FEAT_CAS_ACTIVE) << "\"},\n"
                   << "      \"zero_elision\": {\"state\": \"" << flag_state(SQUFS_FEAT_ZERO_ELISION) << "\"},\n"
                   << "      \"qmem\": {\"state\": \"" << flag_state(SQUFS_FEAT_QMEM_LAYOUT) << "\"},\n"
                   << "      \"tiering\": {\"state\": \"" << flag_state(SQUFS_FEAT_TIERING) << "\"}\n"
                   << "    },\n";
                os << "    \"limits\": {\n"
                   << "      \"total_bytes\": " << sb.total_bytes << ",\n"
                   << "      \"extent_count\": " << sb.extent_count << ",\n"
                   << "      \"data_offset\": " << sb.data_offset << ",\n"
                   << "      \"wal_max_txn\": " << SQUFS_WAL_MAX_TXN << ",\n"
                   << "      \"label_max\": 32, \"name_max\": 255, \"snap_name_max\": " << SQUFS_SNAP_MAX_NAME;
                if (rev1)
                    os << ",\n      \"inode_count\": " << sb.meta.inode_count << "\n";
                else
                    os << "\n";
                os << "    }\n  },\n";
            } else {
                os << "    \"format\": \"unknown\",\n"
                   << "    \"status\": \"unsupported\",\n"
                   << "    \"reason\": \"" << json_escape(err) << "\"\n  },\n";
            }
        }
    }

    os << "  \"devices\": [\n";
    bool first = true;
    if (opt.scan_system) {
        DIR* d = ::opendir(opt.sysfs_root.c_str());
        if (d) {
            while (dirent* de = ::readdir(d)) {
                std::string name = de->d_name;
                if (name == "." || name == "..") continue;
                std::string base = opt.sysfs_root + "/" + name;
                char linkbuf[1024];
                ssize_t ln = ::readlink(base.c_str(), linkbuf, sizeof(linkbuf) - 1);
                std::string link = ln > 0 ? std::string(linkbuf, static_cast<size_t>(ln)) : "";
                std::string lsize, lblock, pblock, type, vendor, model;
                read_small(base + "/size", lsize);
                read_small(base + "/queue/logical_block_size", lblock);
                read_small(base + "/queue/physical_block_size", pblock);
                read_small(base + "/device/type", type);
                read_small(base + "/device/vendor", vendor);
                read_small(base + "/device/model", model);
                std::string transport = classify_transport(name, link);
                if (type == "1") transport = "LTO";
                if (transport != "loop" && transport != "device-mapper" && transport != "unknown" && caps.count(transport))
                    caps[transport].push_back(name);

                if (!first) os << ",\n";
                first = false;
                uint64_t sectors = lsize.empty() ? 0 : std::strtoull(lsize.c_str(), nullptr, 10);
                std::string lbs = lblock.empty() ? "unknown" : lblock;
                std::string align = "unknown";
                if (!lblock.empty()) {
                    uint64_t lb = std::strtoull(lblock.c_str(), nullptr, 10);
                    if (lb > 0 && lb <= SQUFS_QUANTUM_BYTES && (SQUFS_EXTENT_BYTES % lb) == 0)
                        align = "native";
                    else
                        align = "unsupported";
                }
                os << "    {\"name\": \"" << json_escape(name) << "\", \"transport\": \"" << transport
                   << "\", \"size_bytes\": " << (sectors * 512ULL)
                   << ", \"logical_block_bytes\": \"" << lbs << "\""
                   << ", \"physical_block_bytes\": \"" << (pblock.empty() ? "unknown" : pblock) << "\""
                   << ", \"extent_64k_alignment\": \"" << align << "\""
                   << ", \"vendor\": \"" << json_escape(vendor) << "\""
                   << ", \"model\": \"" << json_escape(model) << "\"}";
            }
            ::closedir(d);
        }
        DIR* td = ::opendir(opt.scsi_tape_root.c_str());
        if (td) {
            while (dirent* de = ::readdir(td)) {
                std::string name = de->d_name;
                if (name.rfind("st", 0) == 0 && name.find("n") == std::string::npos)
                    caps["LTO"].push_back(name);
            }
            ::closedir(td);
        }

        std::ifstream mi(opt.mountinfo_path);
        std::string line;
        while (std::getline(mi, line)) {
            std::istringstream is(line);
            std::string tok, fstype, src, target;
            int field = 0;
            bool after_sep = false;
            while (is >> tok) {
                ++field;
                if (tok == "-") { after_sep = true; continue; }
                if (!after_sep && field == 5) target = tok;
                if (after_sep) {
                    if (field > 0) {
                        std::string fs = tok;
                        std::string dev, mp;
                        is >> dev >> mp;
                        if (fs == "nfs" || fs == "nfs4") caps["NFS"].push_back(target + " (" + dev + ")");
                        else if (fs == "cifs" || fs == "smbfs") caps["CIFS_SMB"].push_back(target + " (" + dev + ")");
                        else if (fs == "fuse.glusterfs") caps["Gluster"].push_back(target);
                        else if (fs == "ceph" || fs == "fuse.ceph") caps["Ceph"].push_back(target);
                    }
                    break;
                }
            }
        }
    }
    os << "\n  ],\n  \"capability_matrix\": {\n";
    bool first_cap = true;
    for (const char* c : classes) {
        if (!first_cap) os << ",\n";
        first_cap = false;
        std::string status = opt.scan_system ? (caps[c].empty() ? "not_present" : "detected") : "unknown";
        os << "    \"" << c << "\": {\"status\": \"" << status << "\", \"members\": [";
        for (size_t i = 0; i < caps[c].size(); ++i) {
            if (i) os << ", ";
            os << "\"" << json_escape(caps[c][i]) << "\"";
        }
        os << "], \"roles\": \"unassigned\"}";
    }
    os << "\n  }\n}\n";
    return os.str();
}

} // namespace squfs
