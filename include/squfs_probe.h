// SPDX-License-Identifier: GPL-3.0
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace squfs {

struct ProbeOptions {
    std::string image_path;
    std::string sysfs_root = "/sys/block";
    std::string scsi_tape_root = "/sys/class/scsi_tape";
    std::string mountinfo_path = "/proc/self/mountinfo";
    bool scan_system = false;
};

std::string probe_json(const ProbeOptions& opt);

} // namespace squfs
