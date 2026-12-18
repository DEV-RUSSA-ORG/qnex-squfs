// SPDX-License-Identifier: GPL-3.0
// SQUFS manifest teleportation (ADR-120, ЭТАП 4, canon E.2.2 mechanics 2):
// namespace + data references travel as a canonical QNXSNP01-style manifest
// block stream between two squfs instances; payloads are referenced through
// the CAS layer (8 KiB quanta, zero-elision free). Import recreates the
// namespace, rewrites every quantum from the destination CAS and verifies
// byte-exactness by reading back. Hardlinked files travel as link groups.
#pragma once
#include "squfs01.h"
#include "squfs_cas.h"
#include "squfs_meta.h"
#include <cstdint>
#include <string>
#include <vector>

namespace squfs {

class Fs;
class Image;

constexpr uint8_t  SQUFS_MTELE_MAGIC[8] = {'S', 'Q', 'M', 'T', 'E', 'L', '0', '1'};
constexpr uint32_t SQUFS_MTELE_SCHEMA = 1;

struct MteleEntry {
    std::string path;            /* absolute, no trailing "/" */
    uint32_t mode = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint64_t size = 0;           /* file: bytes; dir: 0 in the manifest */
    uint64_t mtime = 0;
    uint32_t nlink = 1;
    uint32_t link_group = 0;     /* 0 = standalone; >0 groups hardlink siblings */
    bool is_dir = false;
    bool link_rep = false;       /* the representative path of its link group */
    std::vector<CasAddr> quanta; /* file payloads, ceil(size / SQUFS_QUANTUM_BYTES) */
};

struct MteleManifest {
    uint64_t gen = 1;
    uint8_t data_digest[32] = {}; /* Streebog-256 over all file bytes in path order */
    std::vector<MteleEntry> entries;
};

/* Export the namespace of a mounted Fs into `out`. File payloads are pushed
 * into `cas` as 8 KiB quanta and referenced by address. `data` is a second
 * (read-only positioned) fd on the same image, used at fs.data_offset().
 * Entries come out sorted by path; the data digest covers size bytes of
 * every file in that order. */
int mtele_export(Fs& fs, Image& data, CasStore& cas, MteleManifest& out,
                 uint64_t gen, std::string& err);

/* Canonical manifest block stream (QNXSNP01-style: LE blocks, Streebog-256
 * trailer per block, strict magic/schema versioning). */
int mtele_serialize(std::vector<uint8_t>& out, const MteleManifest& m, std::string& err);
int mtele_deserialize(MteleManifest& m, const uint8_t* buf, size_t len, std::string& err);

/* Recreate the namespace in `fs` and write payloads from `cas` into `data`
 * (positioned at fs.data_offset()). Every written quantum is read back and
 * compared byte-exact (-EBADMSG on divergence). Dirs are created parents
 * first; hardlink group members are linked to their representative. */
int mtele_import(Fs& fs, Image& data, CasStore& cas, const MteleManifest& m, std::string& err);

} // namespace squfs
