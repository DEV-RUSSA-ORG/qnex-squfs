// SPDX-License-Identifier: GPL-3.0
// SQUFS NM+AB failure model (ADR-120, ЭТАП 4):
// an N x M replication lattice — N groups (odd) of M nodes (odd, 2k+1 each)
// with every node on one of two active planes A/B, plus a witness pool of
// observer nodes. The model computes the tolerated-failure matrix: for every
// (failures-in-A, failures-in-B) pair the worst-case dispersion decides
// whether the lattice stays writable (available / degraded / unavailable).
//
// Failure dispersion model (deterministic, documented for the ADR):
//   failures of one plane are spread round-robin across the groups; a group
//   is writable while it keeps >= M/2+1 live nodes; with observer promotion
//   enabled a sub-quorum group is healed by promoting observers (shared pool,
//   consumed in group order) as long as at least one live node remains to
//   replicate from. The lattice is writable while >= N/2+1 groups are.
//   A group that lost a whole plane, or consumed promotion, counts degraded.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace squfs {

enum class FmPlane : uint8_t {
    A = 0,
    B = 1,
};

enum FmCell : uint8_t {
    FmUnavailable = 0,
    FmAvailable   = 1,
    FmDegraded    = 2, /* writable, but with a lost plane or promoted observers */
};

struct FmNode {
    uint32_t id = 0;
    FmPlane plane = FmPlane::A;
};

struct FmGroup {
    std::vector<FmNode> nodes;
};

struct FmLattice {
    std::vector<FmGroup> groups;
    uint32_t observers = 0;
    bool observer_promotion = true;
};

struct FmMatrix {
    uint32_t a_total = 0;   /* matrix rows: 0..a_total failures in plane A */
    uint32_t b_total = 0;   /* matrix cols: 0..b_total failures in plane B */
    std::vector<uint8_t> cells; /* (a_total+1) x (b_total+1), row-major, FmCell */
};

int  fm_group_quorum(const FmGroup& g);    /* M/2+1 */
int  fm_lattice_quorum(const FmLattice& l); /* N/2+1 */

/* Validation of a configuration (the "проверка конфигурации" gate):
 *   - N odd, >= 1; every group M odd, >= 3 (2k+1 membership);
 *   - every group keeps at least one node of each plane;
 *   - node ids unique lattice-wide;
 *   - observer promotion requires a non-empty witness pool. */
int fm_validate(const FmLattice& l, std::string& err);

/* Builds the full tolerated-failure matrix (worst-case dispersion). */
int fm_build_matrix(const FmLattice& l, FmMatrix& out, std::string& err);

uint8_t fm_cell(const FmMatrix& m, uint32_t a_fails, uint32_t b_fails);

/* max (a+b) such that the cell stays writable (available or degraded). */
uint32_t fm_max_tolerated_total(const FmMatrix& m);

/* Deterministic ASCII rendering (rows = A failures). */
std::string fm_render(const FmLattice& l, const FmMatrix& m);

} // namespace squfs
