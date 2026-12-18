// SPDX-License-Identifier: GPL-3.0
#include "squfs_failmodel.h"
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <set>

namespace squfs {

int fm_group_quorum(const FmGroup& g) {
    return static_cast<int>(g.nodes.size()) / 2 + 1;
}

int fm_lattice_quorum(const FmLattice& l) {
    return static_cast<int>(l.groups.size()) / 2 + 1;
}

int fm_validate(const FmLattice& l, std::string& err) {
    const size_t n = l.groups.size();
    if (n == 0 || n % 2 == 0) {
        err = "lattice group count N=" + std::to_string(n) + " must be odd >= 1";
        return -EINVAL;
    }
    std::set<uint32_t> ids;
    for (size_t gi = 0; gi < n; ++gi) {
        const FmGroup& g = l.groups[gi];
        const size_t m = g.nodes.size();
        if (m < 3 || m % 2 == 0) {
            err = "group " + std::to_string(gi) + " has M=" + std::to_string(m) +
                  " (must be odd >= 3, i.e. 2k+1)";
            return -EINVAL;
        }
        size_t na = 0, nb = 0;
        for (const FmNode& node : g.nodes) {
            if (!ids.insert(node.id).second) {
                err = "duplicate node id " + std::to_string(node.id);
                return -EINVAL;
            }
            if (node.plane == FmPlane::A) na++; else nb++;
        }
        if (na == 0 || nb == 0) {
            err = "group " + std::to_string(gi) + " must keep nodes on both planes A and B";
            return -EINVAL;
        }
    }
    if (l.observer_promotion && l.observers == 0) {
        err = "observer promotion requires a non-empty witness pool (observers >= 1)";
        return -EINVAL;
    }
    return 0;
}

namespace {

/* Deterministic cyclic round-robin dispersion of `failures` nodes of one
 * plane across the groups: repeatedly sweep the groups in order, taking one
 * node from every group that still has nodes of that plane. */
std::vector<uint32_t> fm_spread(uint32_t failures, const FmLattice& l, FmPlane plane) {
    std::vector<uint32_t> have(l.groups.size(), 0), counts(l.groups.size(), 0);
    for (size_t gi = 0; gi < l.groups.size(); ++gi) {
        for (const FmNode& node : l.groups[gi].nodes) {
            if (node.plane == plane)
                have[gi]++;
        }
    }
    uint32_t remaining = failures;
    while (remaining > 0) {
        bool progressed = false;
        for (size_t gi = 0; gi < l.groups.size() && remaining > 0; ++gi) {
            if (counts[gi] < have[gi]) {
                counts[gi]++;
                remaining--;
                progressed = true;
            }
        }
        if (!progressed)
            break; /* no nodes of this plane left (cannot happen for a <= total) */
    }
    return counts;
}

uint8_t fm_evaluate(const FmLattice& l, uint32_t a_fails, uint32_t b_fails) {
    const std::vector<uint32_t> sa = fm_spread(a_fails, l, FmPlane::A);
    const std::vector<uint32_t> sb = fm_spread(b_fails, l, FmPlane::B);
    uint32_t observer_pool = l.observers;
    int writable_groups = 0;
    bool any_degraded = false;
    for (size_t gi = 0; gi < l.groups.size(); ++gi) {
        const FmGroup& g = l.groups[gi];
        uint32_t live_a = 0, live_b = 0;
        uint32_t a_dead = 0, b_dead = 0;
        for (const FmNode& node : g.nodes) {
            if (node.plane == FmPlane::A) {
                if (a_dead < sa[gi]) a_dead++; else live_a++;
            } else {
                if (b_dead < sb[gi]) b_dead++; else live_b++;
            }
        }
        const uint32_t live = live_a + live_b;
        const uint32_t need = live >= static_cast<uint32_t>(fm_group_quorum(g))
                                  ? 0
                                  : static_cast<uint32_t>(fm_group_quorum(g)) - live;
        bool degraded = (live_a == 0 || live_b == 0);
        bool writable = need == 0;
        if (!writable && l.observer_promotion && live >= 1 && need <= observer_pool) {
            observer_pool -= need;
            writable = true;
            degraded = true; /* promoted observers are catch-up copies, not full members */
        }
        if (writable) {
            writable_groups++;
            if (degraded)
                any_degraded = true;
        }
    }
    if (writable_groups < fm_lattice_quorum(l))
        return FmUnavailable;
    return any_degraded ? FmDegraded : FmAvailable;
}

} // namespace

int fm_build_matrix(const FmLattice& l, FmMatrix& out, std::string& err) {
    if (fm_validate(l, err) != 0)
        return -EINVAL;
    uint32_t a_total = 0, b_total = 0;
    for (const FmGroup& g : l.groups) {
        for (const FmNode& node : g.nodes) {
            if (node.plane == FmPlane::A) a_total++; else b_total++;
        }
    }
    out.a_total = a_total;
    out.b_total = b_total;
    out.cells.assign(static_cast<size_t>(a_total + 1) * (b_total + 1), FmUnavailable);
    for (uint32_t a = 0; a <= a_total; ++a) {
        for (uint32_t b = 0; b <= b_total; ++b) {
            out.cells[static_cast<size_t>(a) * (b_total + 1) + b] = fm_evaluate(l, a, b);
        }
    }
    return 0;
}

uint8_t fm_cell(const FmMatrix& m, uint32_t a_fails, uint32_t b_fails) {
    if (a_fails > m.a_total || b_fails > m.b_total)
        return FmUnavailable;
    return m.cells[static_cast<size_t>(a_fails) * (m.b_total + 1) + b_fails];
}

uint32_t fm_max_tolerated_total(const FmMatrix& m) {
    uint32_t best = 0;
    for (uint32_t a = 0; a <= m.a_total; ++a) {
        for (uint32_t b = 0; b <= m.b_total; ++b) {
            const uint8_t c = fm_cell(m, a, b);
            if (c != FmUnavailable && a + b > best)
                best = a + b;
        }
    }
    return best;
}

std::string fm_render(const FmLattice& l, const FmMatrix& m) {
    std::string out;
    char line[256];
    std::snprintf(line, sizeof(line), "FM-RENDER N=%zu groups, quorum %d; observers=%u promotion=%d\n",
                  l.groups.size(), fm_lattice_quorum(l), l.observers,
                  l.observer_promotion ? 1 : 0);
    out += line;
    out += "rows: failures in plane A; cols: failures in plane B; .=available d=degraded x=unavailable\n";
    std::snprintf(line, sizeof(line), "     b:");
    out += line;
    for (uint32_t b = 0; b <= m.b_total; ++b) {
        std::snprintf(line, sizeof(line), "%3u", b);
        out += line;
    }
    out += "\n";
    for (uint32_t a = 0; a <= m.a_total; ++a) {
        std::snprintf(line, sizeof(line), "a=%3u ", a);
        out += line;
        for (uint32_t b = 0; b <= m.b_total; ++b) {
            const char c = fm_cell(m, a, b) == FmAvailable ? '.'
                         : fm_cell(m, a, b) == FmDegraded  ? 'd'
                                                           : 'x';
            std::snprintf(line, sizeof(line), "%3c", c);
            out += line;
        }
        out += "\n";
    }
    std::snprintf(line, sizeof(line), "max tolerated failures (A+B) = %u\n", fm_max_tolerated_total(m));
    out += line;
    return out;
}

} // namespace squfs
