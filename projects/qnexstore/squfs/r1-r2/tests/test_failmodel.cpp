// SPDX-License-Identifier: GPL-3.0
// ЭТАП 4 (ADR-120): NM+AB failure model — tolerated-failure matrices on
// three lattice configurations plus configuration validation negatives.
#include "squfs_failmodel.h"
#include "test_util.h"
#include <iostream>

using namespace squfs;

static FmGroup grp(uint32_t base, uint32_t na, uint32_t nb) {
    FmGroup g;
    for (uint32_t i = 0; i < na; ++i) g.nodes.push_back({base + i, FmPlane::A});
    for (uint32_t i = 0; i < nb; ++i) g.nodes.push_back({base + 100 + i, FmPlane::B});
    return g;
}

static void test_config_minimal() {
    /* C1: N=1, M=3 {A,A,B}, 1 observer with promotion */
    FmLattice l;
    l.groups.push_back(grp(1, 2, 1));
    l.observers = 1;
    std::string err;
    CHECK(fm_validate(l, err) == 0);
    CHECK(fm_group_quorum(l.groups[0]) == 2);
    CHECK(fm_lattice_quorum(l) == 1);

    FmMatrix m;
    CHECK(fm_build_matrix(l, m, err) == 0);
    CHECK(m.a_total == 2 && m.b_total == 1);
    CHECK(fm_cell(m, 0, 0) == FmAvailable);
    CHECK(fm_cell(m, 1, 0) == FmAvailable);  /* 1A+1B live, quorum 2 */
    CHECK(fm_cell(m, 2, 0) == FmDegraded);   /* B alone + promoted observer */
    CHECK(fm_cell(m, 0, 1) == FmDegraded);   /* A+A live: plane B lost */
    CHECK(fm_cell(m, 1, 1) == FmDegraded);   /* one A + observer */
    CHECK(fm_cell(m, 2, 1) == FmUnavailable);/* nothing live: heal impossible */
    CHECK(fm_max_tolerated_total(m) == 2);
    std::cout << "ok: failmatrix C1 minimal N=1 M=3\n" << fm_render(l, m);
}

static void test_config_medium() {
    /* C2: N=3, M=3 {A,A,B} per group, 3 observers with promotion */
    FmLattice l;
    for (int i = 0; i < 3; ++i) l.groups.push_back(grp(1 + i * 10, 2, 1));
    l.observers = 3;
    std::string err;
    CHECK(fm_validate(l, err) == 0);
    CHECK(fm_lattice_quorum(l) == 2);

    FmMatrix m;
    CHECK(fm_build_matrix(l, m, err) == 0);
    CHECK(m.a_total == 6 && m.b_total == 3);
    CHECK(fm_cell(m, 0, 0) == FmAvailable);
    CHECK(fm_cell(m, 3, 0) == FmAvailable);  /* one A down per group: 2 live mixed */
    CHECK(fm_cell(m, 6, 0) == FmDegraded);   /* only B live per group + 1 observer each */
    CHECK(fm_cell(m, 0, 3) == FmDegraded);   /* A+A live per group: plane B lost */
    CHECK(fm_cell(m, 3, 3) == FmDegraded);   /* one A live + observer per group */
    CHECK(fm_cell(m, 6, 3) == FmUnavailable);/* zero live per group */
    CHECK(fm_cell(m, 5, 2) == FmUnavailable);/* two groups dark: lattice quorum 2 lost */
    CHECK(fm_cell(m, 4, 0) == FmDegraded);   /* g0 B+observer, g1/g2 mixed */
    CHECK(fm_cell(m, 6, 1) == FmDegraded);   /* B gone in one group: 7 failures survived */
    CHECK(fm_max_tolerated_total(m) == 7);
    std::cout << "ok: failmatrix C2 medium N=3 M=3 obs=3\n" << fm_render(l, m);
}

static void test_config_wide() {
    /* C3: N=3, M=5 {A,A,A,B,B} per group, 1 witness observer, no promotion */
    FmLattice l;
    for (int i = 0; i < 3; ++i) l.groups.push_back(grp(1 + i * 10, 3, 2));
    l.observers = 1;
    l.observer_promotion = false;
    std::string err;
    CHECK(fm_validate(l, err) == 0);
    CHECK(fm_group_quorum(l.groups[0]) == 3);

    FmMatrix m;
    CHECK(fm_build_matrix(l, m, err) == 0);
    CHECK(m.a_total == 9 && m.b_total == 6);
    CHECK(fm_cell(m, 0, 0) == FmAvailable);
    CHECK(fm_cell(m, 3, 0) == FmAvailable);
    CHECK(fm_cell(m, 6, 0) == FmAvailable);  /* A1+B2 = 3 live per group */
    CHECK(fm_cell(m, 9, 0) == FmUnavailable);/* A0+B2 = 2 < 3, no promotion */
    CHECK(fm_cell(m, 0, 6) == FmDegraded);   /* A-only groups: plane B lost */
    CHECK(fm_cell(m, 3, 3) == FmAvailable);  /* A2+B1 = 3 live mixed per group */
    CHECK(fm_cell(m, 6, 2) == FmUnavailable);/* two groups at 2 live: quorum 2 lost */
    /* (7,1): A-spread [3,2,2], B-spread [1,0,0] -> g0 dark, g1/g2 at 3 live:
     * lattice quorum 2 survives 8 failures without promotion */
    CHECK(fm_cell(m, 7, 1) == FmAvailable);
    CHECK(fm_max_tolerated_total(m) == 8);
    std::cout << "ok: failmatrix C3 wide N=3 M=5 obs=1 no-promotion\n" << fm_render(l, m);
}

static void test_validation_negatives() {
    std::string err;
    FmLattice bad;

    /* N even */
    bad.groups.push_back(grp(1, 2, 1));
    bad.groups.push_back(grp(10, 2, 1));
    CHECK(fm_validate(bad, err) == -EINVAL);
    std::cout << "  negative N-even: " << err << "\n";

    /* M even */
    bad = FmLattice{};
    bad.groups.push_back(grp(1, 2, 2));
    CHECK(fm_validate(bad, err) == -EINVAL);
    std::cout << "  negative M-even: " << err << "\n";

    /* single-plane group */
    bad = FmLattice{};
    bad.groups.push_back(grp(1, 3, 0));
    CHECK(fm_validate(bad, err) == -EINVAL);
    std::cout << "  negative single-plane: " << err << "\n";

    /* duplicate ids */
    bad = FmLattice{};
    FmGroup g;
    g.nodes.push_back({7, FmPlane::A});
    g.nodes.push_back({7, FmPlane::B});
    g.nodes.push_back({9, FmPlane::B});
    bad.groups.push_back(g);
    CHECK(fm_validate(bad, err) == -EINVAL);
    std::cout << "  negative dup-id: " << err << "\n";

    /* promotion without witnesses */
    bad = FmLattice{};
    bad.groups.push_back(grp(1, 2, 1));
    bad.observers = 0;
    bad.observer_promotion = true;
    CHECK(fm_validate(bad, err) == -EINVAL);
    std::cout << "  negative promotion-no-witness: " << err << "\n";

    /* build_matrix refuses an invalid config */
    FmMatrix m;
    CHECK(fm_build_matrix(bad, m, err) == -EINVAL);
    std::cout << "ok: failmodel validation negatives\n";
}

int main() {
    test_config_minimal();
    test_config_medium();
    test_config_wide();
    test_validation_negatives();
    std::cout << "FAILMODEL-OK\n";
    return 0;
}
