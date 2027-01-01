// SPDX-License-Identifier: GPL-3.0
#include "qnex_abi.h"
#include "qnex_skel_logic.h"
#include "test_util.h"
#include <cstddef>
#include <cstring>
#include <iostream>

using namespace squfs;

int main() {
    static_assert(sizeof(struct qnex_abi_hello) == 80, "ABI hello must be 80 bytes");
    static_assert(offsetof(struct qnex_abi_hello, requested_features) == 16, "no implicit padding");
    static_assert(offsetof(struct qnex_abi_hello, reserved) == 48, "reserved at 48");
    CHECK(QNEX_IOC_GET_ABI != QNEX_IOC_NEGOTIATE);

    qnex_abi_hello h{};
    h.magic = QNEX_UAPI_ABI_MAGIC;
    h.abi_major = 1;
    h.abi_minor = 0;
    h.struct_size = sizeof(h);
    h.requested_features = QNEX_FEAT_QMEM_MAP | QNEX_FEAT_SQUFS01 | QNEX_FEAT_WAL_DMA;
    uint64_t skel_feats = QNEX_FEAT_QMEM_MAP | QNEX_FEAT_SQUFS01 | QNEX_FEAT_GOST_STREEBOG;
    CHECK(qnex_skel_negotiate(&h, skel_feats) == 0);
    CHECK(h.accepted_features == (QNEX_FEAT_QMEM_MAP | QNEX_FEAT_SQUFS01));
    CHECK(h.active_data_path == QNEX_DATA_PATH_KERNEL);
    std::cout << "ok: ABI v1.0 feature negotiation intersects supported mask -> kernel data path\n";

    qnex_abi_hello v2 = h;
    v2.abi_major = 2;
    v2.status = 0;
    CHECK(qnex_skel_negotiate(&v2, skel_feats) == -EPROTONOSUPPORT);
    CHECK(v2.accepted_features == 0 && v2.active_data_path == QNEX_DATA_PATH_NONE);
    std::cout << "ok: major ABI mismatch rejected with -EPROTONOSUPPORT (no silent fallback)\n";

    qnex_abi_hello bad = h;
    bad.magic = 0xdeadbeef;
    CHECK(qnex_skel_negotiate(&bad, skel_feats) == -EINVAL);
    bad = h;
    bad.struct_size = 16;
    CHECK(qnex_skel_negotiate(&bad, skel_feats) == -EINVAL);
    std::cout << "ok: invalid magic/struct_size rejected with -EINVAL\n";

    qnex_abi_hello no_qmem = h;
    no_qmem.requested_features = QNEX_FEAT_WAL_DMA;
    CHECK(qnex_skel_negotiate(&no_qmem, skel_feats) == 0);
    CHECK(no_qmem.accepted_features == 0);
    CHECK(no_qmem.active_data_path == QNEX_DATA_PATH_NONE);
    std::cout << "ok: without QNEX_FEAT_QMEM_MAP mounted data path stays NONE (user-space recovery never substitutes kernel path)\n";

    qnex_abi_hello absent{};
    CHECK(abi_negotiate_dev("/dev/qnex", QNEX_FEAT_QMEM_MAP, absent) == -ENOENT);
    std::cout << "ok: absent /dev/qnex returns -ENOENT cleanly\n";

    UsageMeterStub meter;
    meter.account_read(8192);
    meter.account_write(65536);
    CHECK(meter.bytes_read == 8192 && meter.bytes_written == 65536);
    CHECK(meter.allow_operation());
    std::cout << "ok: usage-metering stub is fail-open (Canon G,2)\n";
    return 0;
}
