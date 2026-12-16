/* SPDX-License-Identifier: GPL-3.0 */
/* Shared negotiation logic used by both kmod/qnex_skel.c and user-space contract tests. */
#ifndef QNEX_SKEL_LOGIC_H
#define QNEX_SKEL_LOGIC_H

#include "qnex_uapi_v1.h"

#ifdef __KERNEL__
#include <linux/errno.h>
#else
#include <cerrno>
#endif

static inline int qnex_skel_negotiate(struct qnex_abi_hello *h, qnex_u64 supported_features) {
    if (!h) return -EINVAL;
    if (h->magic != QNEX_UAPI_ABI_MAGIC || h->struct_size != sizeof(*h) || h->flags != 0) {
        h->status = -EINVAL;
        h->accepted_features = 0;
        h->active_data_path = QNEX_DATA_PATH_NONE;
        return -EINVAL;
    }
    if (h->abi_major != QNEX_UAPI_VERSION_MAJOR) {
        h->status = -EPROTONOSUPPORT;
        h->accepted_features = 0;
        h->active_data_path = QNEX_DATA_PATH_NONE;
        return -EPROTONOSUPPORT;
    }
    h->kernel_features = supported_features & QNEX_FEAT_KNOWN_MASK;
    h->accepted_features = h->requested_features & h->kernel_features;
    h->active_data_path = (h->accepted_features & QNEX_FEAT_QMEM_MAP)
                              ? QNEX_DATA_PATH_KERNEL : QNEX_DATA_PATH_NONE;
    h->status = 0;
    return 0;
}

#endif /* QNEX_SKEL_LOGIC_H */
