// SPDX-License-Identifier: GPL-3.0
// SQUFS ЭТАП 6 (stage6): descriptor ring for the bio path. The template
// machinery lives in the header (squfs_spsc.h); this translation unit pins
// the concrete BioDring instantiation used by the bench and the tests.
#include "squfs_spsc.h"

namespace squfs {

bool BioDring::submit(const BioDesc& d) { return ring_.try_push(d); }
size_t BioDring::submit_batch(const BioDesc* d, size_t n) { return ring_.push_some(d, n); }
bool BioDring::fetch(BioDesc& d) { return ring_.try_pop(d); }
size_t BioDring::fetch_batch(BioDesc* d, size_t n) { return ring_.pop_some(d, n); }
size_t BioDring::available() const { return ring_.available(); }
size_t BioDring::free_slots() const { return ring_.free_slots(); }
bool BioDring::empty() const { return ring_.empty(); }
bool BioDring::full() const { return ring_.full(); }

template class SpscRing<BioDesc, BioDring::kCapacity>;

} // namespace squfs
