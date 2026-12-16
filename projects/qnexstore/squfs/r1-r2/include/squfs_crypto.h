// SPDX-License-Identifier: GPL-3.0
#pragma once
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>

namespace squfs {

void crypto_init();
void streebog256(const void* data, size_t len, uint8_t out[32]);
void streebog512(const void* data, size_t len, uint8_t out[64]);
std::string hex_encode(const uint8_t* data, size_t len);
uint32_t crc32c(const void* data, size_t len);
uint8_t secded32_encode(const uint8_t* data, size_t len);
bool secded32_check(const uint8_t* data, size_t len, uint8_t code);

} // namespace squfs
