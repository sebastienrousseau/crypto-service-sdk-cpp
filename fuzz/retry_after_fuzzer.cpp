// SPDX-License-Identifier: Apache-2.0 OR MIT
// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
//
// libFuzzer target: any bytes as a Retry-After header value, parsed as
// delta-seconds (with an optional fraction) or an IMF-fixdate against a
// fixed clock. Parsing must return nullopt or a non-negative delay
// without throwing or overflowing.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string_view>

#include "retry.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const auto now = std::chrono::system_clock::from_time_t(784111777);
  const std::string_view value(reinterpret_cast<const char*>(data), size);
  const auto delay = crypto_service::detail::retry_after(value, now);
  if (delay && delay->count() < 0) {
    std::abort();
  }
  return 0;
}
