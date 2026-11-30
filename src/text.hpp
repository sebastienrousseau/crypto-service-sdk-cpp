// SPDX-License-Identifier: Apache-2.0 OR MIT
// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
//
// Internal: ASCII case-insensitive comparison for HTTP field names.

#ifndef CRYPTO_SERVICE_SRC_TEXT_HPP
#define CRYPTO_SERVICE_SRC_TEXT_HPP

#include <algorithm>
#include <cctype>
#include <string_view>

namespace crypto_service::detail {

/// Whether `a` and `b` match ignoring ASCII letter case.
inline bool iequals(std::string_view a, std::string_view b) {
  return std::equal(a.begin(), a.end(), b.begin(), b.end(), [](char x, char y) {
    return std::tolower(static_cast<unsigned char>(x)) ==
           std::tolower(static_cast<unsigned char>(y));
  });
}

}  // namespace crypto_service::detail

#endif  // CRYPTO_SERVICE_SRC_TEXT_HPP
