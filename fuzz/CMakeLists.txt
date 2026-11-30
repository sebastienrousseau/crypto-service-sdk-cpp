# SPDX-License-Identifier: Apache-2.0 OR MIT
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
#
# Fuzz targets for success-response decoding, problem parsing and Retry-After,
# built only with CRYPTO_SERVICE_SDK_BUILD_FUZZERS=ON. The libfuzzer engine needs clang's
# -fsanitize=fuzzer and instruments the SDK for coverage; the standalone
# engine links a replay main instead, for compilers without libFuzzer.
# Add sanitizers through CMAKE_CXX_FLAGS and CMAKE_EXE_LINKER_FLAGS.

set(CRYPTO_SERVICE_SDK_FUZZ_ENGINE "libfuzzer"
    CACHE STRING "libfuzzer (clang -fsanitize=fuzzer) or standalone (replays files)")
set_property(CACHE CRYPTO_SERVICE_SDK_FUZZ_ENGINE PROPERTY STRINGS libfuzzer standalone)

if(CRYPTO_SERVICE_SDK_FUZZ_ENGINE STREQUAL "libfuzzer")
  target_compile_options(crypto_service_sdk PRIVATE -fsanitize=fuzzer-no-link)
elseif(NOT CRYPTO_SERVICE_SDK_FUZZ_ENGINE STREQUAL "standalone")
  message(FATAL_ERROR "CRYPTO_SERVICE_SDK_FUZZ_ENGINE must be libfuzzer or standalone")
endif()

foreach(name response error retry_after)
  set(target crypto_service_fuzz_${name})
  add_executable(${target} ${name}_fuzzer.cpp)
  target_link_libraries(${target} PRIVATE crypto_service::sdk)
  target_include_directories(${target} PRIVATE ${PROJECT_SOURCE_DIR}/src)
  crypto_service_sdk_warnings(${target})
  if(CRYPTO_SERVICE_SDK_FUZZ_ENGINE STREQUAL "libfuzzer")
    target_compile_options(${target} PRIVATE -fsanitize=fuzzer)
    target_link_options(${target} PRIVATE -fsanitize=fuzzer)
    set(replay ${target} -runs=0 ${CMAKE_CURRENT_SOURCE_DIR}/corpus/${name})
  else()
    target_sources(${target} PRIVATE standalone_main.cpp)
    set(replay ${CMAKE_COMMAND} -DFUZZER=$<TARGET_FILE:${target}>
               -DCORPUS=${CMAKE_CURRENT_SOURCE_DIR}/corpus/${name}
               -P ${CMAKE_CURRENT_SOURCE_DIR}/replay.cmake)
  endif()
  # The seed corpus doubles as a regression test under ctest.
  if(CRYPTO_SERVICE_SDK_BUILD_TESTS)
    add_test(NAME Fuzz.${name}.SeedCorpus COMMAND ${replay})
  endif()
endforeach()
