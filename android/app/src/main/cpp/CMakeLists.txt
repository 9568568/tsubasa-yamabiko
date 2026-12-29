# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
cmake_minimum_required(VERSION 3.18.1)
project(tsubasa_gf C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(CTSUBASA_GF_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../packages/TsubasaCore/Sources/CTsubasaGF")

add_library(tsubasa_gf SHARED
    tsubasa_gf_jni.c
    "${CTSUBASA_GF_DIR}/gf256_neon.c"
)

target_include_directories(tsubasa_gf PRIVATE
    "${CTSUBASA_GF_DIR}/include"
)

# Baseline ARMv8-A NEON (vmull_p8 + vqtbl1q_u8 + veorq_u8) on arm64-v8a:
# NEVER pass -march=+sha3 so 100% of arm64-v8a Android devices run with zero SIGILL risk.
target_compile_options(tsubasa_gf PRIVATE
    -O3
    -fvisibility=hidden
    -Wall
    -Wextra
)

if(ANDROID)
    # Android 15 (API 35) 16 KB ELF page-size alignment compliance.
    target_link_options(tsubasa_gf PRIVATE "-Wl,-z,max-page-size=16384")
else()
    find_package(Threads REQUIRED)
    target_link_libraries(tsubasa_gf PRIVATE Threads::Threads)
endif()
