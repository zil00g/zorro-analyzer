# SPDX-License-Identifier: LGPL-3.0-or-later
# spake2 de MuntashirAkon/spake2-java, la parte nativa del emparejamiento por código de seis cifras
cmake_minimum_required(VERSION 3.22)
project(spake2 C CXX)
set(CMAKE_CXX_STANDARD 17)

add_library(spake2 SHARED spake2-c/sha512.c spake2-c/spake2.c spake2_jni.cpp)
target_include_directories(spake2 PRIVATE spake2-c/include spake2-c)
target_compile_options(spake2 PRIVATE -O2 -fvisibility=hidden -fvisibility-inlines-hidden
    -fdata-sections -ffunction-sections -fno-exceptions -fno-rtti -fno-threadsafe-statics -Werror=format)
target_link_options(spake2 PRIVATE "-Wl,--gc-sections" "-Wl,-z,max-page-size=16384")
