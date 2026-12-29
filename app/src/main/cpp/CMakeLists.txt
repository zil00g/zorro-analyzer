# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 zil00g <zil00g@protonmail.com>
# libyara con lo justo para Zorro Analyzer y el puente con Kotlin
cmake_minimum_required(VERSION 3.22)
project(zorronativo C)

set(Y ${CMAKE_CURRENT_SOURCE_DIR}/yara/libyara)

add_library(zorronativo SHARED
    puente.c
    ${Y}/ahocorasick.c ${Y}/arena.c ${Y}/atoms.c ${Y}/base64.c ${Y}/bitmask.c ${Y}/compiler.c
    ${Y}/endian.c ${Y}/exec.c ${Y}/exefiles.c ${Y}/filemap.c ${Y}/hash.c ${Y}/grammar.c
    ${Y}/hex_grammar.c ${Y}/hex_lexer.c ${Y}/lexer.c ${Y}/libyara.c ${Y}/mem.c ${Y}/modules.c
    ${Y}/notebook.c ${Y}/object.c ${Y}/parser.c ${Y}/proc.c ${Y}/proc/none.c ${Y}/re.c
    ${Y}/re_grammar.c ${Y}/re_lexer.c ${Y}/rules.c ${Y}/scan.c ${Y}/scanner.c ${Y}/simple_str.c
    ${Y}/sizedstr.c ${Y}/stack.c ${Y}/stopwatch.c ${Y}/strutils.c ${Y}/stream.c ${Y}/threading.c
    ${Y}/modules/math/math.c ${Y}/modules/time/time.c ${Y}/modules/string/string.c
    ${Y}/modules/dex/dex.c
)

target_include_directories(zorronativo PRIVATE ${Y} ${Y}/include)
target_compile_definitions(zorronativo PRIVATE DEX_MODULE USE_NO_PROC NDEBUG=1 _GNU_SOURCE HAVE_STDBOOL_H)
target_compile_options(zorronativo PRIVATE -O2 -fvisibility=hidden -Wno-unused-function -Wno-deprecated-non-prototype)
target_link_libraries(zorronativo PRIVATE log m)
# Páginas de 16 KB: lo exige Android 15 en los teléfonos nuevos
target_link_options(zorronativo PRIVATE "-Wl,-z,max-page-size=16384")
# Solo salen las funciones que usa Kotlin
target_link_options(zorronativo PRIVATE "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/exporta.map")
set_property(TARGET zorronativo APPEND PROPERTY LINK_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/exporta.map)
