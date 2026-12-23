# SPDX-FileCopyrightText: 2023-2026 Sentyron B.V. (formerly known as Fox Crypto B.V.)
# SPDX-License-Identifier: MIT

# Compiler configuration for the XMSS library. This is located in a separate cmake file to allow the 'public' repository
# to include these at a very early stage.

include(CheckCompilerFlag)
include(CheckLinkerFlag)

if (NOT CMAKE_BUILD_TYPE)
    # This is initialized by project() based on the environment and/or command line options.
    # For some toolkits, the default is an empty string, in which case we default to a release build.
   set(CMAKE_BUILD_TYPE "Release")
endif()

# This changes the compiler mode: C99, as strict as possible.
# Requirement XMSS-LIB-ENV-0010
option(XMSS_C99_COMPATIBLE "Add compiler options to enforce compiling against strict C99." ON)
if(XMSS_C99_COMPATIBLE)
    set(CMAKE_C_STANDARD 99)
else()
    set(CMAKE_C_STANDARD 11)
endif()
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(NOT MSVC)
    # NOTE: These are compiler specific! These are for gcc/clang.

    # Requirement XMSS-LIB-ENV-0030
    add_compile_options(-Wall -Wextra -Wpedantic -Werror -Wmissing-prototypes)

    # Be extra strict (all pedantic diagnostics are errors), not a requirement.
    add_compile_options(-pedantic-errors)
    # Be extra strict (all conversions that could be out-of-range must be explicit casts), not a requirement.
    add_compile_options(-Wconversion)

    # Security features of the compiler.
    # Stack overflow detection (if available)
    check_compiler_flag(C -fstack-protector-strong HAS_STACK_PROTECTOR)
    if(HAS_STACK_PROTECTOR)
        add_compile_options(-fstack-protector-strong)
    endif()
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64|i[3-6]86|x86)")
        # Control Flow Guard (CFG) on Intel/AMD (if available)
        check_compiler_flag(C -fcf-protection=full HAS_CF_PROTECTION)
        if(HAS_CF_PROTECTION)
            add_compile_options(-fcf-protection=full)
        endif()
    endif()
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(arm|ARM|aarch64|AARCH64)")
        # Control Flow Guard (CFG) on ARM (if available)
        check_compiler_flag(C -mbranch-protection=standard HAS_BRANCH_PROTECTION)
        if(HAS_BRANCH_PROTECTION)
            add_compile_options(-mbranch-protection=standard)
        endif()
    endif()

    # Security features of the linker.
    if(CMAKE_SYSTEM_NAME MATCHES "Linux|FreeBSD|OpenBSD|NetBSD")
        add_link_options(
            -Wl,-z,relro,-z,now # Full Relocation Read-Only (RELRO)
            -Wl,-z,noexecstack  # Data Execution Prevention (DEP)
        )
        # Prevent internal calls to exported functions from being overridden by LD_PRELOAD.
        add_link_options(
            "$<$<STREQUAL:$<TARGET_PROPERTY:TYPE>,SHARED_LIBRARY>:-Wl,-Bsymbolic-functions>"
        )
        # Prevent creating shared libraries with undefined symbols.
        add_link_options(
            "$<$<STREQUAL:$<TARGET_PROPERTY:TYPE>,SHARED_LIBRARY>:-Wl,--no-undefined>"
        )
    endif()
else()
    # NOTE: Microsoft Visual C++ (MSVC) does not support C99.
    # Support for MSVC is not a requirement.
    if(XMSS_C99_COMPATIBLE)
        message(WARNING "MSVC does not support C99. Build with XMSS_C99_COMPATIBLE=OFF to suppress this warning.")
        set(XMSS_C99_COMPATIBLE OFF)
    endif()
    # Disable warnings about deprecation of C99 functions for which C11 provides an alternative.
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS)
    # MSVC's recommended warning level for new projects.
    # NOTE: /Wall would even "warn" informational messages, so it cannot be used in combination with /WX.
    add_compile_options(/W4 /WX)
    # MSVC thinks that incomplete array types as last member of a struct are non-standard (but they really are C99).
    add_compile_options(/wd4200)

    # Security features of the compiler.
    # NOTE: No /sdl, for performance reasons.
    # NOTE: No other /Qspectre variants, for performance reasons.
    check_compiler_flag(C "/WX;/GS" HAS_GS)
    if(HAS_GS)
        # Guard Stack
        add_compile_options(/GS)
    endif()
    check_compiler_flag(C "/WX;/guard:cf" HAS_GUARD_CF)
    if(HAS_GUARD_CF)
        # Guard Control Flow (non-debug only)
        add_compile_options($<$<NOT:$<CONFIG:Debug>>:/guard:cf>)
        add_link_options($<$<NOT:$<CONFIG:Debug>>:/GUARD:CF>)
    endif()
    check_compiler_flag(C "/WX;/Qspectre" HAS_Q_SPECTRE)
    if(HAS_Q_SPECTRE)
        # Spectre variant 1 mitigation (non-debug only)
        add_compile_options($<$<NOT:$<CONFIG:Debug>>:/Qspectre>)
    endif()

    # Security features of the linker.
    check_linker_flag(C "/WX;/DYNAMICBASE" HAS_DYNAMICBASE)
    if(HAS_DYNAMICBASE)
        # Address Space Layout Randomization (ASLR)
        add_link_options(/DYNAMICBASE)
    endif()
    check_linker_flag(C "/WX;/NXCOMPAT" HAS_NXCOMPAT)
    if(HAS_NXCOMPAT)
        # Data Execution Prevention (DEP)
        add_link_options(/NXCOMPAT)
    endif()

    if(CMAKE_SIZEOF_VOID_P EQUAL 8)
        # 64-bit only.
        check_compiler_flag(C "/WX;/guard:ehcont" HAS_GUARD_EHCONT)
        if (HAS_GUARD_EHCONT)
            # Exception Handling Continuation Guard
            add_compile_options($<$<NOT:$<CONFIG:Debug>>:/guard:ehcont>)
            add_link_options($<$<NOT:$<CONFIG:Debug>>:/GUARD:EHCONT>)
        endif()
        check_linker_flag(C "/WX;/HIGHENTROPYVA" HAS_HIGHENTROPYVA)
        if(HAS_HIGHENTROPYVA)
            # 64-bit high-entropy ASLR
            add_link_options(/HIGHENTROPYVA)
        endif()
        if(CMAKE_C_COMPILER_ARCHITECTURE_ID MATCHES "x64")
            # Intel/AMD only
            check_linker_flag(C "/WX;/CETCOMPAT" HAS_CETCOMPAT)
            if(HAS_CETCOMPAT)
                # Intel CET Hardware-enforced Stack Protection
                add_link_options(/CETCOMPAT)
            endif()
        endif()
    else()
        # 32-bit only.
        if(CMAKE_C_COMPILER_ARCHITECTURE_ID STREQUAL "X86")
            # Intel/AMD only
            check_linker_flag(C "/WX;/SAFESEH" HAS_SAFESEH)
            if(HAS_SAFESEH)
                # Safe Structured Exception Handling
                add_link_options(/SAFESEH)
            endif()
        endif()
    endif()
endif()
