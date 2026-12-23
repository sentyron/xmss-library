# SPDX-FileCopyrightText: 2026 Sentyron B.V.
# SPDX-License-Identifier: MIT

add_library(freestanding STATIC
    abort.c abort.h
    memcmp.c memcmp.h
    memcpy.c memcpy.h
    memmove.c memmove.h
    memset.c memset.h
    memset_chk.c memset_chk.h
    noreturn.h
    stack_chk_fail.c stack_chk_fail.h
    stack_chk_fail_local.c stack_chk_fail_local.h
    stack_chk_guard.c stack_chk_guard.h
    undefined_symbol_canary.c undefined_symbol_canary.h
)
target_link_libraries(freestanding
    PRIVATE xmss_headers
)

# Prevent our libc / stack protector from being exported symbols.
set_target_properties(freestanding PROPERTIES
    C_VISIBILITY_PRESET hidden
)
# Prevent the compiler from recognizing (for example) our `memcpy` implementation and replacing it with
# a call to `memcpy`, i.e., prevent infinite recursion.
target_compile_options(freestanding PRIVATE -fno-builtin)
# All our consumers should *not* link to the standard library.
target_link_options(freestanding INTERFACE -nostdlib)
# All our consumers should link to the compiler helpers.
target_link_libraries(freestanding INTERFACE gcc)
