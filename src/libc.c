/*
 * SPDX-FileCopyrightText: 2005-2020 Rich Felker, et al.
 * SPDX-FileCopyrightText: 2026 Sentyron B.V.
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief
 * Implements private copies of the standard C functions used by the XMSS library.
 *
 * @details
 * The implementation is based on [MUSL](https://musl.libc.org/).
 *
 * @remarks
 * The compiler is free to detect that these implementations are in fact "as-if" identical
 * to the standard C functions, and may freely replace their implementation with calls
 * to the C runtime library. This can often be prevented using compiler specific
 * flags, such as `-fno-builtin` (GCC/Clang) or `/NOBUILTIN` (MSVC) if needed.
 */

#include "libc.h"


#if LIBC_MEMCMP_REQUIRED

int libc_memcmp(const void *s1, const void *s2, size_t n)
{
    const unsigned char *left = s1;
    const unsigned char *right = s2;
    for (; n; n--) {
        int diff = (int)*left++ - (int)*right++;
        if (diff != 0) {
            return diff;
        }
    }
    return 0;
}

#endif /* LIBC_MEMCMP_REQUIRED */

#if LIBC_MEMCPY_REQUIRED

void *libc_memcpy(void *restrict s1, const void *restrict s2, size_t n)
{
    unsigned char *dst = s1;
    const unsigned char *src = s2;
    for (; n; n--) {
        *dst++ = *src++;
    }
    return s1;
}

#endif /* LIBC_MEMCPY_REQUIRED */

#if LIBC_MEMSET_REQUIRED

void *libc_memset(void *s, int c, size_t n)
{
    unsigned char *dest = s;
    for (; n; n--) {
        *dest++ = (unsigned char)c;
    }
    return s;
}

#endif /* LIBC_MEMSET_REQUIRED */
