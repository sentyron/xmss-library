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
 * Implements the standard C @c memmove function.
 *
 * @details
 * The implementation is based on [MUSL](https://musl.libc.org/).
 */

#include "memmove.h"


void *memmove(void *s1, const void *s2, size_t n)
{
    if (s1 == s2) {
        return s1;
    }

    unsigned char *dst = s1;
    const unsigned char *src = s2;

    if (dst < src) {
        for (; n; n--) {
            *dst++ = *src++;
        }
    } else {
        while (n) {
            n--;
            dst[n] = src[n];
        }
    }
    return s1;
}
