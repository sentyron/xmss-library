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
 * Implements the standard C @c memcpy function.
 *
 * @details
 * The implementation is based on [MUSL](https://musl.libc.org/).
 */

#include "memcpy.h"


void *memcpy(void *restrict s1, const void *restrict s2, size_t n)
{
    unsigned char *dst = s1;
    const unsigned char *src = s2;
    for (; n; n--) {
        *dst++ = *src++;
    }
    return s1;
}
