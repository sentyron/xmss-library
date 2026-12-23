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
 * Implements the standard C @c memset function.
 *
 * @details
 * The implementation is based on [MUSL](https://musl.libc.org/).
 */

#include "memset.h"


void *memset(void *s, int c, size_t n)
{
    unsigned char *dest = s;
    for (; n; n--) {
        *dest++ = (unsigned char)c;
    }
    return s;
}
