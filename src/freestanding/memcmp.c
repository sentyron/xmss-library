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
 * Implements the standard C @c memcmp function.
 *
 * @details
 * The implementation is based on [MUSL](https://musl.libc.org/).
 */

#include "memcmp.h"


int memcmp(const void *s1, const void *s2, size_t n)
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
