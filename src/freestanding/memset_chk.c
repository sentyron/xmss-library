/*
 * SPDX-FileCopyrightText: 2026 Sentyron B.V.
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief
 * Implements the @c __memset_chk compiler helper function for freestanding builds.
 */

#include "memset_chk.h"

#include "memset.h"


void *__memset_chk(void *dest, int c, size_t len, size_t destlen)
{
    if (len > destlen) {
        __builtin_trap();
    }
    return memset(dest, c, len);
}
