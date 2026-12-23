/*
 * SPDX-FileCopyrightText: 2026 Sentyron B.V.
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief
 * Declares the standard C @c memset function.
 */

#include <stddef.h>

/**
 * @brief Fills a block of memory with a constant byte.
 *
 * @details
 * This is a standard C function.
 *
 * @param[out]  s   Pointer to the memory block to fill.
 * @param[in]   c   Byte value to set.
 * @param[in]   n   Number of bytes to set.
 * @return The original pointer @p s.
 */
void *memset(void *s, int c, size_t n);
