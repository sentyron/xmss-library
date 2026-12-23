/*
 * SPDX-FileCopyrightText: 2026 Sentyron B.V.
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief
 * Declares the standard C @c memcmp function.
 */

#include <stddef.h>

/**
 * @brief Compares two blocks of memory byte for byte.
 *
 * @details
 * This is a standard C function.
 *
 * @remarks
 * This function is *not* constant time.
 *
 * @param[out]  s1  Pointer to the first memory block.
 * @param[in]   s2  Pointer to the second memory block.
 * @param[in]   n   Number of bytes to compare.
 * @retval <0   Block 1 is less than block 2.
 * @retval 0	Block 1 is identical to block 2.
 * @retval >0	Block 1 is greater than block 2.
 */
int memcmp(const void *s1, const void *s2, size_t n);
