/*
 * SPDX-FileCopyrightText: 2026 Sentyron B.V.
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief
 * Declares the standard C @c memcpy function.
 */

#include <stddef.h>

/**
 * @brief Copies memory from one block of memory to another block of memory.
 *
 * @details
 * This is a standard C function.
 *
 * @remarks
 * The source and destination blocks must not overlap.
 *
 * @param[out]  s1  Pointer to the destination memory block.
 * @param[in]   s2  Pointer to the source memory block.
 * @param[in]   n   Number of bytes to copy.
 * @return The original destination pointer @p s1.
 */
void *memcpy(void *restrict s1, const void *restrict s2, size_t n);
