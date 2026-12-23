/*
 * SPDX-FileCopyrightText: 2026 Sentyron B.V.
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief
 * Declares the @c __memset_chk compiler helper function for freestanding builds.
 */

#include <stddef.h>

 /**
 * @brief Fills a block of memory with a constant byte after checking for buffer overflow.
 *
 * @details
 * Functions identically to @c memset, except that it verifies @p len does not
 * exceed the destination buffer size @p destlen before writing. If @p len > @p destlen,
 * execution aborts immediately rather than overflowing the buffer.
 *
 * @remarks
 * Modern GCC and Clang emit calls to @c __memset_chk instead of @c memset when @c _FORTIFY_SOURCE is defined > 0.
 *
 * @param[out]  dest    Pointer to the memory block to fill.
 * @param[in]   c       Byte value to set.
 * @param[in]   len     Number of bytes to set.
 * @param[in]   destlen Known size of the destination buffer @p dest in bytes.
 * @return The original pointer @p dest.
 */
void *__memset_chk(void *dest, int c, size_t len, size_t destlen);
