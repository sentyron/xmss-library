/*
 * SPDX-FileCopyrightText: 2026 Sentyron B.V.
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief
 * Declares private copies of the standard C functions used by the XMSS library.
 *
 * @details
 * The standard C functions have been prefixed with @c libc_, but their
 * signatures are identical to the original standard C functions.
 *
 * The source of the XMSS library is free from direct calls to standard C functions.
 * Instead, the XMSS library calls these functions with a @c lib_c prefix.
 */

#pragma once

#ifndef XMSS_LIBC_H_INCLUDED
/** @private @brief Include guard. */
#define XMSS_LIBC_H_INCLUDED

#include "config.h"

#include "libxmss.h"

#include <stddef.h>


/**
 * @brief
 * Set to 1 if the current configuration of the XMSS library requires the @c memcmp function, set to 0 otherwise.
 */
#if XMSS_ENABLE_SIGNING
#   define LIBC_MEMCMP_REQUIRED 1
#else
#   define LIBC_MEMCMP_REQUIRED 0
#endif

/**
 * @brief
 * Set to 1 if the current configuration of the XMSS library requires the @c memcpy function, set to 0 otherwise.
 */
#if XMSS_ENABLE_SIGNING || (XMSS_ENABLE_SHA256 && !XMSS_ENABLE_SHA256_GENERIC)
#   define LIBC_MEMCPY_REQUIRED 1
#else
#   define LIBC_MEMCPY_REQUIRED 0
#endif

/**
 * @brief
 * Set to 1 if the current configuration of the XMSS library requires the @c memcmp function, set to 0 otherwise.
 */
#define LIBC_MEMSET_REQUIRED 1


#if LIBC_MEMCMP_REQUIRED

/**
 * @brief Compares two blocks of memory byte for byte.
 *
 * @details
 * Functions identically to standard C @c memcmp.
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
LIBXMSS_STATIC
int libc_memcmp(const void *s1, const void *s2, size_t n);

#endif /* LIBC_MEMCMP_REQUIRED */

#if LIBC_MEMCPY_REQUIRED

/**
 * @brief Copies memory from one block of memory to another block of memory.
 *
 * @details
 * Functions identically to standard C @c memcpy.
 *
 * @remarks
 * The source and destination blocks must not overlap.
 *
 * @param[out]  s1  Pointer to the destination memory block.
 * @param[in]   s2  Pointer to the source memory block.
 * @param[in]   n   Number of bytes to copy.
 * @return The original destination pointer @p s1.
 */
LIBXMSS_STATIC
void *libc_memcpy(void *restrict s1, const void *restrict s2, size_t n);

#endif /* LIBC_MEMCPY_REQUIRED */

#if LIBC_MEMSET_REQUIRED

/**
 * @brief Fills a block of memory with a constant byte.
 *
 * @details
 * Functions identically to standard C @c memset.
 *
 * @param[out]  s   Pointer to the memory block to fill.
 * @param[in]   c   Byte value to set.
 * @param[in]   n   Number of bytes to set.
 * @return The original pointer @p s.
 */
LIBXMSS_STATIC
void *libc_memset(void *s, int c, size_t n);

#endif /* LIBC_MEMSET_REQUIRED */

#endif /* !XMSS_LIBC_H_INCLUDED */
