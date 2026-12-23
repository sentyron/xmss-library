/*
 * SPDX-FileCopyrightText: 2023-2026 Sentyron B.V. (formerly known as Fox Crypto B.V.)
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief Prototypes for the SHAKE256/256 hash function override using the generic interface.
 * @see generic_digest.h
 *
 * @details
 * Include this file in your override implementation for SHAKE256/256 using the generic digest interface.
 *
 * Compile the library with CMake as follows:
 * ```
 * cmake -DXMSS_SHAKE256_256=OverrideGeneric
 * ```
 */

#pragma once

#ifndef XMSS_OVERRIDE_SHAKE256_256_GENERIC_H_INCLUDED
/** @private @brief Include guard. */
#define XMSS_OVERRIDE_SHAKE256_256_GENERIC_H_INCLUDED

#include <stddef.h>
#include <stdint.h>

#include "types.h"


/**
 * @copydoc XmssGenericDigestInit
 * @see XmssGenericDigestInit
 * @details
 * This is the specialization for the SHAKE256/256 algorithm.
 */
XmssError xmss_shake256_256_init(void **context);

/**
 * @copydoc XmssGenericDigestUpdate
 * @see XmssGenericDigestUpdate
 * @details
 * This is the specialization for the SHAKE256/256 algorithm.
 */
XmssError xmss_shake256_256_update(void *context, const uint8_t *data, size_t data_length,
    volatile size_t *bytes_processed);

/**
 * @copydoc XmssGenericDigestFinalize
 * @see XmssGenericDigestFinalize
 * @details
 * This is the specialization for the SHAKE256/256 algorithm.
 */
XmssError xmss_shake256_256_finalize(void *context, XmssValue256 *digest);

#endif /* !XMSS_OVERRIDE_SHAKE256_256_GENERIC_H_INCLUDED */
