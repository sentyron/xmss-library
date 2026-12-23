/*
 * SPDX-FileCopyrightText: 2023-2026 Sentyron B.V. (formerly known as Fox Crypto B.V.)
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief
 * XMSS hash functions using the generic interface.
 */

#pragma once

#ifndef XMSS_GENERIC_XMSS_HASHES_H_INCLUDED
/** @private @brief Include guard. */
#define XMSS_GENERIC_XMSS_HASHES_H_INCLUDED

#include <stddef.h>
#include <stdint.h>

#include "endianness.h"
#include "fault_detection_helpers.h"
#include "generic_digest.h"
#include "xmss_hashes_base.h"

/**
 * @copydoc prototype_F
 * @param[in] init       The initialize function for the digest.
 * @param[in] update     The update function for the digest.
 * @param[in] finalize   The finalize function for the digest.
 *
 * @see prototype_digest
 *
 * @details
 * This is the specialization using the generic interface.
 */
static inline XmssError generic_F(const XmssGenericDigestInit init, const XmssGenericDigestUpdate update,
    const XmssGenericDigestFinalize finalize, XmssNativeValue256 *const native_digest, const Input_F *const input)
{
    volatile XmssError return_value = XMSS_UNINITIALIZED;
    void *context = NULL;
    return_value = init(&context);
    REDUNDANT_RETURN_ERR(return_value);
    uint8_t input_big_endian[96];
    native_to_big_endian(input_big_endian, (const uint32_t *)input, 24);

    return_value = XMSS_UNINITIALIZED;
    size_t bytes_processed = 0;
    return_value = update(context, input_big_endian, 96, &bytes_processed);
    REDUNDANT_RETURN_IF(96 != bytes_processed, XMSS_ERR_FAULT_DETECTED);
    REDUNDANT_RETURN_ERR(return_value);

    return_value = XMSS_UNINITIALIZED;
    return_value = finalize(context, (XmssValue256 *)native_digest);
    REDUNDANT_RETURN_ERR(return_value);

    inplace_big_endian_to_native_256(native_digest);
    return return_value;
}

/**
 * @copydoc prototype_H
 * @param[in] init       The initialize function for the digest.
 * @param[in] update     The update function for the digest.
 * @param[in] finalize   The finalize function for the digest.
 *
 * @see prototype_digest
 *
 * @details
 * This is the specialization using the generic interface.
 */
static inline XmssError generic_H(const XmssGenericDigestInit init, const XmssGenericDigestUpdate update,
    const XmssGenericDigestFinalize finalize, XmssNativeValue256 *const native_digest, const Input_H *const input)
{
    volatile XmssError return_value = XMSS_UNINITIALIZED;
    void *context = NULL;
    return_value = init(&context);
    REDUNDANT_RETURN_ERR(return_value);
    uint8_t input_big_endian[128];
    native_to_big_endian(input_big_endian, (const uint32_t *)input, 32);

    return_value = XMSS_ERR_FAULT_DETECTED;
    size_t bytes_processed = 0;
    return_value = update(context, input_big_endian, 128, &bytes_processed);
    REDUNDANT_RETURN_IF(128 != bytes_processed, XMSS_ERR_FAULT_DETECTED);
    REDUNDANT_RETURN_ERR(return_value);

    return_value = XMSS_ERR_FAULT_DETECTED;
    return_value = finalize(context, (XmssValue256 *)native_digest);
    REDUNDANT_RETURN_ERR(return_value);
    inplace_big_endian_to_native_256(native_digest);

    return return_value;
}

/**
 * @copydoc prototype_H_msg_init
 * @param[in] init       The initialize function for the digest.
 * @param[in] update     The update function for the digest.
 *
 * @see prototype_H_msg_init
 *
 * @details
 * This is the specialization using the generic interface.
 */
static inline XmssError generic_H_msg_init(const XmssGenericDigestInit init, const XmssGenericDigestUpdate update,
    XmssHMsgCtx *const ctx, const Input_H_msg *const input)
{
    volatile XmssError result = XMSS_UNINITIALIZED;
    result = init(&ctx->generic_ctx);
    REDUNDANT_RETURN_ERR(result);

    uint8_t input_big_endian[128];
    native_to_big_endian(input_big_endian, (const uint32_t *)input, 32);

    result = XMSS_ERR_FAULT_DETECTED;
    size_t bytes_processed = 0;
    result = update(ctx->generic_ctx, input_big_endian, 128, &bytes_processed);
    REDUNDANT_RETURN_IF(128 != bytes_processed, XMSS_ERR_FAULT_DETECTED);
    return result;
}

/**
 * @copydoc prototype_H_msg_update
 * @param[in] update     The update function for the digest.
 *
 * @see prototype_H_msg_update
 *
 * @details
 * This is the specialization using the generic interface.
 */
static inline XmssError generic_H_msg_update(const XmssGenericDigestUpdate update, XmssHMsgCtx *const ctx,
    const uint8_t *const part, const size_t part_length, const uint8_t *volatile *const part_verify,
    volatile size_t *const bytes_processed)
{
    volatile XmssError result = XMSS_UNINITIALIZED;
    const uint8_t *volatile const volatile_part = part;
    result = update(ctx->generic_ctx, volatile_part, part_length, bytes_processed);
    REDUNDANT_RETURN_ERR(result);
    if (part_verify != NULL)
    {
        *part_verify = volatile_part;
    }
    return result;
}

/**
 * @copydoc prototype_H_msg_finalize
 * @param[in] finalize   The finalize function for the digest.
 *
 * @see prototype_H_msg_finalize
 *
 * @details
 * This is the specialization using the generic interface.
 */
static inline XmssError generic_H_msg_finalize(const XmssGenericDigestFinalize finalize,
    XmssNativeValue256 *const native_digest, XmssHMsgCtx *const ctx)
{
    volatile XmssError result = XMSS_UNINITIALIZED;
    /* We place the big-endian digest in native_digest, then reorder it in-place. */
    result = finalize(ctx->generic_ctx, (XmssValue256 *)native_digest);
    REDUNDANT_RETURN_ERR(result);
    inplace_big_endian_to_native_256(native_digest);
    return result;
}

/**
 * @copydoc prototype_PRF
 * @param[in] init       The initialize function for the digest.
 * @param[in] update     The update function for the digest.
 * @param[in] finalize   The finalize function for the digest.
 *
 * @see prototype_digest
 *
 * @details
 * This is the specialization using the generic interface.
 */
static inline XmssError generic_PRF(const XmssGenericDigestInit init, const XmssGenericDigestUpdate update,
    const XmssGenericDigestFinalize finalize, XmssNativeValue256 *const native_digest, const Input_PRF *const input)
{
    volatile XmssError result = XMSS_UNINITIALIZED;
    void *context = NULL;
    result = init(&context);
    REDUNDANT_RETURN_ERR(result);

    uint8_t input_big_endian[96];
    native_to_big_endian(input_big_endian, (const uint32_t *)input, 24);

    result = XMSS_ERR_FAULT_DETECTED;
    size_t bytes_processed = 0;
    result = update(context, input_big_endian, 96, &bytes_processed);
    REDUNDANT_RETURN_IF(96 != bytes_processed, XMSS_ERR_FAULT_DETECTED);
    REDUNDANT_RETURN_ERR(result);

    result = XMSS_ERR_FAULT_DETECTED;
    result = finalize(context, (XmssValue256 *)native_digest);
    REDUNDANT_RETURN_ERR(result);

    inplace_big_endian_to_native_256(native_digest);

    return result;
}

#if XMSS_ENABLE_SIGNING

/**
 * @copydoc prototype_PRFkeygen
 * @param[in] init       The initialize function for the digest.
 * @param[in] update     The update function for the digest.
 * @param[in] finalize   The finalize function for the digest.
 *
 * @see prototype_digest
 *
 * @details
 * This is the specialization using the generic interface.
 */
static inline XmssError generic_PRFkeygen(const XmssGenericDigestInit init, const XmssGenericDigestUpdate update,
    const XmssGenericDigestFinalize finalize, XmssNativeValue256 *const native_digest,
    const Input_PRFkeygen *const input)
{
    volatile XmssError result = XMSS_UNINITIALIZED;
    void *context = NULL;
    result = init(&context);
    REDUNDANT_RETURN_ERR(result);

    uint8_t input_big_endian[128];
    native_to_big_endian(input_big_endian, (const uint32_t *)input, 32);

    result = XMSS_ERR_FAULT_DETECTED;
    size_t bytes_processed = 0;
    result = update(context, input_big_endian, 128, &bytes_processed);
    REDUNDANT_RETURN_IF(128 != bytes_processed, XMSS_ERR_FAULT_DETECTED);
    REDUNDANT_RETURN_ERR(result);

    result = XMSS_ERR_FAULT_DETECTED;
    result = finalize(context, (XmssValue256 *)native_digest);
    REDUNDANT_RETURN_ERR(result);

    inplace_big_endian_to_native_256(native_digest);

    return result;
}

/**
 * @copydoc prototype_PRFindex
 * @param[in] init       The initialize function for the digest.
 * @param[in] update     The update function for the digest.
 * @param[in] finalize   The finalize function for the digest.
 *
 * @see prototype_digest
 *
 * @details
 * This is the specialization using the generic interface.
 */
static inline XmssError generic_PRFindex(const XmssGenericDigestInit init, const XmssGenericDigestUpdate update,
    const XmssGenericDigestFinalize finalize, XmssNativeValue256 *const native_digest,
    const Input_PRFindex *const input)
{
    volatile XmssError result = XMSS_UNINITIALIZED;
    void *context = NULL;
    result = init(&context);
    REDUNDANT_RETURN_ERR(result);

    uint8_t input_big_endian[128];
    native_to_big_endian(input_big_endian, (const uint32_t *)input, 32);

    result = XMSS_ERR_FAULT_DETECTED;
    size_t bytes_processed = 0;
    result = update(context, input_big_endian, 128, &bytes_processed);
    REDUNDANT_RETURN_IF(128 != bytes_processed, XMSS_ERR_FAULT_DETECTED);
    REDUNDANT_RETURN_ERR(result);

    result = XMSS_ERR_FAULT_DETECTED;
    result = finalize(context, (XmssValue256 *)native_digest);
    REDUNDANT_RETURN_ERR(result);

    inplace_big_endian_to_native_256(native_digest);

    return result;
}

/**
 * @copydoc prototype_digest
 * @param[in] init       The initialize function for the digest.
 * @param[in] update     The update function for the digest.
 * @param[in] finalize   The finalize function for the digest.
 *
 * @see prototype_digest
 *
 * @details
 * This is the specialization using the generic interface.
 */
static inline XmssError generic_digest(const XmssGenericDigestInit init, const XmssGenericDigestUpdate update,
    const XmssGenericDigestFinalize finalize, XmssValue256 *const digest, const uint8_t *const message,
    const size_t message_length)
{
    volatile XmssError result = XMSS_UNINITIALIZED;
    void *context = NULL;
    result = init(&context);
    REDUNDANT_RETURN_ERR(result);

    result = XMSS_ERR_FAULT_DETECTED;
    size_t bytes_processed = 0;
    result = update(context, message, message_length, &bytes_processed);
    REDUNDANT_RETURN_IF(message_length != bytes_processed, XMSS_ERR_FAULT_DETECTED);
    REDUNDANT_RETURN_ERR(result);

    result = XMSS_ERR_FAULT_DETECTED;
    result = finalize(context, digest);
    return result;
}

/**
 * @copydoc prototype_native_digest
 * @param[in] init       The initialize function for the digest.
 * @param[in] update     The update function for the digest.
 * @param[in] finalize   The finalize function for the digest.
 *
 * @see prototype_native_digest
 *
 * @details
 * This is the specialization using the generic interface.
 */
static inline XmssError generic_native_digest(const XmssGenericDigestInit init, const XmssGenericDigestUpdate update,
    const XmssGenericDigestFinalize finalize, XmssNativeValue256 *const native_digest, const uint32_t *words,
    size_t word_count)
{
    volatile XmssError result = XMSS_UNINITIALIZED;
    void *context = NULL;
    result = init(&context);
    REDUNDANT_RETURN_ERR(result);
    /* Optimized for SHA-256 block size, but also works for SHAKE256/256. */
    uint8_t block[64];
    /* full blocks */
    while (word_count >= 16) {
        native_to_big_endian(block, words, 16);

        result = XMSS_ERR_FAULT_DETECTED;
        size_t bytes_processed = 0;
        result = update(context, block, 64, &bytes_processed);
        REDUNDANT_RETURN_IF(64 != bytes_processed, XMSS_ERR_FAULT_DETECTED);
        REDUNDANT_RETURN_ERR(result);

        word_count -= 16;
        words += 16;
    }
    /* remainder */
    native_to_big_endian(block, words, word_count);

    result = XMSS_ERR_FAULT_DETECTED;
    size_t bytes_processed = 0;
    result = update(context, block, word_count * 4, &bytes_processed);
    REDUNDANT_RETURN_IF(word_count * 4 != bytes_processed, XMSS_ERR_FAULT_DETECTED);
    REDUNDANT_RETURN_ERR(result);

    result = XMSS_ERR_FAULT_DETECTED;
    result = finalize(context, (XmssValue256 *)native_digest);
    REDUNDANT_RETURN_ERR(result);

    inplace_big_endian_to_native_256(native_digest);

    return result;
}

#endif /* XMSS_ENABLE_SIGNING */

#endif /* !XMSS_GENERIC_XMSS_HASHES_H_INCLUDED */
