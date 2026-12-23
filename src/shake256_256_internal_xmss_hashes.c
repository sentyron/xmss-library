/*
 * SPDX-FileCopyrightText: 2023-2026 Sentyron B.V. (formerly known as Fox Crypto B.V.)
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief
 * XMSS hash functions for SHAKE256/256 using the internal interface.
 */

#include "config.h"

#if !XMSS_ENABLE_SHAKE256_256
#   error "SHAKE256/256 is disabled, so SHAKE256/256 related source files must not be compiled."
#endif
#if XMSS_ENABLE_SHAKE256_256_GENERIC
#   error "SHAKE256/256 uses generic interface, so SHAKE256/256 related internal source files must not be compiled."
#endif

#include <stdint.h>

#include "shake256_256_internal_xmss_hashes.h"

#include "libc.h"
#include "override_shake256_256_internal.h"
#include "utils.h"

/**
 * @brief
 * The width in bits of a $\\Keccak$-$p$ permutation.
 *
 * @details
 * See: NIST FIPS 202, Table 1.
 */
#define b (1600)

/**
 * @brief
 * The capacity in bits of the sponge function for SHAKE256.
 *
 * @details
 * See: NIST FIPS 202, Section 6.2.
 */
#define c (512)

/**
 * @brief
 * The rate in bits of a sponge function.
 *
 * @details
 * See: NIST FIPS 202, Section 5.2.
 */
#define r (b - c)

/** @brief Block size of SHAKE256-256. */
#define SHAKE256_256_BLOCK_SIZE (r / 8)

/** @private */
XMSS_STATIC_ASSERT(b / 8 == KECCAK_STATE_ARRAY_SIZE, "Incorrect Keccak state array size.");

/**
 * @brief
 * Padding start byte for SHA-3 XOF.
 *
 * @details
 * See NIST FIPS 202, Section B.2.
 */
static const uint8_t pad_xof = 0x1f;

/**
 * @brief
 * Padding end byte for SHA-3.
 *
 * @details
 * See NIST FIPS 202, Section B.2.
 */
static const uint8_t pad_end = 0x80;

/**
 * @brief
 * Completes the sponge function by absorbing the final message and padding.
 *
 * @details
 * Input validation is omitted for performance reasons.
 *
 * @param[in,out] A   The state matrix.
 * @param[in]   offset   The offset (in the range [0,135]) where to start absorbing the message.
 * @param[in]   message   Input message; may be NULL if and only if message_length is 0.
 * @param[in]   message_length   Input message length in bytes.
 *
 * @retval #XMSS_OKAY               Success.
 * @retval #XMSS_ERR_FAULT_DETECTED A bit error was detected.
 *                                  (Note that bit errors can also cause different errors or segfaults.)
 */
static XmssError shake256_256_process_message_final(uint64_t *const A, uint_fast8_t offset, const uint8_t *message,
    size_t message_length)
{
    volatile XmssError result = XMSS_UNINITIALIZED;
    /*
        No double-checks on result in this function because if the return value of one of the inner SHAKE functions is
        not XMSS_OKAY, there was already a fault.
    */

    /* NIST FIPS 202, Section 4, Step 2 & 4 & 6 and Section 3.1.2 */
    if (offset > 0 && offset + message_length >= r / 8) {
        result = xmss_sponge_absorb(A, offset, message, r / 8 - offset);
        if (result != XMSS_OKAY) {
            return XMSS_ERR_FAULT_DETECTED;
        }

        result = XMSS_ERR_FAULT_DETECTED;
        result = xmss_keccak_p_1600_24(A);
        if (result != XMSS_OKAY) {
            return XMSS_ERR_FAULT_DETECTED;
        }

        message += SHAKE256_256_BLOCK_SIZE - offset;
        message_length -= SHAKE256_256_BLOCK_SIZE - offset;
        offset = 0;
    }
    for (; message_length >= SHAKE256_256_BLOCK_SIZE;
            message += SHAKE256_256_BLOCK_SIZE , message_length -= SHAKE256_256_BLOCK_SIZE ) {
        result = XMSS_ERR_FAULT_DETECTED;
        result = xmss_sponge_absorb(A, 0, message, SHAKE256_256_BLOCK_SIZE);
        if (result != XMSS_OKAY) {
            return XMSS_ERR_FAULT_DETECTED;
        }

        result = XMSS_ERR_FAULT_DETECTED;
        result = xmss_keccak_p_1600_24(A);
        if (result != XMSS_OKAY) {
            return XMSS_ERR_FAULT_DETECTED;
        }
    }

    /* NIST FIPS 202, Section 4, Step 1 & 3 & 6 */
    if (message_length > 0)
    {
        result = XMSS_ERR_FAULT_DETECTED;
        result = xmss_sponge_absorb(A, offset, message, (uint_fast8_t)message_length);
        if (result != XMSS_OKAY) {
            return XMSS_ERR_FAULT_DETECTED;
        }
    }
    result = XMSS_ERR_FAULT_DETECTED;
    result = xmss_sponge_absorb(A, offset + (uint_fast8_t)message_length, &pad_xof, sizeof(pad_xof));
    if (result != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    result = XMSS_ERR_FAULT_DETECTED;
    result = xmss_sponge_absorb(A, SHAKE256_256_BLOCK_SIZE - sizeof(pad_end), &pad_end, sizeof(pad_end));
    if (result != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    result = XMSS_ERR_FAULT_DETECTED;
    result = xmss_keccak_p_1600_24(A);

    return result;
}

XmssError shake256_256_F(XmssNativeValue256 *const native_digest, const Input_F *const input)
{
    volatile XmssError return_value = XMSS_ERR_FAULT_DETECTED;
    /*
        No double-checks on return_value in this function because if the return value of one of the inner SHAKE
        functions is not XMSS_OKAY, there was already a fault.
    */

    uint64_t A[KECCAK_STATE_ARRAY_SIZE / sizeof(uint64_t)] = { 0 };

    return_value = xmss_sponge_absorb_native(A, (const uint32_t *)input, TO_WORDS(INPUT_F_DATA_SIZE));
    if (return_value != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    return_value = XMSS_ERR_FAULT_DETECTED;
    return_value = xmss_sponge_absorb(A, 96, &pad_xof, sizeof(pad_xof));
    if (return_value != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    return_value = XMSS_ERR_FAULT_DETECTED;
    return_value = xmss_sponge_absorb(A, SHAKE256_256_BLOCK_SIZE - sizeof(pad_end), &pad_end, sizeof(pad_end));
    if (return_value != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    return_value = XMSS_ERR_FAULT_DETECTED;
    return_value = xmss_keccak_p_1600_24(A);
    if (return_value != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    return_value = XMSS_ERR_FAULT_DETECTED;
    return_value = xmss_sponge_squeeze_native(native_digest, A);
    return return_value;
}

XmssError shake256_256_H(XmssNativeValue256 *const native_digest, const Input_H *const input)
{
    volatile XmssError return_value = XMSS_UNINITIALIZED;
    /*
        No double-checks on return_value in this function because if the return value of one of the inner SHAKE
        functions is not XMSS_OKAY, there was already a fault.
    */

    uint64_t A[KECCAK_STATE_ARRAY_SIZE / sizeof(uint64_t)] = { 0 };
    return_value = xmss_sponge_absorb_native(A, (const uint32_t *)input, TO_WORDS(INPUT_H_DATA_SIZE));
    if (return_value != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    return_value = XMSS_ERR_FAULT_DETECTED;
    return_value = xmss_sponge_absorb(A, 128, &pad_xof, sizeof(pad_xof));
    if (return_value != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    return_value = XMSS_ERR_FAULT_DETECTED;
    return_value = xmss_sponge_absorb(A, SHAKE256_256_BLOCK_SIZE - sizeof(pad_end), &pad_end, sizeof(pad_end));
    if (return_value != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    return_value = XMSS_ERR_FAULT_DETECTED;
    return_value = xmss_keccak_p_1600_24(A);
    if (return_value != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    return_value = XMSS_ERR_FAULT_DETECTED;
    return_value = xmss_sponge_squeeze_native(native_digest, A);

    return return_value;
}

XmssError shake256_256_H_msg_init(XmssHMsgCtx *const ctx, const Input_H_msg *const input)
{
    libc_memset(ctx->shake256_256_ctx.shake256_256_state_array, 0, sizeof(ctx->shake256_256_ctx.shake256_256_state_array));
    volatile XmssError result = xmss_sponge_absorb_native(ctx->shake256_256_ctx.shake256_256_state_array,
        (const uint32_t *)input, TO_WORDS(sizeof(Input_H_msg)));
    /* No double-checks because if the return value is not XMSS_OKAY, there was already a fault. */
    if (result != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }
    ctx->shake256_256_ctx.offset.value = sizeof(Input_H_msg);
    return result;
}

XmssError shake256_256_H_msg_update(XmssHMsgCtx *const ctx, const uint8_t *const part, size_t part_length,
    const uint8_t *volatile *const part_verify, volatile size_t *bytes_processed)
{
    volatile XmssError result = XMSS_UNINITIALIZED;
    /*
        No double-checks on result in this function because if the return value of one of the inner SHAKE functions is
        not XMSS_OKAY, there was already a fault.
    */

    const uint8_t *volatile const volatile_part = part;
    volatile size_t offset = 0;
    uint_fast8_t remaining_space_in_block = SHAKE256_256_BLOCK_SIZE - ctx->shake256_256_ctx.offset.value;
    if (remaining_space_in_block < SHAKE256_256_BLOCK_SIZE && part_length >= remaining_space_in_block) {
        result = xmss_sponge_absorb(ctx->shake256_256_ctx.shake256_256_state_array, ctx->shake256_256_ctx.offset.value,
            volatile_part + offset, remaining_space_in_block);
        if (result != XMSS_OKAY) {
            return XMSS_ERR_FAULT_DETECTED;
        }
        result = XMSS_ERR_FAULT_DETECTED;

        result = xmss_keccak_p_1600_24(ctx->shake256_256_ctx.shake256_256_state_array);

        // Checking result deferred until after the offset is updated.

        offset += remaining_space_in_block;
        part_length -= remaining_space_in_block;
        ctx->shake256_256_ctx.offset.value = 0;

        if (result != XMSS_OKAY) {
            return XMSS_ERR_FAULT_DETECTED;
        }
        result = XMSS_ERR_FAULT_DETECTED;
    }
    while (part_length >= SHAKE256_256_BLOCK_SIZE) {
        result = xmss_sponge_absorb(ctx->shake256_256_ctx.shake256_256_state_array, 0, volatile_part + offset,
            SHAKE256_256_BLOCK_SIZE);
        if (result != XMSS_OKAY) {
            return XMSS_ERR_FAULT_DETECTED;
        }
        result = XMSS_ERR_FAULT_DETECTED;

        result = xmss_keccak_p_1600_24(ctx->shake256_256_ctx.shake256_256_state_array);

        // Checking result deferred until after the offset is updated.

        offset += SHAKE256_256_BLOCK_SIZE;
        part_length -= SHAKE256_256_BLOCK_SIZE;

        if (result != XMSS_OKAY) {
            return XMSS_ERR_FAULT_DETECTED;
        }
        result = XMSS_ERR_FAULT_DETECTED;
    }
    if (part_length > 0)
    {
        result = xmss_sponge_absorb(ctx->shake256_256_ctx.shake256_256_state_array, ctx->shake256_256_ctx.offset.value,
            volatile_part + offset, (uint_fast8_t)part_length);

        // Checking result deferred until after the offset is updated.

        ctx->shake256_256_ctx.offset.value += (uint_fast8_t)part_length;
        offset += part_length;

        if (result != XMSS_OKAY) {
            return XMSS_ERR_FAULT_DETECTED;
        }
    }

    if (part_verify != NULL)
    {
        *part_verify = volatile_part;
    }

    if (bytes_processed != NULL) {
        *bytes_processed = offset;
    }

    return XMSS_OKAY;
}

XmssError shake256_256_H_msg_finalize(XmssNativeValue256 *const native_digest, XmssHMsgCtx *const ctx)
{
    volatile XmssError result = XMSS_UNINITIALIZED;

    result = shake256_256_process_message_final(ctx->shake256_256_ctx.shake256_256_state_array,
        ctx->shake256_256_ctx.offset.value, NULL, 0);
    /* No double-checks because if the return value is not XMSS_OKAY, there was already a fault. */
    if (result != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    result = XMSS_ERR_FAULT_DETECTED;
    result = xmss_sponge_squeeze_native(native_digest, ctx->shake256_256_ctx.shake256_256_state_array);

    return result;
}

XmssError shake256_256_PRF(XmssNativeValue256 *const native_digest, const Input_PRF *const input)
{
    uint64_t A[KECCAK_STATE_ARRAY_SIZE / sizeof(uint64_t)] = { 0 };
    volatile XmssError result = XMSS_UNINITIALIZED;
    /*
        No double-checks on result in this function because if the return value of one of the inner SHAKE functions is
        not XMSS_OKAY, there was already a fault.
    */

    result = xmss_sponge_absorb_native(A, (const uint32_t *)input, TO_WORDS(INPUT_PRF_DATA_SIZE));
    if (result != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    result = XMSS_ERR_FAULT_DETECTED;
    result = xmss_sponge_absorb(A, INPUT_PRF_DATA_SIZE, &pad_xof, sizeof(pad_xof));
    if (result != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    result = XMSS_ERR_FAULT_DETECTED;
    result = xmss_sponge_absorb(A, SHAKE256_256_BLOCK_SIZE - sizeof(pad_end), &pad_end, sizeof(pad_end));
    if (result != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    result = XMSS_ERR_FAULT_DETECTED;
    result = xmss_keccak_p_1600_24(A);
    if (result != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    result = XMSS_ERR_FAULT_DETECTED;
    result = xmss_sponge_squeeze_native(native_digest, A);

    return result;
}

#if XMSS_ENABLE_SIGNING

XmssError shake256_256_PRFkeygen(XmssNativeValue256 *const native_digest, const Input_PRFkeygen *const input)
{
    uint64_t A[KECCAK_STATE_ARRAY_SIZE / sizeof(uint64_t)] = { 0 };
    volatile XmssError result = XMSS_UNINITIALIZED;
    /*
        No double-checks on result in this function because if the return value of one of the inner SHAKE functions is
        not XMSS_OKAY, there was already a fault.
    */

    result = xmss_sponge_absorb_native(A, (const uint32_t *)input, TO_WORDS(INPUT_PRF_KEYGEN_DATA_SIZE));
    if (result != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    result = XMSS_ERR_FAULT_DETECTED;
    result = xmss_sponge_absorb(A, INPUT_PRF_KEYGEN_DATA_SIZE, &pad_xof, sizeof(pad_xof));
    if (result != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    result = XMSS_ERR_FAULT_DETECTED;
    result = xmss_sponge_absorb(A, SHAKE256_256_BLOCK_SIZE - sizeof(pad_end), &pad_end, sizeof(pad_end));
    if (result != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    result = XMSS_ERR_FAULT_DETECTED;
    result = xmss_keccak_p_1600_24(A);
    if (result != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    result = XMSS_ERR_FAULT_DETECTED;
    result = xmss_sponge_squeeze_native(native_digest, A);

    return result;
}

XmssError shake256_256_PRFindex(XmssNativeValue256 *const native_digest, const Input_PRFindex *const input)
{
    uint64_t A[KECCAK_STATE_ARRAY_SIZE / sizeof(uint64_t)] = { 0 };
    volatile XmssError result = XMSS_UNINITIALIZED;
    /*
        No double-checks on result in this function because if the return value of one of the inner SHAKE functions is
        not XMSS_OKAY, there was already a fault.
    */

    result = xmss_sponge_absorb_native(A, (const uint32_t *)input, TO_WORDS(INPUT_PRF_INDEX_DATA_SIZE));
    if (result != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    result = XMSS_ERR_FAULT_DETECTED;
    result = xmss_sponge_absorb(A, INPUT_PRF_INDEX_DATA_SIZE, &pad_xof, sizeof(pad_xof));
    if (result != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    result = XMSS_ERR_FAULT_DETECTED;
    result = xmss_sponge_absorb(A, SHAKE256_256_BLOCK_SIZE - sizeof(pad_end), &pad_end, sizeof(pad_end));
    if (result != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    result = XMSS_ERR_FAULT_DETECTED;
    result = xmss_keccak_p_1600_24(A);
    if (result != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    result = XMSS_ERR_FAULT_DETECTED;
    result = xmss_sponge_squeeze_native(native_digest, A);

    return result;
}

XmssError shake256_256_digest(XmssValue256 *const digest, const uint8_t *const message, const size_t message_length)
{
    /*
     * See: NIST FIPS 202
     *
     * shake256_256_digest
     * == SHAKE256 (M, d=256)
     * == KECCAK[c=512] (M || 1111, d=256)
     * == SPONGE[KECCAK-p[b=1600, nr=24], pad10*1, r=b-c=1600-512] (M, d=256)
     */

    volatile XmssError result = XMSS_UNINITIALIZED;

    /* NIST FIPS 202, Section 4, Step 5 and Section 3.1.2 */
    uint64_t A[KECCAK_STATE_ARRAY_SIZE / sizeof(uint64_t)] = { 0 };

    result = shake256_256_process_message_final(A, 0, message, message_length);
    /* No double-checks because if the return value is not XMSS_OKAY, there was already a fault. */
    if (result != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    /* NIST FIPS 202, Section 4, Step 7 & 8 & 9; we do not need Step 10 */
    result = XMSS_ERR_FAULT_DETECTED;
    result = xmss_sponge_squeeze(digest, A);

    return result;
}

XmssError shake256_256_native_digest(XmssNativeValue256 *const  native_digest, const uint32_t *words, size_t word_count)
{
    volatile XmssError result = XMSS_UNINITIALIZED;
    /*
        No double-checks on result in this function because if the return value of one of the inner SHAKE functions is
        not XMSS_OKAY, there was already a fault.
    */

    /* NIST FIPS 202, Section 4, Step 5 and Section 3.1.2 */
    uint64_t A[KECCAK_STATE_ARRAY_SIZE / sizeof(uint64_t)] = { 0 };

    /* NIST FIPS 202, Section 4, Step 2 & 4 & 6 and Section 3.1.2 */
    for (; word_count >= TO_WORDS(SHAKE256_256_BLOCK_SIZE);
            words += TO_WORDS(SHAKE256_256_BLOCK_SIZE), word_count -= TO_WORDS(SHAKE256_256_BLOCK_SIZE)) {
        result = XMSS_ERR_FAULT_DETECTED;
        result = xmss_sponge_absorb_native(A, words, TO_WORDS(SHAKE256_256_BLOCK_SIZE));
        if (result != XMSS_OKAY) {
            return XMSS_ERR_FAULT_DETECTED;
        }

        result = XMSS_ERR_FAULT_DETECTED;
        result = xmss_keccak_p_1600_24(A);
        if (result != XMSS_OKAY) {
            return XMSS_ERR_FAULT_DETECTED;
        }
    }

    /* NIST FIPS 202, Section 4, Step 1 & 3 & 6 */
    if (word_count > 0)
    {
        result = XMSS_ERR_FAULT_DETECTED;
        result = xmss_sponge_absorb_native(A, words, (uint_fast8_t)word_count);
        if (result != XMSS_OKAY) {
            return XMSS_ERR_FAULT_DETECTED;
        }
    }
    result = XMSS_ERR_FAULT_DETECTED;
    result = xmss_sponge_absorb(A, (uint_fast8_t)(word_count * sizeof(uint32_t)), &pad_xof, sizeof(pad_xof));
    if (result != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }
    result = XMSS_ERR_FAULT_DETECTED;
    result = xmss_sponge_absorb(A, SHAKE256_256_BLOCK_SIZE - sizeof(pad_end), &pad_end, sizeof(pad_end));
    if (result != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }
    result = XMSS_ERR_FAULT_DETECTED;
    result = xmss_keccak_p_1600_24(A);
    if (result != XMSS_OKAY) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    /* NIST FIPS 202, Section 4, Step 7 & 8 & 9; we do not need Step 10 */
    result = XMSS_ERR_FAULT_DETECTED;
    result = xmss_sponge_squeeze_native(native_digest, A);
    return result;
}

#endif /* XMSS_ENABLE_SIGNING */

#ifndef DOXYGEN
#undef b
#undef c
#undef r
#undef SHAKE256_256_BLOCK_SIZE
#undef KECCAK_STATE_ARRAY_SIZE
#endif
