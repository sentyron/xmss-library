/*
 * SPDX-FileCopyrightText: 2026 Sentyron B.V.
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief
 * Intel SHA Extensions implementation of SHA-256.
 *
 * @details
 * When compiling with clang/gcc, use:
 *
 *  -DXMSS_C99_COMPATIBLE=OFF -msha -msse4.2 -O3
 *
 * All CPUs supporting Intel SHA Extensions also support (at least) SSE 4.2.
 */

#include <stdalign.h>

#include <immintrin.h>

#include "override_sha256_internal.h"


/**
 * @brief
 * The constant values K[t] to be used for the iteration t of the hash computation.
 *
 * @details
 * See NIST FIPS 180-4, Section 4.2.2.
 *
 * These values represent the first thirty-two bits of the fractional parts of the cube roots of the first
 * sixty-four prime numbers.
 *
 * These need to be loaded into an XMM register 4 at a time, so we pre-align on a 16 byte boundary.
 */
static const uint32_t alignas(__m128i) K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};


#define EXECUTE_4_ROUNDS(state0, state1, msg, K_index) \
    { \
        __m128i tmp = _mm_add_epi32(msg, _mm_load_si128((const __m128i *)&K[K_index])); \
        state1 = _mm_sha256rnds2_epu32(state1, state0, tmp); \
        state0 = _mm_sha256rnds2_epu32(state0, state1, _mm_shuffle_epi32(tmp, _MM_SHUFFLE(0, 0, 3, 2))); \
    }


__attribute__((target("sha,sse4.1")))
XmssError xmss_sha256_process_block(XmssNativeValue256 *const Hi, const uint32_t *const Mi)
{
    /*
     * See: NIST FIPS 180-4, Section 6.2.2.
     *
     * This is the part inside the outer loop.
     */

    /*
     * For performance reasons, some local variables are defined uninitialized and are not explicitly set to 0.
     */

    /*
     * The state (Hi) is an array of 8 uint32_t values, ABCDEFGH.
     * The Intel SHA Extensions require ABEF (state0) and CDGH (state1).
     */
    __m128i state0 = _mm_set_epi32((int)Hi->data[0], (int)Hi->data[1], (int)Hi->data[4], (int)Hi->data[5]);
    __m128i state1 = _mm_set_epi32((int)Hi->data[2], (int)Hi->data[3], (int)Hi->data[6], (int)Hi->data[7]);

    /*
     * Keep a copy for the addition at the end.
     */
    __m128i initial_state0 = state0;
    __m128i initial_state1 = state1;

    /*
     * The input message block (Mi) is already byte-swapped into native uint32_t,
     * so it can simply be loaded in 4 XMM registers.
     */
    __m128i msg[4];

    for (int i = 0 ; i < 16 ; i += 4) {
        /*
         * Rounds 0-3, 4-7, 8-12, and 12-15, i.e., 4 rounds per loop body.
         *
         * Message loading.
         */
        msg[i / 4] = _mm_loadu_si128((const __m128i *)&Mi[i]);
        EXECUTE_4_ROUNDS(state0, state1, msg[i / 4], i);
    }

    for (int i = 16; i < 64; i += 16) {
        /*
         *  Round 16-31, 32-47, and 48-63, i.e., 16 (== 4 x 4) rounds per loop body.
         */
        for (int j = 0; j < 4; ++j) {
            /*
             * Message expansion.
             */
            msg[j] = _mm_sha256msg2_epu32(_mm_add_epi32(
                _mm_sha256msg1_epu32(msg[j], msg[(j + 1) % 4]), _mm_alignr_epi8(msg[(j + 3) % 4],
                msg[(j + 2) % 4], 4)), msg[(j + 3) % 4]);
            EXECUTE_4_ROUNDS(state0, state1, msg[j], i + (j * 4));
        }
    }

    state0 = _mm_add_epi32(state0, initial_state0);
    state1 = _mm_add_epi32(state1, initial_state1);

    /*
     * Rearrange the XMM state back to original state order.
     */
    Hi->data[0] = (uint32_t)_mm_extract_epi32(state0, 3);
    Hi->data[1] = (uint32_t)_mm_extract_epi32(state0, 2);
    Hi->data[2] = (uint32_t)_mm_extract_epi32(state1, 3);
    Hi->data[3] = (uint32_t)_mm_extract_epi32(state1, 2);
    Hi->data[4] = (uint32_t)_mm_extract_epi32(state0, 1);
    Hi->data[5] = (uint32_t)_mm_extract_epi32(state0, 0);
    Hi->data[6] = (uint32_t)_mm_extract_epi32(state1, 1);
    Hi->data[7] = (uint32_t)_mm_extract_epi32(state1, 0);

    return XMSS_OKAY;
}
