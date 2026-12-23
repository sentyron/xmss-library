/*
 * SPDX-FileCopyrightText: 2026 Sentyron B.V.
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

#include "freestanding/stack_chk_guard.c"


int main(void)
{
    bool success = true;

#if UINTPTR_MAX == UINT64_MAX /* 64 bit target */

    /*
     * Verify mix() for 64-bit.
     *
     * KAT vectors from: https://rosettacode.org/wiki/Pseudo-random_numbers/Splitmix64
     */

    const uint64_t phi64 = 0x9e3779b97f4a7c15ULL;
    uint64_t state;
    success = success && (mix(state = 1234567ULL) == 6457827717110365317ULL);
    success = success && (mix(state += phi64) == 3203168211198807973ULL);
    success = success && (mix(state += phi64) == 9817491932198370423ULL);
    success = success && (mix(state += phi64) == 4593380528125082431ULL);
    success = success && (mix(state += phi64) == 16408922859458223821ULL);

#elif UINTPTR_MAX == UINT32_MAX /* 32 bit target */

    /*
     * Verify mix() for 32-bit.
     *
     * KAT vectors from: https://stackoverflow.com/questions/14747343/murmurhash3-test-vectors/31929528#31929528
     */

    const uint32_t phi32 = 0x9e3779b9U;
    success = success && (mix(0U - phi32) == 0U); /* fixed point of fmix32 */
    success = success && (mix(1U - phi32) == 0x514E28B7U);
    success = success && (mix(0xffffffffU - phi32) == 0x81F16F39U);

#else
#   error Unsupported bitness (must be either 32 or 64).
#endif

    /* Verify initialization value has first byte 0. */
    success = success && (*(uint8_t *)&__stack_chk_guard == 0);

    int changes = 0;
    const int iterations = 1000000;
    for (int i = 0; i < iterations; ++i) {
        uintptr_t previous = __stack_chk_guard;
        /* Iterate */
        init_stack_chk_guard();
        if (__stack_chk_guard != previous) {
            ++changes;
        }
        /* Verify every iteration has first byte 0. */
        success = success && (*(uint8_t *)&__stack_chk_guard == 0);
    }
    /* Verify that we did not hit any fixed points very often (realistically expected: 0 times). */
    success = success && (changes > (int)(iterations * 0.99999));

    puts(success ? "PASS" : "FAIL");
    return success ? EXIT_SUCCESS : EXIT_FAILURE;
}
