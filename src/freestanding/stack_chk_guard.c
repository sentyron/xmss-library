/*
 * SPDX-FileCopyrightText: 2026 Sentyron B.V.
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief
 * Implements the @c __stack_chk_guard compiler helper object for freestanding builds.
 *
 * @details
 * The compiler only references this object file when the target platform does not have support for
 * automatically initialized stack protection, or if the `-mstack-protector-guard=global` compiler option
 * was explicitly set. None of this is included in the final build if the linker does not require
 * a reference to @c __stack_chk_guard.
 */

#include "stack_chk_guard.h"

#include <stddef.h>
#include <stdint.h>

#include "freestanding.h"


/**
 * @details
 * Default value works for both 32-bit and 64-bit, as well as for both little-endian and big-endian.
 * In all cases, the value is not 0, and the first byte is 0.
 * Note that this value will be initialized by @c init_stack_chk_guard, but if the
 * loader fails to call the initializer, then at least the value is already set to something sane.
 */
uintptr_t __stack_chk_guard = (uintptr_t)0x009a4f0000f52f00ULL;


#ifndef DOXYGEN
__attribute__((weak,visibility("default")))
#endif
/**
 * @brief
 * Weak reference to an (optional) entropy provider.
 *
 * @details
 * The consuming application can optionally provide an implementation.
 *
 * @return Entropy to be mixed into @c __stack_chk_guard.
 */
extern uintptr_t xmss_stack_guard_entropy(void);


#if UINTPTR_MAX == UINT64_MAX /* 64 bit target */

/**
 * @brief
 * Entropy mixer.
 *
 * @details
 * This is SplitMix64 (== Knuth's golden-ratio constant + Stafford's Mix13).
 *
 * @param[in] z The current accumulated value.
 * @return The next iteration.
 */
static inline uint64_t mix(uint64_t z)
{
    /* This is Knuth's 64-bit golden-ratio constant. */
    z += 0x9e3779b97f4a7c15ULL;
    /* This is Stafford's Mix13. */
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

#elif UINTPTR_MAX == UINT32_MAX /* 32 bit target */

/**
 * @brief
 * Entropy mixer.
 *
 * @details
 * This is SplitMix32 (== Knuth's golden-ratio constant + MurmurHash3's fmix32).
 *
 * @param[in] z The current accumulated value.
 * @return The next iteration.
 */
static inline uint32_t mix(uint32_t z)
{
    /* This is Knuth's 32-bit golden-ratio constant. */
    z += 0x9e3779b9U;
    /* This is Austin Appleby's MurmurHash3 fmix32. */
    z = (z ^ (z >> 16)) * 0x85ebca6bU;
    z = (z ^ (z >> 13)) * 0xc2b2ae35U;
    return z ^ (z >> 16);
}

#else
#   error Unsupported bitness (must be either 32 or 64).
#endif


#ifndef DOXYGEN
__attribute__((constructor,no_stack_protector))
#endif
/**
 * @brief
 * Initializes @c __stack_chk_guard at library load time.
 *
 * @details
 * When our library is loaded by the dynamic linker, it will automatically call this "constructor" function.
 */
static void init_stack_chk_guard(void)
{
    uintptr_t accumulator = mix((uintptr_t)__stack_chk_guard);

    /* Mix in the entropy provided by the consuming application (if any). */
    if (xmss_stack_guard_entropy != NULL) {
        accumulator = mix(accumulator ^ xmss_stack_guard_entropy());
    }
    /* Mix in the load ASLR (if any). */
    accumulator = mix(accumulator ^ (uintptr_t)&init_stack_chk_guard);
    /* Mix in the stack ASLR (if any). */
    accumulator = mix(accumulator ^ (uintptr_t)&accumulator);

    /* Not implemented, but here we could mix in hardware-specific entropy, such as: CPU timer, RDRAND, etc. (if available) */

    /* Set the first byte to 0, to stop out-of-bounds reads on the stack before the secret cookie. */
    *(uint8_t *)&accumulator = 0;

    if (accumulator == 0) {
        /* For 32-bit: a chance of 1 in 2^24. For 64-bit: a chance of 1 in 2^56. */
        /* Fall back to another random constant (different from the initialization value of __stack_chk_guard). */
        accumulator = (uintptr_t)0x61235d1841a910a8ULL;
        /* Set the first byte to 0 again. */
        *(uint8_t *)&accumulator = 0;
    }

    __stack_chk_guard = accumulator;
}
