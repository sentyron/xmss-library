/*
 * SPDX-FileCopyrightText: 2026 Sentyron B.V.
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief Signature declaration for the (optional) stack guard entropy provider.
 *
 * @details
 * You can compile the XMSS library as a freestanding dynamic library:
 *
 * ```
 * cmake -DBUILD_SHARED_LIBS=YES -DXMSS_ENABLE_FREESTANDING=YES
 * ```
 *
 * This will create a dynamic library that is itself statically linked, i.e.,
 * it will not even depend on a C runtime library.
 *
 * The compiler will add stack protection. Modern targets (e.g., Linux) support
 * automatic stack guard initialization. Other targets may not, in which case
 * the library will initialize the stack guard itself, mixing the following:
 *
 * 1. Fixed constant
 * 2. Image load address, i.e., Address Space Layout Randomization (ASLR)
 * 3. Stack location, i.e., Address Space Layout Randomization (ASLR)
 * 4. Entropy provided by an application callback
 *
 * If the image is not using ASLR, and if the stack is always at the same
 * location (e.g., right after deterministic boot), then the stack guard is
 * effectively *only* randomized if you provide external entropy.
 *
 * Note that the stack guard is not completely ineffective if it is not
 * randomized. However, if an attacker can predict the stack guard value, then
 * certain attack vectors become more viable.
 *
 * You can find out if the XMSS library requests additional entropy by running:
 *
 * ```
 * nm -u libxmss.so
 * ```
 *
 * If `xmss_stack_guard_entropy` shows up as a weak undefined symbol, then you
 * can improve security by implementing this function.
 *
 * If `xmss_stack_guard_entropy` does not show up, then the target supports
 * automatic initialization and `xmss_stack_guard_entropy` will not even be
 * called.
 */

#pragma once

#ifndef XMSS_FREESTANDING_H_INCLUDED
/** @private @brief Include guard. */
#define XMSS_FREESTANDING_H_INCLUDED

#if !defined(__GNUC__) && !defined(__clang__)
#   error A freestanding dynamic XMSS library is currently only supported when using GCC or Clang.
#endif

#include <stdint.h>

/**
 * @brief
 * Supplies entropy to the stack guard.
 *
 * @details
 * Implement this function in your application for additional stack protection security when using a freestanding
 * build of the XMSS library and your target does not support auto-initialization of its stack protector.
 *
 * @return Entropy to be used when initializing the stack guard.
 */
#ifndef DOXYGEN
__attribute__((visibility("default")))
#endif
extern uintptr_t xmss_stack_guard_entropy(void);

#endif /* !XMSS_FREESTANDING_H_INCLUDED */
