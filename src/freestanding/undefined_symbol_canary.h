/*
 * SPDX-FileCopyrightText: 2026 Sentyron B.V.
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief
 * Declares the canary to verify that the freestanding build links properly.
 *
 * This canary is used to verify that the linker only pulls in those parts of the
 * freestanding C library that are actually required to resolve references.
 * The linker is supposed to link in individual object files from the
 * freestanding static library. Since nothing in our code references the functions
 * declared in this file (and implemented in the corresponding translation unit),
 * the final XMSS library should not have any references to these canaries.
 */

/**
 * @brief
 * Final linker canary.
 *
 * @details
 * If the linker inadvertently includes this unused translation unit, then
 * the XMSS library will end up with an undefined reference to this symbol,
 * resulting in failing tests.
 */
extern void undefined_symbol_canary(void);

/**
 * @brief
 * Source canary.
 *
 * @details
 * This unreferenced function contains a call to @c undefined_symbol_canary.
 * If the linker inadvertently includes this unreferenced function, then
 * the XMSS library will end up with an undefined reference to @c undefined_symbol_canary,
 * resulting in failing tests.
 */
void unreferenced_function_canary(void);
