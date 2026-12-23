/*
 * SPDX-FileCopyrightText: 2026 Sentyron B.V.
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief
 * Defines a compiler-independent macro to indicate that a function never returns.
 */

/**
 * @brief
 * Expands to a compiler-specific method of indicating that a function never returns.
 * If the compiler is not supported, then this macro expands to nothing.
 */
#ifdef DOXYGEN
    #define NORETURN _Noreturn
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L
    #define NORETURN [[noreturn]]
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
    #define NORETURN _Noreturn
#elif defined(__GNUC__) || defined(__clang__)
    #define NORETURN __attribute__((noreturn))
#else
    #define NORETURN
#endif
