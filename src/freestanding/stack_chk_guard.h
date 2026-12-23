/*
 * SPDX-FileCopyrightText: 2026 Sentyron B.V.
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief
 * Declares the @c __stack_chk_guard compiler helper object for freestanding builds.
 */

#include <stdint.h>

/**
 * @brief
 * The stack "cookie" used for global stack protection.
 */
extern uintptr_t __stack_chk_guard;
