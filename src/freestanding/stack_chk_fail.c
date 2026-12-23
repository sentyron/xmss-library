/*
 * SPDX-FileCopyrightText: 2026 Sentyron B.V.
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief
 * Implements the @c __stack_chk_fail compiler helper function for freestanding builds.
 */

#include "stack_chk_fail.h"


void __stack_chk_fail(void) {
    __builtin_trap();
}
