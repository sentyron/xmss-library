/*
 * SPDX-FileCopyrightText: 2026 Sentyron B.V.
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief
 * Implements the @c __stack_chk_fail_local compiler helper function for freestanding builds.
 */

#include "stack_chk_fail_local.h"


void __stack_chk_fail_local(void) {
    __builtin_trap();
}
