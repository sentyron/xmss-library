/*
 * SPDX-FileCopyrightText: 2026 Sentyron B.V.
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief
 * Implements the standard C @c abort function.
 */

#include "noreturn.h"

/**
 * @brief
 * Aborts execution of the current process.
 *
 * @details
 * If the target platform does not have a trap condition, then @c __builtin_trap
 * will fall back to calling @c abort.
 */
NORETURN
void abort(void);
