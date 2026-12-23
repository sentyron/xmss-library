/*
 * SPDX-FileCopyrightText: 2026 Sentyron B.V.
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief
 * Declares the @c __stack_chk_fail compiler helper function for freestanding builds.
 */

#include "noreturn.h"


/**
 * @brief
 * Called when a stack buffer overflow is detected.
 *
 * @details
 * The function stops execution of the current program, or spins forever if
 * neither quitting nor halting the program is available for the current target.
 */
NORETURN
void __stack_chk_fail(void);
