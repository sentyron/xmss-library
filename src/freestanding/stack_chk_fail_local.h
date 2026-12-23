/*
 * SPDX-FileCopyrightText: 2026 Sentyron B.V.
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief
 * Declares the @c __stack_chk_fail_local compiler helper function for freestanding builds.
 */

#include "noreturn.h"


/**
 * @brief
 * Called when a stack buffer overflow is detected.
 *
 * @details
 * The function stops execution of the current program, or spins forever if
 * neither quitting nor halting the program is available for the current target.
 *
 * @remarks
 * GCC/Clang use this instead of @c __stack_chk_fail on platforms where a short
 * jump requires less instruction bytes (for example, on 32-bit x86).
 * The GNU C Library implements this simply as a long jump to @c __stack_chk_fail.
 */
NORETURN
void __stack_chk_fail_local(void);
