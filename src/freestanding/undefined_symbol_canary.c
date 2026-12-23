/*
 * SPDX-FileCopyrightText: 2026 Sentyron B.V.
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

/**
 * @file
 * @brief
 * Implements the canary to verify that the freestanding build links properly.
 */

#include "undefined_symbol_canary.h"


void unreferenced_function_canary(void)
{
    undefined_symbol_canary();
}
