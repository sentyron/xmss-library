/*
 * SPDX-FileCopyrightText: 2026 Sentyron B.V.
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

#include "freestanding.h"
#include "version.h"


static bool success = false;


uintptr_t xmss_stack_guard_entropy(void)
{
    // This test succeeds if our callback is called.
    success = true;
    // Determined by fair dice roll...
    return 4;
}


int main(void)
{
    // Just call any function in the XMSS library to cause a dependency.
    (void)xmss_library_get_version();

    // By now, the library constructor should have called our provided xmss_stack_guard_entropy() implementation
    //      (provided that this platform does not automatically initialize the stack guard, of course).

    puts(success ? "PASS" : "FAIL");
    return success ? EXIT_SUCCESS : EXIT_FAILURE;
}
