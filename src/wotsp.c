/*
 * SPDX-FileCopyrightText: 2023-2026 Sentyron B.V. (formerly known as Fox Crypto B.V.)
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Max Fillinger
 */

/**
 * @file
 * @brief
 * WOTS+ common functionality.
 */

#include <assert.h>
#include <stdint.h>

#include "wotsp.h"

#include "fault_detection_helpers.h"
#include "utils.h"
#include "wotsp_private.h"
#include "xmss_hashes.h"
#include "zeroize.h"


XmssError chain(HASH_FUNCTIONS_PARAMETER XmssNativeValue256 *const output, volatile uint_fast8_t *chain_steps, Input_PRF *input_prf,
    const XmssNativeValue256 *const input, const uint32_t start_index, const uint_fast8_t num_steps)
{
    /*
     * Prepare the Input_F struct. This does not correspond to anything in RFC-8391, Algorithm 2. It is a struct to
     * place the inputs for the hash function F.
     */
    Input_F input_f = INIT_INPUT_F;
    *chain_steps = 0;
    input_prf->M.ADRS.typed.OTS_Hash_Address.hash_address = start_index;

    assert(start_index + num_steps < W);

    /*
     * We use output to store the intermediate values for the chain computation.
     * The final "intermediate" value will be the actual output.
     */
    *output = *input;

    volatile XmssError return_value = XMSS_UNINITIALIZED;
    /*
        No double-checks on return_value in this function because if the return value of one of the inner functions is
        not XMSS_OKAY, there was already a fault.
    */
    volatile uint_fast8_t redundant_loop_counter = 0;  /* For fault detection. */
    for (*chain_steps = 0; *chain_steps < num_steps; (*chain_steps)++) {
        return_value = XMSS_UNINITIALIZED;
        /* Get the key for the next F call and place it in input_f. */
        input_prf->M.ADRS.typed.OTS_Hash_Address.keyAndMask = 0;
        return_value = xmss_PRF(HASH_FUNCTIONS &input_f.KEY, input_prf);
        if (return_value != XMSS_OKAY) {
            return XMSS_ERR_FAULT_DETECTED;
        }
        /*
         * The next input message for F is the output of the previous call to F XORed with a bitmask from PRF.
         * We provide the message part of input_f as an output buffer to PRF to place the bitmask there, and then XOR
         * the output from the previous call to F (which is in output) into it.
         */
        input_prf->M.ADRS.typed.OTS_Hash_Address.keyAndMask = 1;
        return_value = XMSS_ERR_FAULT_DETECTED;
        return_value = xmss_PRF(HASH_FUNCTIONS &input_f.M, input_prf);
        if (return_value != XMSS_OKAY) {
            return XMSS_ERR_FAULT_DETECTED;
        }
        for (uint_fast8_t j = 0; j < XMSS_VALUE_256_WORDS; j++) {
            input_f.M.data[j] ^= output->data[j];
        }

        /* Calculate the next value in the chain and put it in output. */
        xmss_zeroize(output, sizeof(*output));
        return_value = XMSS_ERR_FAULT_DETECTED;
        return_value = xmss_F(HASH_FUNCTIONS output, &input_f);
        if (return_value != XMSS_OKAY) {
            return XMSS_ERR_FAULT_DETECTED;
        }
        redundant_loop_counter += 1;

        input_prf->M.ADRS.typed.OTS_Hash_Address.hash_address += 1;
    }

    REDUNDANT_RETURN_IF(redundant_loop_counter != *chain_steps, XMSS_ERR_FAULT_DETECTED);

    /* Set the return value to XMSS_OKAY if we did not need to run the loop body. */
    volatile uint_fast8_t volatile_num_steps = num_steps;
    if (return_value == XMSS_UNINITIALIZED && volatile_num_steps == 0) {
        return_value = XMSS_OKAY;

        /* Re-check volatile_num_steps in case a fault injection jumped us to the line above. */
        if (volatile_num_steps != 0) {
            return XMSS_ERR_FAULT_DETECTED;
        }
    }

    /* Check that volatile_num_steps has not been glitched by comparing it with *chain_steps. */
    if (*chain_steps != volatile_num_steps) {
        return XMSS_ERR_FAULT_DETECTED;
    }

    return return_value;
}
