/*
 * SPDX-FileCopyrightText: 2023-2026 Sentyron B.V. (formerly known as Fox Crypto B.V.)
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileContributor: Frans van Dorsselaer
 */

#include <stddef.h>

#include <openssl/core.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>

#include "override_shake256_256_generic.h"
#include "types.h"

XmssError xmss_shake256_256_init(void **context)
{
    static unsigned int xoflen = 32;
    static const OSSL_PARAM params[2] = {
        {
            .key = OSSL_DIGEST_PARAM_XOFLEN,
            .data_type = OSSL_PARAM_UNSIGNED_INTEGER,
            .data = &xoflen,
            .data_size = sizeof(xoflen)
        },
        { 0 }
    };
    EVP_MD_CTX *const ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_shake256(), NULL);
    EVP_MD_CTX_set_params(ctx, params);
    *context = ctx;
    return XMSS_OKAY;
}

XmssError xmss_shake256_256_update(void *context, const uint8_t *const data, const size_t data_length,
    volatile size_t *bytes_processed)
{
    EVP_MD_CTX *const ctx = (EVP_MD_CTX *)context;
    EVP_DigestUpdate(ctx, data, data_length);
    if (bytes_processed != NULL) {
        *bytes_processed = data_length;
    }
    return XMSS_OKAY;
}

XmssError xmss_shake256_256_finalize(void *const context, XmssValue256 *const digest)
{
    EVP_MD_CTX *const ctx = (EVP_MD_CTX *)context;
    EVP_DigestFinal(ctx, digest->data, NULL);
    EVP_MD_CTX_free(ctx);
    return XMSS_OKAY;
}
