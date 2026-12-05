/* ************************************************************************************************
 * Copyright (C) 2026 Symbiotic Systems Research, LLC
 * All Rights Reserved * Proprietary and confidential
 * 
 * The methods and techniques described herein are considered 
 * trade secrets and/or confidential. Reproduction or distribution, 
 * in whole or in part, is forbidden except by express written 
 * permission of Symbiotic Systems Research, LLC.
 * Please contact <info@symsysresearch.com> for licensing information.
 * 
 * NO WARRANTY, EXPLICIT OR IMPLICIT, IS PROVIDED.
 * In no event shall the author be liable for any claim or damages.
 * 
 * Author: Randall Steck
 * ***********************************************************************************************/

#include "ardent/ardent.h"
#include "ardent/ardent_names.h"
#include "ardent/ardent_seed_stub.h"
#include "seed_sources.h"
#include "../ardent_internal.h"

#include "openssl/params.h"
#include <unistd.h>
#include <string.h>
#include <stdint.h>
#include <stdio.h>
#include <errno.h>

/* ************************************************************************************************
 * ***********************************************************************************************
 * Definitions, declarations, and context structure
 * ***********************************************************************************************
 * ***********************************************************************************************/

#define MODULE_NAME "SEED-OSRAND"
static const char *base_name = "OSRAND";

typedef struct {
    COMMON_STUB_INFO  // See seed_sources.h

    // Source-specific parameters
    const char *filepath;
} OSRAND_CTX;

static ARDENT_RESULT load_params(void* prov_ctx, OSRAND_CTX *ctx);

/* ************************************************************************************************
 * ***********************************************************************************************
 * Stub functions
 * ***********************************************************************************************
 * ***********************************************************************************************/

EXPORT_VISIBILITY_HIDDEN
void stub_osrand_free(void *stub_ctx)
{
    OSRAND_CTX *ctx = (OSRAND_CTX *)stub_ctx;

    if (ardent_trace_seed_enabled) {
        TRACE_START;
    }

    ardent_log(ctx ? ctx->logging : NULL, LOG_LVL_INFO, MODULE_NAME,
               "Seed source 'osrand' shutdown successful");
    if (ctx) {
        ardent_free(ctx);
    }
}

EXPORT_VISIBILITY_HIDDEN
void* stub_osrand_new(void* prov_ctx, uint32_t idx, ARDENT_RESULT *errnum)
{
    ARDENT_LOGGING_CTX *logging = prov_ctx ? ardent_provider_get_logging(prov_ctx) : NULL;
    OSRAND_CTX *ctx;
    ARDENT_RESULT result;
    size_t full_entropy_sz;
    int len;

    if (ardent_trace_seed_enabled) {
        TRACE_START;
    }

#ifdef FIPS_OPTEST
    {
        const char* debug = getenv(ENV_OPTEST_SEED_OSRAND_NEW);
        if (debug) {
            LOG_SIMPLE_ERROR(logging, MODULE_NAME, "Seed source 'osrand' failed startup (optest)");
            if (errnum) *errnum = ARDENT_R_FIPS_OPTEST;
            return NULL;
        }
    }
#endif

    // Allocate for source context
    ctx = ardent_zalloc(sizeof(OSRAND_CTX));
    if (ctx == NULL) {
        LOG_SIMPLE_ERROR(logging, MODULE_NAME, "Seed source 'osrand' failed startup (malloc)");
        if (errnum) *errnum = ARDENT_R_MALLOC_FAIL;
        return NULL;
    }
    ctx->logging = logging;
    ctx->idx = idx; // Set index

    // Pull runtime configuration from params
    if ((result = load_params(prov_ctx, ctx)) != ARDENT_R_SUCCESS) {
        LOG_SIMPLE_ERROR(logging, MODULE_NAME, "Seed source 'osrand' failed startup (load params)");
        if (errnum) *errnum = result;
        goto err;
    }

    // Set entropy factors
    if (ctx->block_size == 0 || ctx->block_count == 0 ||
        ctx->block_size > SIZE_MAX / ctx->block_count) {
        LOG_SIMPLE_ERROR(logging, MODULE_NAME, "Seed source 'osrand' failed startup (block size overflow)");
        if (errnum) *errnum = ARDENT_R_INVALID_ARG;
        goto err;
    }
    full_entropy_sz = (size_t)ctx->block_size * (size_t)ctx->block_count;
    if (full_entropy_sz < ARDENT_SECURITY_STRENGTH_BITS) {
        LOG_SIMPLE_ERROR(logging, MODULE_NAME, "Seed source 'osrand' failed startup (block size check)");
        if (errnum) *errnum = ARDENT_R_INVALID_ARG;
        goto err;
    }
    ctx->full_entropy = (ARDENT_SECURITY_STRENGTH_BITS == full_entropy_sz);
    if (!ctx->full_entropy) {
        ctx->entropy_per_bit = (double) ARDENT_SECURITY_STRENGTH_BITS / (double) full_entropy_sz;
    }
 
    // Name
    len = snprintf(ctx->name, sizeof(ctx->name),
                "%s (%s)",
                base_name,
                ctx->filepath);
    if (len < 0) {
        LOG_FORMATTED_ERROR(logging, MODULE_NAME, "Unable to format source name for ID#%d", ctx->idx);
        if (errnum) *errnum = ARDENT_R_SEED_INIT_FAIL;
        goto err;
    }
    if ((size_t)len >= sizeof(ctx->name)) {
        LOG_FORMATTED_ERROR(logging, MODULE_NAME,
                            "Seed source name at ID#%d truncated",
                            ctx->idx);
    }

    // Initialize source
    // NOTHING!

    // Start initialized
    if (ctx->full_entropy)
        ardent_log(logging, LOG_LVL_INFO, MODULE_NAME, "Seed source 'osrand' startup successful (full entropy)");
    else
        ardent_log(logging, LOG_LVL_INFO, MODULE_NAME, "Seed source 'osrand' startup successful (%.6f ent-per-bit)", ctx->entropy_per_bit);
    ctx->state = ARDENT_RAND_STATE_READY;

    // Set initial state for profiling
    ctx->prof_min = UINT32_MAX;

    return ctx;

err:
    ardent_cleanse(ctx, sizeof(OSRAND_CTX));
    return NULL;
}

EXPORT_VISIBILITY_HIDDEN
ARDENT_RESULT stub_osrand_gather(void *stub_ctx, unsigned char *out, size_t *out_len, size_t nbits)
{
    OSRAND_CTX *ctx = (OSRAND_CTX *)stub_ctx;
    ARDENT_RESULT rv = ARDENT_R_SUCCESS;
    size_t gather_bits, gather_bytes;
    uint32_t start_us, elapsed_us;
    
    FILE* fp = NULL;
    size_t  bytes_read;

    if (ardent_trace_seed_enabled) {
        TRACE_START;
    }

#ifdef FIPS_OPTEST
    {
        const char* debug;
        debug = getenv(ENV_OPTEST_SEED_OSRAND_GATHER);
        if (debug) {
            LOG_SIMPLE_ERROR(ctx ? ctx->logging : NULL, MODULE_NAME, "Seed source 'osrand' gather failed (optest)");
            return ARDENT_R_FIPS_OPTEST;
        }
        debug = getenv(ENV_OPTEST_SEED_OSRAND_FATAL);
        if (debug) {
            LOG_SIMPLE_ERROR(ctx ? ctx->logging : NULL, MODULE_NAME, "Seed source 'osrand' gather failed (optest-fatal)");
            if (ctx) ctx->state = ARDENT_RAND_STATE_ERROR;
            return ARDENT_R_SEED_FATAL_ERROR;
        }
    }
#endif

    if (!nbits)
        return ARDENT_R_SUCCESS;

    // Validate context
    if (!ctx || !out || !out_len) {
        LOG_ARDENT_ERROR(ctx ? ctx->logging : NULL, MODULE_NAME, ARDENT_R_NULL_ARG);
        return ARDENT_R_NULL_ARG;
    }
    if (nbits < ARDENT_SECURITY_STRENGTH_BITS) {
        LOG_ARDENT_ERROR(ctx->logging, MODULE_NAME, ARDENT_R_INVALID_ARG);
        return ARDENT_R_INVALID_ARG;
    }

    // Calculate gather size
    gather_bits = seed_get_gather_sz((SEED_STUB_INFO*)ctx, nbits);
    if (!gather_bits) {
        LOG_ARDENT_ERROR(ctx->logging, MODULE_NAME, ARDENT_R_INVALID_ARG);
        return ARDENT_R_INVALID_ARG;
    }
    gather_bytes = gather_bits / 8 + (gather_bits % 8 != 0);

    if (ardent_trace_seed_enabled) {
        ardent_trace_fmt(MODULE_NAME, "%s %lu -> %lu", out?"byte":"size", nbits, gather_bits);
    }

    // Check for adequate size
    if (*out_len < gather_bytes) {
        LOG_ARDENT_ERROR(ctx->logging, MODULE_NAME, ARDENT_R_SEED_BUFFER_TOO_SMALL);
        return ARDENT_R_SEED_BUFFER_TOO_SMALL;
    }

    // Check state
    if (ctx->state != ARDENT_RAND_STATE_READY) {
        LOG_ARDENT_ERROR(ctx->logging, MODULE_NAME, ARDENT_R_SEED_NOT_READY);
        return ARDENT_R_SEED_NOT_READY;
    }

    // Get the entropy from OS
    fp = fopen(ctx->filepath, "rb");
    if (!fp) {
        rv = ARDENT_R_FILE_OPEN_ERROR;
        LOG_FORMATTED_ERROR(ctx->logging, MODULE_NAME, "Error opening file '%s' for reading seed", ctx->filepath);
        LOG_ARDENT_ERROR(ctx->logging, MODULE_NAME, rv);
        goto err;
    }

    if (ardent_profile_enabled) {
        start_us = seed_stub_profile_now_us();
    }
    bytes_read = fread(out, 1, gather_bytes, fp);
    if ((ardent_profile_enabled)) {
        seed_stub_profile_update((SEED_STUB_INFO *)ctx, seed_stub_profile_now_us() - start_us,
            (uint32_t)bytes_read);
    }
    if (bytes_read != gather_bytes) {
        LOG_SIMPLE_ERROR(ctx->logging, MODULE_NAME, "Seed source 'osrand' gather failed");
        if (feof(fp)) {
            rv = ARDENT_R_FILE_EOF;
            LOG_FORMATTED_ERROR(ctx->logging, MODULE_NAME, "EOF while reading file '%s'", ctx->filepath);
            LOG_ARDENT_ERROR(ctx->logging, MODULE_NAME, rv);
        }
        else if (ferror(fp)) {
            rv = ARDENT_R_FILE_ERROR;
            LOG_FORMATTED_ERROR(ctx->logging, MODULE_NAME, "Error while reading file '%s': %s", ctx->filepath, strerror(errno));
            LOG_ARDENT_ERROR(ctx->logging, MODULE_NAME, rv);
        }
        else {
            rv = ARDENT_R_FILE_UNEXPECTED;
            LOG_FORMATTED_ERROR(ctx->logging, MODULE_NAME, "Unknown error (gathered %zu, expected %zu)", bytes_read, gather_bytes);
            LOG_ARDENT_ERROR(ctx->logging, MODULE_NAME, rv);
        }
        goto err;
    }

    // Success
    fclose(fp);
    return ARDENT_R_SUCCESS;

err:
    // Close the file handle
    if (fp)
        fclose(fp);

        // If no error already set, assume a general error
    if (!rv) {
        LOG_ARDENT_ERROR(ctx->logging, MODULE_NAME, ARDENT_R_ERROR_RETRIEVING_ENTROPY);
        rv = ARDENT_R_ERROR_RETRIEVING_ENTROPY;
    }

    // Zeroize
    ardent_zeroize(out, *out_len);
    *out_len = 0;

    // Set state to ERROR only if fatal error
    if (rv == ARDENT_R_SEED_FATAL_ERROR) {
        ctx->state = ARDENT_RAND_STATE_ERROR;
    }
    return rv;
}

EXPORT_VISIBILITY_HIDDEN
uint32_t  stub_osrand_get_state(void* stub_ctx)
{
    OSRAND_CTX *ctx = (OSRAND_CTX *)stub_ctx;
    if (!ctx)
        return ARDENT_RAND_STATE_UNINITIALISED; // Value 0
    return ctx->state;
}

EXPORT_VISIBILITY_HIDDEN
const char* stub_osrand_get_name(void* stub_ctx) 
{
    OSRAND_CTX *ctx = (OSRAND_CTX *)stub_ctx;
    if (!ctx) {
        return NULL;
    }   
    return ctx->name;
}

/* ***********************************************************************************************
 * ***********************************************************************************************
 * Stub function list
 * ***********************************************************************************************
 * ***********************************************************************************************/

EXPORT_VISIBILITY_HIDDEN
const STUB_FUNCTIONS stub_osrand = {
    .new_fn = stub_osrand_new,
    .free_fn = stub_osrand_free,
    .gather_fn = stub_osrand_gather,
    .get_name_fn = stub_osrand_get_name,
    .get_state_fn = stub_osrand_get_state,
};

/* ***********************************************************************************************
 * ***********************************************************************************************
 * Stub parameters from 'ardentmodule.cnf'
 * ***********************************************************************************************
 * ***********************************************************************************************/

static ARDENT_RESULT load_params(void* prov_ctx, OSRAND_CTX *ctx)
{
    const char *bsize_str = NULL;
    const char *bcount_str = NULL;
    char        bsize_key[32];
    char        bcount_key[32];
    char        filepath_key[32];

    if (!prov_ctx)
        return ARDENT_R_NULL_ARG;

    OSSL_PARAM params[4], *p = params;
    sprintf(bsize_key, "%s.%d.%s", ARDENT_PROV_PARAM_SEED_OSRAND, ctx->idx, ARDENT_PROV_PARAM_SEED_BLOCK_SIZE);
    *p++ = OSSL_PARAM_construct_utf8_ptr(
        bsize_key,
        (char **) &bsize_str,
        sizeof(bsize_str));
    sprintf(bcount_key, "%s.%d.%s", ARDENT_PROV_PARAM_SEED_OSRAND, ctx->idx, ARDENT_PROV_PARAM_SEED_BLOCK_COUNT);
    *p++ = OSSL_PARAM_construct_utf8_ptr(
        bcount_key,
        (char **) &bcount_str,
        sizeof(bcount_str));
    sprintf(filepath_key, "%s.%d.%s", ARDENT_PROV_PARAM_SEED_OSRAND, ctx->idx, ARDENT_PROV_PARAM_SEED_FILEPATH);
    *p++ = OSSL_PARAM_construct_utf8_ptr(
        filepath_key,
        (char **) &ctx->filepath,
        sizeof(ctx->filepath));
    *p = OSSL_PARAM_construct_end();

    if (!ardent_get_core_params(prov_ctx, params)) {
        LOG_ARDENT_ERROR(ctx->logging, MODULE_NAME, ARDENT_R_CONFIG_LOOKUP_FAILURE);
        return ARDENT_R_CONFIG_LOOKUP_FAILURE;
    }

    // Check required 
    if (!ctx->filepath) {
        LOG_ARDENT_ERROR(ctx->logging, MODULE_NAME, ARDENT_R_CONFIG_PARAMETER_MISSING);
        return ARDENT_R_CONFIG_PARAMETER_MISSING;
    }
    
    // Block Size
    if (bsize_str) {
        if (!parse_uint32(bsize_str, &ctx->block_size) || ctx->block_size == 0) {
            LOG_ARDENT_ERROR(ctx->logging, MODULE_NAME, ARDENT_R_CONFIG_PARAMETER_INVALID);
            return ARDENT_R_CONFIG_PARAMETER_INVALID;
        }
    }
    else {
        LOG_ARDENT_ERROR(ctx->logging, MODULE_NAME, ARDENT_R_CONFIG_PARAMETER_MISSING);
        return ARDENT_R_CONFIG_PARAMETER_MISSING;
    }

    // Block Count
    if (bcount_str) {
        if (!parse_uint32(bcount_str, &ctx->block_count) || ctx->block_count == 0) {
            LOG_ARDENT_ERROR(ctx->logging, MODULE_NAME, ARDENT_R_CONFIG_PARAMETER_INVALID);
            return ARDENT_R_CONFIG_PARAMETER_INVALID;
        }
    }
    else {
        LOG_ARDENT_ERROR(ctx->logging, MODULE_NAME, ARDENT_R_CONFIG_PARAMETER_MISSING);
        return ARDENT_R_CONFIG_PARAMETER_MISSING;
    }

    return ARDENT_R_SUCCESS;
}

