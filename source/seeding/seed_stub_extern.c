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

/*  External libraries can be disabled by compilation flags */
#ifdef ARDENT_DISABLE_EXTERNAL
EXPORT_VISIBILITY_HIDDEN
const STUB_FUNCTIONS stub_extern = {
    .new_fn = NULL,
    .free_fn = NULL,
    .gather_fn = NULL,
    .get_name_fn = NULL,
    .get_state_fn = NULL,
};
#else

#include "openssl/params.h"
#include <unistd.h>
#include <string.h>
#include <stdint.h>
#include <stdio.h>
#include <errno.h>
#include <dlfcn.h>

/* ************************************************************************************************
 * ***********************************************************************************************
 * Definitions, declarations, and context structure
 * ***********************************************************************************************
 * ***********************************************************************************************/

#define MODULE_NAME "SEED-EXTERN"
static const char *base_name = "EXTERNAL";

typedef struct {
    COMMON_STUB_INFO  // See seed_sources.h

    // Source-specific parameters
    const char     *validated;
    const char     *filepath;
    const char     *symbol;
    STUB_FUNCTIONS *ext_stub;
    void           *ext_ctx;
    void           *hnd;
} EXTERNAL_CTX;

static ARDENT_RESULT load_params(void* prov_ctx, EXTERNAL_CTX *ctx);

static const char* filename_from_pathname(EXTERNAL_CTX* ctx);

/* ************************************************************************************************
 * ***********************************************************************************************
 * Stub functions
 * ***********************************************************************************************
 * ***********************************************************************************************/

EXPORT_VISIBILITY_HIDDEN
void stub_extern_free(void *stub_ctx)
{
    EXTERNAL_CTX *ctx = (EXTERNAL_CTX *)stub_ctx;

    if (ardent_trace_seed_enabled) {
        TRACE_START;
    }

    if (!ctx)
        return;

    if (ctx->ext_stub && ctx->ext_stub->free_fn)
        ctx->ext_stub->free_fn(ctx->ext_ctx);

    if (ctx->hnd && dlclose(ctx->hnd)) {
        printf("DLCLOSE error: %s\n", dlerror());
    }

    ardent_log(ctx->logging, LOG_LVL_INFO, MODULE_NAME, "Seed source 'external' shutdown successful");
    ardent_cleanse(ctx, sizeof(EXTERNAL_CTX));
}

EXPORT_VISIBILITY_HIDDEN
void* stub_extern_new(void* prov_ctx, uint32_t idx, ARDENT_RESULT *errnum)
{
    ARDENT_LOGGING_CTX *logging = prov_ctx ? ardent_provider_get_logging(prov_ctx) : NULL;
    EXTERNAL_CTX *ctx;
    ARDENT_RESULT rv = ARDENT_R_SUCCESS;
    size_t full_entropy_sz;
    const char *source_name;
    int len;

    if (ardent_trace_seed_enabled) {
        TRACE_START;
    }

#ifdef FIPS_OPTEST
    {
        const char* debug = getenv(ENV_OPTEST_SEED_EXTERN_NEW);
        if (debug) {
            if (errnum) *errnum = ARDENT_R_FIPS_OPTEST;
            return NULL;
        }
    }
#endif

    // Allocate for source context
    ctx = ardent_zalloc(sizeof(EXTERNAL_CTX));
    if (ctx == NULL) {
        LOG_SIMPLE_ERROR(logging, MODULE_NAME, "Seed source 'external' failed startup (malloc)");
        if (errnum) *errnum = ARDENT_R_MALLOC_FAIL;
        return NULL;
    }
    ctx->logging = logging;
    ctx->idx = idx;

    // Pull runtime configuration from params
    if ((rv = load_params(prov_ctx, ctx)) != ARDENT_R_SUCCESS) {
        LOG_SIMPLE_ERROR(logging, MODULE_NAME, "Seed source 'external' failed startup (load params)");
        if (errnum) *errnum = rv;
        goto err;        
    }

    // Set entropy factors
    if (ctx->block_size == 0 || ctx->block_count == 0 ||
        ctx->block_size > SIZE_MAX / ctx->block_count) { 
        LOG_SIMPLE_ERROR(logging, MODULE_NAME, "Seed source 'external' failed startup (block size overflow)");
        if (errnum) *errnum = ARDENT_R_INVALID_ARG;
        goto err;
    }
    full_entropy_sz = (size_t)ctx->block_size * (size_t)ctx->block_count;
    if (full_entropy_sz < ARDENT_SECURITY_STRENGTH_BITS) {
        LOG_SIMPLE_ERROR(logging, MODULE_NAME, "Seed source 'external' failed startup (block size check)");
        if (errnum) *errnum = ARDENT_R_INVALID_ARG;
        goto err;        
    }
    ctx->full_entropy = (ARDENT_SECURITY_STRENGTH_BITS == full_entropy_sz);
    if (!ctx->full_entropy)
        ctx->entropy_per_bit = (double) ARDENT_SECURITY_STRENGTH_BITS / (double) full_entropy_sz;
    
    // Initialize source
    // ctx->filepath and ctx->symbol are guaranteed to have values, from load_params
    ctx->hnd = dlopen(ctx->filepath, RTLD_LAZY | RTLD_LOCAL);
    if (!ctx->hnd) {
        LOG_FORMATTED_ERROR(logging, MODULE_NAME, "DLOPEN error: %s", dlerror());
        if (errnum) *errnum = ARDENT_R_EXTERN_LOAD_FAILURE;
        goto err;
    }
    ctx->ext_stub = (STUB_FUNCTIONS*) dlsym(ctx->hnd, ctx->symbol);
    if (!ctx->ext_stub) {
        LOG_FORMATTED_ERROR(logging, MODULE_NAME, "DLSYM error: %s", dlerror());
        if (errnum) *errnum = ARDENT_R_EXTERN_LOAD_FAILURE;
        goto err;
    }
    if (!ctx->ext_stub->new_fn || 
        !ctx->ext_stub->gather_fn || 
        !ctx->ext_stub->free_fn || 
        !ctx->ext_stub->get_name_fn ||
        !ctx->ext_stub->get_state_fn) {
        LOG_SIMPLE_ERROR(logging, MODULE_NAME, "Seed source 'external' failed startup (missing required functions)");
        if (errnum) *errnum = ARDENT_R_EXTERN_LOAD_FAILURE;
        goto err;
    }

    // Call new on the stub
    ctx->ext_ctx = ctx->ext_stub->new_fn(prov_ctx, idx, errnum);
    if (!ctx->ext_ctx) {
        LOG_SIMPLE_ERROR(logging, MODULE_NAME, "Seed source 'external' failed startup (new_fn)");
        // errnum set
        goto err;
    }

    // Set name
    source_name = ctx->ext_stub->get_name_fn(ctx->ext_ctx);
    if (!source_name || source_name[0] == '\0') {
        LOG_SIMPLE_ERROR(logging, MODULE_NAME, "Seed source 'external' failed startup (invalid source name)");
        if (errnum) *errnum = ARDENT_R_SEED_INIT_FAIL;
        goto err;
    }
    len = snprintf(ctx->name, sizeof(ctx->name),
                "%s (%s)",
                base_name,
                source_name);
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

    // Start initialized
    ardent_log(logging, LOG_LVL_INFO, MODULE_NAME, "Seed source 'external' startup successful");
    ctx->state = ARDENT_RAND_STATE_READY;

    // Set initial state for profiling
    ctx->prof_min = UINT32_MAX;

    return ctx;

err:
    if (ctx) {
        if (ctx->ext_ctx)
            ctx->ext_stub->free_fn(ctx->ext_ctx);
        if (ctx->hnd)
            dlclose(ctx->hnd);
    }
    ardent_cleanse(ctx, sizeof(EXTERNAL_CTX));
    return NULL;
}

EXPORT_VISIBILITY_HIDDEN
ARDENT_RESULT stub_extern_gather(void *stub_ctx, unsigned char *out, size_t *out_len, size_t nbits)
{
    EXTERNAL_CTX *ctx = (EXTERNAL_CTX *)stub_ctx;
    ARDENT_RESULT rv = ARDENT_R_SUCCESS;
    size_t out_capacity = 0;
    size_t returned_len;
    size_t gather_bits, gather_bytes;
    uint32_t start_us;

    if (ardent_trace_seed_enabled) {
        TRACE_START;
    }

#ifdef FIPS_OPTEST
    {
        const char* debug;
        debug = getenv(ENV_OPTEST_SEED_EXTERN_GATHER);
        if (debug) {
            LOG_SIMPLE_ERROR(ctx ? ctx->logging : NULL, MODULE_NAME, "Seed source 'external' gather failed (optest)");
            return ARDENT_R_FIPS_OPTEST;
        }
        debug = getenv(ENV_OPTEST_SEED_EXTERN_FATAL);
        if (debug) {
            LOG_SIMPLE_ERROR(ctx ? ctx->logging : NULL, MODULE_NAME, "Seed source 'external' gather failed (optest-fatal)");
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

    // Cache the requested output size
    out_capacity = *out_len;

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

    // Get the entropy from the external source (with profiling)
    if (ardent_profile_enabled) {
        start_us = seed_stub_profile_now_us();
    }
    returned_len = gather_bytes;
    rv = ctx->ext_stub->gather_fn(ctx->ext_ctx, out, &returned_len, nbits);
    if (rv) {
        LOG_SIMPLE_ERROR(ctx->logging, MODULE_NAME, "Seed source 'external' gather failed");
        LOG_ARDENT_ERROR(ctx->logging, MODULE_NAME, rv);
        goto err;
    }

    if (returned_len != gather_bytes) {
        rv = ARDENT_R_ERROR_RETRIEVING_ENTROPY;
        LOG_SIMPLE_ERROR(ctx->logging, MODULE_NAME,
                         "Seed source 'external' returned an unexpected gather length");
        LOG_ARDENT_ERROR(ctx->logging, MODULE_NAME, rv);
        goto err;
    }

    // Success
    *out_len = returned_len;
    if (ardent_profile_enabled) {
        seed_stub_profile_update((SEED_STUB_INFO *)ctx, seed_stub_profile_now_us() - start_us,
            (uint32_t)returned_len);
    }
    return ARDENT_R_SUCCESS;

err:
    // If no error already set, assume a general error
    if (!rv) {
        LOG_ARDENT_ERROR(ctx->logging, MODULE_NAME, ARDENT_R_ERROR_RETRIEVING_ENTROPY);
        rv = ARDENT_R_ERROR_RETRIEVING_ENTROPY;
    }

    // Zeroize
    ardent_zeroize(out, out_capacity);
    *out_len = 0;

    // Set state to ERROR only if fatal error
    if (rv == ARDENT_R_SEED_FATAL_ERROR) {
        ctx->state = ARDENT_RAND_STATE_ERROR;
    }
    return rv;
}

EXPORT_VISIBILITY_HIDDEN
uint32_t stub_extern_get_state(void* stub_ctx)
{
    EXTERNAL_CTX *ctx = (EXTERNAL_CTX *)stub_ctx;
    if (ardent_trace_seed_enabled) {
        TRACE_START;
    }
    if (!ctx || ctx->state == ARDENT_RAND_STATE_ERROR)
        return ARDENT_RAND_STATE_ERROR;
    return ctx->ext_stub->get_state_fn(ctx->ext_ctx);
}

EXPORT_VISIBILITY_HIDDEN
const char* stub_extern_get_name(void* stub_ctx) 
{
    EXTERNAL_CTX *ctx = (EXTERNAL_CTX *)stub_ctx;
    if (!ctx) {
        return NULL;
    }   
    return ctx->name;
}

/* ***********************************************************************************************
 * ***********************************************************************************************
 * Stub Function list
 * ***********************************************************************************************
 * ***********************************************************************************************/

EXPORT_VISIBILITY_HIDDEN
const STUB_FUNCTIONS stub_extern = {
    .new_fn = stub_extern_new,
    .free_fn = stub_extern_free,
    .gather_fn = stub_extern_gather,
    .get_name_fn = stub_extern_get_name,
    .get_state_fn = stub_extern_get_state,
};

/* ***********************************************************************************************
 * ***********************************************************************************************
 * Stub parameters from 'ardentmodule.cnf'
 * ***********************************************************************************************
 * ***********************************************************************************************/

static uint32_t load_params(void* prov_ctx, EXTERNAL_CTX *ctx)
{
    const char *bsize_str = NULL;
    const char *bcount_str = NULL;
    char        bsize_key[32];
    char        bcount_key[32];
    char        filepath_key[32];
    char        symbol_key[32];

    if (!prov_ctx)
        return ARDENT_R_NULL_ARG;

    OSSL_PARAM params[5], *p = params;
    sprintf(bsize_key, "%s.%d.%s", ARDENT_PROV_PARAM_SEED_EXTERN, ctx->idx, ARDENT_PROV_PARAM_SEED_BLOCK_SIZE);
    *p++ = OSSL_PARAM_construct_utf8_ptr(
        bsize_key,
        (char **) &bsize_str,
        sizeof(bsize_str));
    sprintf(bcount_key, "%s.%d.%s", ARDENT_PROV_PARAM_SEED_EXTERN, ctx->idx, ARDENT_PROV_PARAM_SEED_BLOCK_COUNT);
    *p++ = OSSL_PARAM_construct_utf8_ptr(
        bcount_key,
        (char **) &bcount_str,
        sizeof(bcount_str));
    sprintf(filepath_key, "%s.%d.%s", ARDENT_PROV_PARAM_SEED_EXTERN, ctx->idx, ARDENT_PROV_PARAM_SEED_FILEPATH);
    *p++ = OSSL_PARAM_construct_utf8_ptr(
        filepath_key,
        (char **) &ctx->filepath,
        sizeof(ctx->filepath));
    sprintf(symbol_key, "%s.%d.%s", ARDENT_PROV_PARAM_SEED_EXTERN, ctx->idx, ARDENT_PROV_PARAM_SEED_FUNCTIONS);
    *p++ = OSSL_PARAM_construct_utf8_ptr(
        symbol_key,
        (char **) &ctx->symbol,
        sizeof(ctx->symbol));
    *p = OSSL_PARAM_construct_end();

    if (!ardent_get_core_params(prov_ctx, params)) {
        LOG_ARDENT_ERROR(ctx->logging, MODULE_NAME, ARDENT_R_CONFIG_LOOKUP_FAILURE);
        return ARDENT_R_CONFIG_LOOKUP_FAILURE;
    }

    // Check required 
    if (!ctx->filepath || !ctx->symbol) {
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

static const char* filename_from_pathname(EXTERNAL_CTX* ctx)
{
    char* ptr = strrchr(ctx->filepath, '/');
    if (ptr) ptr++;
    return (const char*) ptr;
}

#endif /* ARDENT_DISABLE_EXTERNAL */
