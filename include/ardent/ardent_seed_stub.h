/* ************************************************************************************************
 * Copyright (C) 2022-2026 Symbiotic Systems Research, LLC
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

#ifndef ARDENT_SEEDING_H
#define ARDENT_SEEDING_H
#pragma once

#include <stddef.h>
#include "ardent/ardent.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ************************************************************************************************
 * STATE DEFINITIONS (values copied from from "openssl/evp.h")
 * ***********************************************************************************************/

# define ARDENT_RAND_STATE_UNINITIALISED    0
# define ARDENT_RAND_STATE_READY            1
# define ARDENT_RAND_STATE_ERROR            2

/* ************************************************************************************************
 * SEED Stubs
 * These is a low-level API for direct access to the seed sources, used by seed_control.c to 
 * service requests from ardent_seeding.c.  The function definitions and the container structure
 * are provided for authors to construct external seed sources.
 * ***********************************************************************************************/

/* Allocate and return an opaque context structure or NULL and error number set */
typedef void*       (*stub_new_fn)       (void* prov_ctx, uint32_t idx, ARDENT_RESULT* errnum);
/* Free only the opaque source context and source-owned resources. Stop all
 * source-created workers before returning; callback code may then be unloaded.
 */
typedef void        (*stub_free_fn)      (void* ctx);
/* Return a non-NULL, nonempty, NUL-terminated source name (e.g. "jitter" or
 * "vendor-jitter"). The string is source-owned and must remain valid while
 * the caller reads it; the caller does not free it.
 */
typedef const char* (*stub_get_name_fn)  (void* ctx);
/* Get state of the source; return BOOL if OK;  return errornum in argument of NOT OK */
typedef uint32_t    (*stub_get_state_fn) (void* ctx);
/* 
 * Gather entropy and return nbits worth of entropy in the provided 'out' array. The Stub
 * calculates how much raw entropy to gather based on the request size.  In all cases, the
 * number of gathered bytes will be returned in 'out_len'. If 'out' is NULL,
 * no gather is performed and 'out_len' receives the required buffer size.
 * With non-NULL 'out', '*out_len' on entry is the writable capacity in bytes.
 * The callback must not write beyond that capacity or report a larger length.
 * Output storage remains caller-owned: do not free, resize, retain, or access
 * it after the callback returns. On success, provide the complete raw material
 * required for nbits and report its exact byte count; incomplete gathers must
 * return an error. The provider wrapper rejects non-exact successful lengths.
 * The caller owns the length pointer as well; do not retain it after return.
 */
typedef ARDENT_RESULT (*stub_gather_fn)  (void* ctx, unsigned char* out, size_t* out_len, size_t nbits);

typedef struct stub_functions_st {
    stub_new_fn        new_fn;
    stub_free_fn       free_fn;
    stub_gather_fn     gather_fn;
    stub_get_name_fn   get_name_fn;
    stub_get_state_fn  get_state_fn;
} STUB_FUNCTIONS;

#ifdef __cplusplus
}
#endif
#endif /* ARDENT_SEEDING_H */