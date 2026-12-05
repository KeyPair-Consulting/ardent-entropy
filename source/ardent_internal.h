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

#ifndef ARDENT_INTERNAL_H
#define ARDENT_INTERNAL_H
#pragma once

#include "ardent/ardent.h"  // For ARDENT_RESULT

#ifdef __cplusplus
extern "C" {
#endif

/* ************************************************************************************************
 * SEED-SOURCE descriptions and Mode
 * ***********************************************************************************************/

// Max lengths of various inputs (1MB for most)
#define MAX_ENTROPY_LEN  (1024*1024)
#define MAX_NONCE_LEN    (1024*1024)
#define MAX_ADDL_LEN     (1024*1024)
#define MAX_PERS_LEN      1024

typedef struct ardent_seeding_ctx_st ARDENT_SEEDING_CTX;

// Get a multi-line string containing a description of all the seed sources, one per line; source in ardent_seeding.c
const char* ardent_seeding_get_description(ARDENT_SEEDING_CTX *ctx);

// Get a boolean (0/1) whether entropy restrive counting (Method #1) is enabled
int ardent_seeding_get_restricted_mode(ARDENT_SEEDING_CTX *ctx);

// Retrieve the seeding service owned by a provider context.
ARDENT_SEEDING_CTX *ardent_provider_get_seeding(void *prov_ctx);

// Retrieve the provider-owned logger; the returned pointer is borrowed.
ARDENT_LOGGING_CTX *ardent_provider_get_logging(void *prov_ctx);

/* ************************************************************************************************
 * ERROR Reason strings
 * ***********************************************************************************************/

// Function to load the error strings into libcrypto 
ARDENT_RESULT ardent_set_openssl_reason_strings(void);

/* ************************************************************************************************
 * SUBSYSTEM initialization
 * ***********************************************************************************************/

// Construct context for the logging subsystem
ARDENT_LOGGING_CTX *ardent_logging_new(void *prov_ctx);

// Free after all dependent subsystems and logging users have stopped.
void ardent_logging_free(ARDENT_LOGGING_CTX *ctx);

// Initialize provider-owned seed sources and DRBG state.
ARDENT_SEEDING_CTX* ardent_seeding_new(void *prov_ctx, ARDENT_LOGGING_CTX *logging);

// Finalize provider-owned seed sources and DRBG state.
void ardent_seeding_free(ARDENT_SEEDING_CTX *ctx);

// Initialize the debug subsystem; source in debug/ardent_debug_core.c
void ardent_debug_init(void);

// Initialize immutable debug control; source in debug/debug_core.c
void ardent_debug_control_init(void *prov_ctx);

// Finalize the debug subsystem; source in debug/ardent_debug_core.c
void ardent_debug_fini(void);

#ifdef __cplusplus
}
#endif
#endif /* ARDENT_INTERNAL_H */
