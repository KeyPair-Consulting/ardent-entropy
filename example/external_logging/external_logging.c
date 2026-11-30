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

#define __STDC_WANT_LIB_EXT2__ 1  // Define you want TR 24731-2:2010 extensions
#define _GNU_SOURCE

#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <ctype.h>
#include <errno.h>
#include <pthread.h>

#include "ardent/ardent.h"
#include "ardent/ardent_names.h"

static const char alloc_msg[] = "Memory allocation error writing log entry";

typedef struct {
	LogLevel level;
	int my_custom_int;
} EXAMPLE_SINK_CTX;

/* ************************************************************************************************
 * ************************************************************************************************
 * CONFIGURATION
 * ************************************************************************************************
 * ***********************************************************************************************/

#include "openssl/params.h"

static ARDENT_RESULT load_params(void* prov_ctx, EXAMPLE_SINK_CTX *ctx)
{
	// OpenSSL parameters must be read initially as a string.
	// Create one for each configuration option
	const char *level_str = NULL;
	const char *custom_str = NULL;

	// Create parameter array
	OSSL_PARAM params[3], *p = params;
	*p++ = OSSL_PARAM_construct_utf8_ptr(
		ARDENT_PROV_PARAM_LOG_EXTERN_LEVEL,
		(char **) &level_str,
		sizeof(level_str));
	*p++ = OSSL_PARAM_construct_utf8_ptr(
		"logging.extern.custom-int",  // Parameters must use dashes '-' not underscores '_'
		(char **) &custom_str,
		sizeof(custom_str));
	*p = OSSL_PARAM_construct_end();

	// Retrieve the parameters from 'ardentmodule.cnf'
	if (!ardent_get_core_params(prov_ctx, params))
		return ARDENT_R_CONFIG_LOOKUP_FAILURE;

	// Missing level defaults to ERROR, matching the built-in sinks.
	if (level_str)
		ctx->level = read_log_level_string(level_str);
	else
		ctx->level = LOG_LVL_ERR;

	// It's OK if this key isn't present -- it's already defaulted to zero
	if (custom_str)
		ctx->my_custom_int = atoi(custom_str);

	return ARDENT_R_SUCCESS;
}
 
/* ************************************************************************************************
 * ************************************************************************************************
 * SINK Functions
 * ************************************************************************************************
 * ***********************************************************************************************/
 
static void *new_log_example(void* prov_ctx)
{
	EXAMPLE_SINK_CTX *ctx;

	if (!prov_ctx)
		return NULL;
	ctx = ardent_zalloc(sizeof(*ctx));
	if (!ctx)
		return NULL;
	if (load_params(prov_ctx, ctx) != ARDENT_R_SUCCESS) {
		ardent_free(ctx);
		return NULL;
	}
	
	// Initialize data structures based on configuration settings
	ctx->my_custom_int = !!ctx->my_custom_int;  // Force to 0/1 boolean

	return ctx;
}

static void free_log_example(void *sink_ctx)
{
	ardent_free(sink_ctx);
}

static const char* get_name_example(void *sink_ctx)
{
	(void)sink_ctx;
	return "EXAMPLE";
}

static LogLevel get_level_example(void *sink_ctx)
{
	const EXAMPLE_SINK_CTX *ctx = sink_ctx;
	return ctx->level;
}

static void write_log_example(void *sink_ctx, LogLevel level, const char* module, const char* fmt, va_list args)
{
	const EXAMPLE_SINK_CTX *ctx = sink_ctx;
	char *msg;

	if (!ctx || level > ctx->level || !fmt)
        return;
	if (vasprintf(&msg, fmt, args) < 0)
		msg = (char *)alloc_msg;
	fprintf(stderr, "%s%s%s\n", module?module:"", module?": ":"", msg);
	if (msg != alloc_msg)
		free(msg);
}

static void write_log_data_example(void *sink_ctx, LogLevel level, const char* module, const char* label, unsigned char *bytes, size_t bytes_len)
{
	const EXAMPLE_SINK_CTX *ctx = sink_ctx;
	char *msg;
	char hex[68] = "";  // At most 32 bytes, an ellipsis, and a terminator
	size_t idx, i;

	if (!ctx || level > ctx->level || (!bytes && bytes_len))
		return;
	if (bytes_len > 32) {
		// Long buffers
		for (i=0, idx=0; i<16; ++i, idx += 2) {
			sprintf(hex+idx, "%02X", (unsigned int)bytes[i]);
		}
		sprintf(hex+idx, "...");
		for (i=bytes_len-16, idx+=3; i<bytes_len; ++i, idx += 2) {
			sprintf(hex+idx, "%02X", (unsigned int)bytes[i]);
		}
	}
	else {
		// Short buffers
		for (i=0, idx=0; i<bytes_len; ++i, idx += 2) {
			sprintf(hex+idx, "%02X", (unsigned int)bytes[i]);
		}
	}
	if (asprintf(&msg, "%s%s%s [%04zu] : %s", module?module:"",
	             module?": ":"", label?label:"", bytes_len, hex) < 0)
		return;
	fprintf(stderr, "%s\n", msg);  // EOL because this is stderr and we need to advance the cursor
	free(msg);
    return;
}

const SINK_FUNCTIONS sink_example = {
	.new_fn = &new_log_example,
	.free_fn = &free_log_example,
	.name_fn = &get_name_example,
	.level_fn = &get_level_example,
	.write_fn = &write_log_example,
	.write_data_fn = &write_log_data_example
};

