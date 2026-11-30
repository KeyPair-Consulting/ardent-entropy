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
} STDERR_SINK_CTX;

/* ************************************************************************************************
 * ************************************************************************************************
 * CONFIGURATION
 * ************************************************************************************************
 * ***********************************************************************************************/

#include "openssl/params.h"

static ARDENT_RESULT load_params(void* prov_ctx, STDERR_SINK_CTX *ctx)
{
	const char *level_str = NULL;
	OSSL_PARAM params[2], *p = params;

	// Set parameters for lookup
	*p++ = OSSL_PARAM_construct_utf8_ptr(
		ARDENT_PROV_PARAM_LOG_STDERR_LEVEL,
		(char **) &level_str,
		sizeof(level_str));
	*p = OSSL_PARAM_construct_end();

	// Lookup
	if (!ardent_get_core_params(prov_ctx, params))
		return ARDENT_R_CONFIG_LOOKUP_FAILURE;

	// It's OK if this key isn't present -- default to 'ERROR'
	if (level_str)
		ctx->level = read_log_level_string(level_str);
	else 
		ctx->level = LOG_LVL_ERR;

	return ARDENT_R_SUCCESS;
}
 
/* ************************************************************************************************
 * ************************************************************************************************
 * SINK Functions
 * ************************************************************************************************
 * ***********************************************************************************************/
 
static void *new_log_stderr(void* prov_ctx)
{
	STDERR_SINK_CTX *ctx;

	if (ardent_trace_sink_enabled) {
		ardent_trace("ARDENT-SINK", __func__);
	}
	if (!prov_ctx)
		return NULL;
	ctx = ardent_zalloc(sizeof(*ctx));
	if (!ctx)
		return NULL;
	if (load_params(prov_ctx, ctx) != ARDENT_R_SUCCESS) {
		ardent_free(ctx);
		return NULL;
	}
	return ctx;
}

static void free_log_stderr(void *sink_ctx)
{
	if (ardent_trace_sink_enabled) {
		ardent_trace("ARDENT-SINK", __func__);
	}
	ardent_free(sink_ctx);
}

static const char* get_name_stderr(void *sink_ctx)
{
	(void)sink_ctx;
	return "STDERR";
}

static LogLevel get_level_stderr(void *sink_ctx)
{
	const STDERR_SINK_CTX *ctx = sink_ctx;
	return ctx->level;
}

static void write_log_stderr(void *sink_ctx, LogLevel level, const char* module, const char* fmt, va_list args)
{
	const STDERR_SINK_CTX *ctx = sink_ctx;
	char *msg;

	if (ardent_trace_sink_enabled) {
		ardent_trace("ARDENT-SINK", __func__);
	}
	if (!ctx || level > ctx->level || !fmt)
        return;
	if (vasprintf(&msg, fmt, args) < 0)
		msg = (char *)alloc_msg;
	fprintf(stderr, "%s%s%s\n", module?module:"", module?": ":"", msg);
	if (msg != alloc_msg)
		free(msg);
}

static void write_log_data_stderr(void *sink_ctx, LogLevel level, const char* module, const char* label, unsigned char *bytes, size_t bytes_len)
{
	const STDERR_SINK_CTX *ctx = sink_ctx;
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

EXPORT_VISIBILITY_HIDDEN
const SINK_FUNCTIONS sink_stderr = {
	.new_fn = &new_log_stderr,
	.free_fn = &free_log_stderr,
	.name_fn = &get_name_stderr,
	.level_fn = &get_level_stderr,
	.write_fn = &write_log_stderr,
	.write_data_fn = &write_log_data_stderr
};

