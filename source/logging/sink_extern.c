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

#include "ardent/ardent.h"

/*  External libraries can be disabled by compilation flags */
#ifdef ARDENT_DISABLE_EXTERNAL
EXPORT_VISIBILITY_HIDDEN
const SINK_FUNCTIONS sink_extern = {
	.new_fn = NULL,
	.free_fn = NULL,
	.name_fn = NULL,
	.level_fn = NULL,
	.write_fn = NULL,
	.write_data_fn = NULL
};
#else

#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <ctype.h>
#include <errno.h>
#include <pthread.h>

#include <dlfcn.h>

#include "ardent/ardent_names.h"

typedef struct {
	LogLevel level;
	void *hnd;
	SINK_FUNCTIONS ext_sink;
	void *ext_ctx;
	char *filepath;
	char *functions;
	const char *filename;  // Points into the owned filepath
} EXTERN_SINK_CTX;

/* ************************************************************************************************
 * ************************************************************************************************
 * CONFIGURATION
 * ************************************************************************************************
 * ***********************************************************************************************/

#include "openssl/params.h"

static ARDENT_RESULT load_params(void* prov_ctx, EXTERN_SINK_CTX *ctx)
{
	const char *level_str = NULL;
	const char *filepath_str = NULL;
	const char *functions_str = NULL;
	OSSL_PARAM params[4], *p = params;

	// Set parameters for lookup
	*p++ = OSSL_PARAM_construct_utf8_ptr(
		ARDENT_PROV_PARAM_LOG_EXTERN_FILEPATH,
		(char **) &filepath_str,
		sizeof(filepath_str));	
	*p++ = OSSL_PARAM_construct_utf8_ptr(
		ARDENT_PROV_PARAM_LOG_EXTERN_FUNCTIONS,
		(char **) &functions_str,
		sizeof(functions_str));
	*p++ = OSSL_PARAM_construct_utf8_ptr(
		ARDENT_PROV_PARAM_LOG_EXTERN_LEVEL,
		(char **) &level_str,
		sizeof(level_str));
	*p = OSSL_PARAM_construct_end();

	// Lookup
	if (!ardent_get_core_params(prov_ctx, params)) {
        return ARDENT_R_CONFIG_LOOKUP_FAILURE;
	}

	if (!filepath_str || !*filepath_str || !functions_str || !*functions_str)
		return ARDENT_R_NULL_ARG;
	ctx->filepath = strdup(filepath_str);
	ctx->functions = strdup(functions_str);
	if (!ctx->filepath || !ctx->functions)
		return ARDENT_R_CONFIG_LOOKUP_FAILURE;
	ctx->filename = strrchr(ctx->filepath, '/');
	ctx->filename = ctx->filename ? ctx->filename + 1 : ctx->filepath;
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
 
static void free_log_extern(void *sink_ctx)
{
	EXTERN_SINK_CTX *ctx = sink_ctx;

	if (ardent_trace_sink_enabled) {
		ardent_trace("ARDENT-SINK", __func__);
	}
	if (!ctx)
		return;
	// External callbacks must remain loaded until their instance is released.
	if (ctx->ext_ctx)
		ctx->ext_sink.free_fn(ctx->ext_ctx);
	if (ctx->hnd)
		dlclose(ctx->hnd);
	free(ctx->functions);
	free(ctx->filepath);
	ardent_free(ctx);
}

static void *new_log_extern(void* prov_ctx)
{
	EXTERN_SINK_CTX *ctx;
	const SINK_FUNCTIONS *ext_sink;
	const char *error;

	if (ardent_trace_sink_enabled) {
		ardent_trace("ARDENT-SINK", __func__);
	}
	if (!prov_ctx)
		return NULL;
	ctx = ardent_zalloc(sizeof(*ctx));
	if (!ctx)
		return NULL;
	if (load_params(prov_ctx, ctx) != ARDENT_R_SUCCESS)
		goto err;

	ctx->hnd = dlopen(ctx->filepath, RTLD_LAZY | RTLD_LOCAL);
	if (!ctx->hnd) {
		printf("DLOPEN error: %s\n", dlerror());
		goto err;
	}
	dlerror();  // Clear any previous dynamic-loader error before lookup.
	ext_sink = (const SINK_FUNCTIONS *)dlsym(ctx->hnd, ctx->functions);
	error = dlerror();
	if (error || !ext_sink) {
		printf("DLSYM error: %s\n", error ? error : "NULL function table");
		goto err;
	}
	// Validate the entire ABI before invoking any external callback.
	if (!ext_sink->new_fn || !ext_sink->free_fn || !ext_sink->name_fn ||
	    !ext_sink->level_fn || !ext_sink->write_fn || !ext_sink->write_data_fn) {
		printf("ERROR: Incomplete external log sink function table\n");
		goto err;
	}
	ctx->ext_sink = *ext_sink;
	ctx->ext_ctx = ctx->ext_sink.new_fn(prov_ctx);
	if (!ctx->ext_ctx) {
		printf("ERROR: Failed to create external log sink\n");
		goto err;
	}
	return ctx;

err:
	free_log_extern(ctx);
	return NULL;
}

static const char* get_name_extern(void *sink_ctx)
{
	const EXTERN_SINK_CTX *ctx = sink_ctx;
	return ctx->filename;
}

static LogLevel get_level_extern(void *sink_ctx)
{
	const EXTERN_SINK_CTX *ctx = sink_ctx;
	LogLevel external_level = ctx->ext_sink.level_fn(ctx->ext_ctx);
	return ctx->level < external_level ? ctx->level : external_level;
}

static void write_log_extern(void *sink_ctx, LogLevel level, const char* module, const char* fmt, va_list args)
{
	const EXTERN_SINK_CTX *ctx = sink_ctx;

	if (ardent_trace_sink_enabled) {
		ardent_trace("ARDENT-SINK", __func__);
	}
	if (!ctx || level > get_level_extern(sink_ctx) || !fmt)
		return;
	ctx->ext_sink.write_fn(ctx->ext_ctx, level, module, fmt, args);
	return;
}

static void write_log_data_extern(void *sink_ctx, LogLevel level, const char* module, const char* label, unsigned char *bytes, size_t bytes_len)
{
	const EXTERN_SINK_CTX *ctx = sink_ctx;

	if (ardent_trace_sink_enabled) {
		ardent_trace("ARDENT-SINK", __func__);
	}
	if (!ctx || level > get_level_extern(sink_ctx) || (!bytes && bytes_len))
		return;
	ctx->ext_sink.write_data_fn(ctx->ext_ctx, level, module, label, bytes, bytes_len);
	return;
}

EXPORT_VISIBILITY_HIDDEN
const SINK_FUNCTIONS sink_extern = {
	.new_fn = &new_log_extern,
	.free_fn = &free_log_extern,
	.name_fn = &get_name_extern,
	.level_fn = &get_level_extern,
	.write_fn = &write_log_extern,
	.write_data_fn = &write_log_data_extern
};

#endif /* ARDENT_DISABLE_EXTERNAL */