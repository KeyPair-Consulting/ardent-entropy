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
/*
 * DEVELOPER'S NOTE:
 * There is a bizarre bug wherein the call to the new_fn of the first sink causes a SEGFAULT.
 * This happens because of ASLR (Address Space Layout Randomization).  This was determined because 
 * the code will SEGFAULT when run from the console, but will compelete normally when run under GDB.  
 * If you run "set disable-randomization off" in GDB before execution, the SEGFAULT will occur.
 * 
 * Further research yields that the first sink to be COMPILED (first in the CMakeLists.txt) is
 * always the one that fails, regardless of its startup order in the init() function here.
 * 
 * The solution that worked is:
 * 1) Create a dummy sink that does nothing.  Make sure it is compiled first
 * 2) Access each sink's new_fn() pointer BEFORE calling it; access by printing it to /dev/null
 * 
 * DO NOT CHANGE THIS UNLESS YOU THOROUGHLY REGRESSION TEST THE NEW CODE!
 */

#define __STDC_WANT_LIB_EXT2__ 1  // Define you want TR 24731-2:2010 extensions
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/params.h>

#include "internal/thread_arch.h"

#include "ardent/ardent.h"
#include "ardent/ardent_names.h"
#include "../ardent_internal.h"

/* ************************************************************************************************
 * ************************************************************************************************
 * DEFINITIONS
 * ************************************************************************************************
 * ***********************************************************************************************/

static const char *const level_strings[] = { "FATAL", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG" };

typedef struct log_sink_st {
	/* The name belongs to the sink instance and remains valid until free_fn. */
	const char           *name;
	const SINK_FUNCTIONS *fn;
	void                 *ctx;
} LOG_SINK;

#define MAX_SINK_COUNT 4
struct ardent_logging_ctx_st {
	LOG_SINK sinks[MAX_SINK_COUNT];
	size_t sink_count;
	CRYPTO_MUTEX *mutex;
};

/* ************************************************************************************************
 * ************************************************************************************************
 * "PUBLIC" functions
 * ************************************************************************************************
 * ***********************************************************************************************/

/* Private registration: called only while constructing an unpublished logger. */
static ARDENT_RESULT ardent_log_add_sink(ARDENT_LOGGING_CTX *ctx,
						   const SINK_FUNCTIONS *funcs, void *prov_ctx,
						   ARDENT_RESULT startup_error)
{
	LOG_SINK *sink;

	if (ardent_trace_sink_enabled) {
		ardent_trace("ARDENT-SINK", __func__);
	}

	if (!funcs || 
		!funcs->new_fn ||
		!funcs->free_fn ||
		!funcs->name_fn ||
		!funcs->level_fn ||
		!funcs->write_fn ||
		!funcs->write_data_fn) {
		return ARDENT_R_INVALID_ARG;
	}

	if (ctx->sink_count == MAX_SINK_COUNT)
		return ARDENT_R_NO_SLOTS;
	sink = &ctx->sinks[ctx->sink_count];
	sink->ctx = funcs->new_fn(prov_ctx);
	if (!sink->ctx) {
		return startup_error;
	}
	sink->fn = funcs;
	sink->name = funcs->name_fn(sink->ctx);
	if (!sink->name) {
		funcs->free_fn(sink->ctx);
		return ARDENT_R_INVALID_ARG;
	}
	ctx->sink_count++;
	if (ardent_trace_sink_enabled)
		ardent_trace_fmt("ARDENT-SINK", "Adding log sink '%s' to slot #%d",
						 sink->name, (int)(ctx->sink_count - 1));
	return ARDENT_R_SUCCESS;
}

EXPORT_VISIBILITY_DEFAULT
LogLevel read_log_level_string(const char *level)
{
	if (level) {
		if ((strcasecmp(level, "FATAL") == 0) || 
			(strcasecmp(level, "EMERG") == 0) ||
			(strcasecmp(level, "EMERGENCY") == 0))
			return LOG_LVL_FATAL;
		else if (strcasecmp(level, "ALERT") == 0)
			return LOG_LVL_ALERT;
		else if ((strcasecmp(level, "CRIT") == 0) || (strcasecmp(level, "CRITICAL") == 0))
			return LOG_LVL_CRIT;
		else if ((strcasecmp(level, "ERR") == 0) || (strcasecmp(level, "ERROR") == 0))
			return LOG_LVL_ERR;
		else if ((strcasecmp(level, "WARN") == 0) || (strcasecmp(level, "WARNING") == 0))
			return LOG_LVL_WARN;
		else if (strcasecmp(level, "NOTICE") == 0)
			return LOG_LVL_NOTICE;
		else if (strcasecmp(level, "INFO") == 0)
			return LOG_LVL_INFO;
		else if (strcasecmp(level, "DEBUG") == 0)
			return LOG_LVL_DEBUG;
	}
	return LOG_LVL_FATAL;
}

const char*  get_log_level_string(LogLevel level)
{
	if (LEVEL_IN_RANGE(level))
		return level_strings[level];
	else
		return "Requested level is out of range.";
}

static ARDENT_RESULT load_params(void *prov_ctx,
		unsigned int *activate_syslog, unsigned int *activate_stderr,
		unsigned int *activate_extern);

extern const SINK_FUNCTIONS sink_dummy;
extern const SINK_FUNCTIONS sink_syslog;
extern const SINK_FUNCTIONS sink_stderr;
#ifndef ARDENT_DISABLE_EXTERNAL
extern const SINK_FUNCTIONS sink_extern;
#endif

EXPORT_VISIBILITY_HIDDEN
int ardent_handle_aslr_preaccess(void)
{
	FILE *devnull;
	int preaccess_failed = 0;

	/*
	 * ASLR workaround invariant:
	 * The dummy sink is intentionally not a caller-visible sink. It exists
	 * only to preserve the startup pointer-preaccess workaround documented
	 * above. Keep its callback table complete and unchanged; every real sink
	 * pointer must also be valid before preaccess output is attempted.
	 */
	if (!sink_dummy.new_fn || !sink_dummy.free_fn || !sink_dummy.name_fn ||
		!sink_dummy.level_fn || !sink_dummy.write_fn || !sink_dummy.write_data_fn)
		return 0;
	if (!sink_syslog.new_fn || !sink_stderr.new_fn)
		return 0;
#ifndef ARDENT_DISABLE_EXTERNAL
	if (!sink_extern.new_fn)
		return 0;
#endif

	// BUGFIX: Pre-access the sink pointers to avoid bizarre SEGFAULT with ASLR relocation
#ifdef _WIN32
	devnull = fopen("NUL", "w");
#else
	devnull = fopen("/dev/null", "w");
#endif
	if (!devnull)
		return 0;

	/*
	 * Preserve observable pointer accesses. The volatile local addresses force
	 * the callback tables and constructors to remain externally visible to the
	 * startup workaround rather than allowing a compiler to optimize them away.
	 */
	{
		volatile const void *dummy_table = (const void *)&sink_dummy;
		volatile const void *dummy_constructor = (const void *)sink_dummy.new_fn;
		if (!dummy_table || !dummy_constructor)
			preaccess_failed = 1;
		if (fprintf(devnull, "DUMMY : %p : %p\n", (void *)dummy_table,
				(void *)dummy_constructor) < 0)
			preaccess_failed = 1;
	}
	if (fprintf(devnull, "SYSLOG: %p : %p\n", (void *)&sink_syslog,
			(void *)sink_syslog.new_fn) < 0)
		preaccess_failed = 1;
	if (fprintf(devnull, "STDERR: %p : %p\n", (void *)&sink_stderr,
			(void *)sink_stderr.new_fn) < 0)
		preaccess_failed = 1;
#ifndef ARDENT_DISABLE_EXTERNAL
	if (fprintf(devnull, "EXTERN: %p : %p\n", (void *)&sink_extern,
			(void *)sink_extern.new_fn) < 0)
		preaccess_failed = 1;
#endif
	if (fclose(devnull) != 0)
		preaccess_failed = 1;

	return preaccess_failed ? 0 : 1;
}


EXPORT_VISIBILITY_HIDDEN
ARDENT_LOGGING_CTX *ardent_logging_new(void *prov_ctx)
{
	ARDENT_LOGGING_CTX *ctx = NULL;
	ARDENT_RESULT rv = ARDENT_R_CONFIG_LOOKUP_FAILURE;
	unsigned int activate_syslog = 0, activate_stderr = 0, activate_extern = 0;
	int any_requested, any_started;

	if (ardent_trace_sink_enabled) {
		ardent_trace("ARDENT-SINK", __func__);
	}

	if (!prov_ctx) {
		rv = ARDENT_R_NULL_ARG;
		goto err;
	}
	ctx = ardent_zalloc(sizeof(*ctx));
	if (!ctx) {
		rv = ARDENT_R_MALLOC_FAIL;
		goto err;
	}
	ctx->mutex = ossl_crypto_mutex_new();
	if (!ctx->mutex) {
		rv = ARDENT_R_MUTEX_FAIL_START;
		goto err;
	}
	rv = load_params(prov_ctx, &activate_syslog,
			&activate_stderr, &activate_extern);
	if (rv != ARDENT_R_SUCCESS)
		goto err;

	// Handle ASLR bug by pre-accessing each sink's pointers before actual usage
	if (!ardent_handle_aslr_preaccess()) {
		rv = ARDENT_R_LOG_BUGFIX_FAIL;
		goto err;
	}

	/* Attempt every requested sink before deciding whether startup succeeded. */
	any_requested = activate_syslog || activate_stderr || activate_extern;
	if (activate_syslog) {
		rv = ardent_log_add_sink(ctx, &sink_syslog, prov_ctx,
				ARDENT_R_CONFIG_LOOKUP_FAILURE);
		if (rv != ARDENT_R_SUCCESS) {
			printf("ERROR: Log sink 'SYSLOG' could not load properly: %s\n", ardent_get_reason_string(rv));
			ERR_raise_data(ERR_LIB_ARDENT, rv, "Log sink 'SYSLOG' startup failed");
		}
	}
	if (activate_stderr) {
		rv = ardent_log_add_sink(ctx, &sink_stderr, prov_ctx,
				ARDENT_R_CONFIG_LOOKUP_FAILURE);
		if (rv != ARDENT_R_SUCCESS) {
			printf("ERROR: Log sink 'STDERR' could not load properly: %s\n", ardent_get_reason_string(rv));
			ERR_raise_data(ERR_LIB_ARDENT, rv, "Log sink 'STDERR' startup failed");
		}
	}
	if (activate_extern) {
#ifndef ARDENT_DISABLE_EXTERNAL
		rv = ardent_log_add_sink(ctx, &sink_extern, prov_ctx,
				ARDENT_R_EXTERN_LOAD_FAILURE);
#else
		rv = ARDENT_R_EXTERN_LOAD_FAILURE;
#endif
		if (rv != ARDENT_R_SUCCESS) {
			printf("ERROR: Log sink 'EXTERN' could not load properly: %s\n", ardent_get_reason_string(rv));
			ERR_raise_data(ERR_LIB_ARDENT, rv, "Log sink 'EXTERN' startup failed");
		}
	}
	any_started = ctx->sink_count != 0;
	if (any_requested && !any_started)
		goto err;
	return ctx;

err:
	ERR_raise(ERR_LIB_ARDENT, rv);
	ardent_logging_free(ctx);
	return NULL;
}

EXPORT_VISIBILITY_HIDDEN
void ardent_logging_free(ARDENT_LOGGING_CTX *ctx)
{
	size_t idx;

	if (ardent_trace_sink_enabled) {
		ardent_trace("ARDENT-SINK", __func__);
	}
	
	if (!ctx)
		return;
	/* The caller must stop all logging users before releasing this context. */
	if (ctx->mutex) {
		ossl_crypto_mutex_lock(ctx->mutex);
		for (idx = 0; idx < ctx->sink_count; ++idx) {
			LOG_SINK *sink = &ctx->sinks[idx];
			sink->fn->free_fn(sink->ctx);
			sink->ctx = NULL;
			sink->fn = NULL;
			sink->name = NULL;
		}
		ctx->sink_count = 0;
		ossl_crypto_mutex_unlock(ctx->mutex);
		ossl_crypto_mutex_free(&ctx->mutex);
	}
	ardent_free(ctx);
}

/* ************************************************************************************************
 * ************************************************************************************************
 * CONFIGURATION
 * ************************************************************************************************
 * ***********************************************************************************************/

static ARDENT_RESULT load_params(void *prov_ctx,
		unsigned int *activate_syslog, unsigned int *activate_stderr,
		unsigned int *activate_extern)
{
    const char *act_syslog = NULL;
    const char *act_stderr = NULL;
    const char *act_extern = NULL;

	OSSL_PARAM params[4], *p = params;
    *p++ = OSSL_PARAM_construct_utf8_ptr(
        ARDENT_PROV_PARAM_LOG_SYSLOG_ACTIVATE,
        (char **) &act_syslog,
        sizeof(act_syslog));
    *p++ = OSSL_PARAM_construct_utf8_ptr(
        ARDENT_PROV_PARAM_LOG_STDERR_ACTIVATE,
        (char **) &act_stderr,
        sizeof(act_stderr));
    *p++ = OSSL_PARAM_construct_utf8_ptr(
        ARDENT_PROV_PARAM_LOG_EXTERN_ACTIVATE,
        (char **) &act_extern,
        sizeof(act_extern));
    *p = OSSL_PARAM_construct_end();

    if (!ardent_get_core_params(prov_ctx, params)) {
        return ARDENT_R_CONFIG_LOOKUP_FAILURE;
    }

	if (act_syslog)
		*activate_syslog = strcmp(act_syslog, "1") == 0;
	if (act_stderr)
		*activate_stderr = strcmp(act_stderr, "1") == 0;
	if (act_extern)
		*activate_extern = strcmp(act_extern, "1") == 0;

    return ARDENT_R_SUCCESS;
}

/* ************************************************************************************************
 * ************************************************************************************************
 * LOG FUNCTIONS
 * ************************************************************************************************
 * ***********************************************************************************************/

EXPORT_VISIBILITY_HIDDEN
void ardent_get_sinks_descs(ARDENT_LOGGING_CTX *ctx, char *buffer)
{
	size_t idx, used = 0;
	int written;

	if (!buffer)
		return;
	buffer[0] = '\0';
	if (!ctx || !ctx->sink_count)
		return;
	ossl_crypto_mutex_lock(ctx->mutex);
	for (idx = 0; idx < ctx->sink_count; ++idx) {
		const LOG_SINK *sink = &ctx->sinks[idx];
		size_t remaining = ARDENT_MAX_SINK_DESC_LEN - used;

		written = snprintf(buffer + used, remaining, "%s (%s)\n", sink->name,
				get_log_level_string(sink->fn->level_fn(sink->ctx)));
		if (written < 0 || (size_t)written >= remaining)
			break;
		used += (size_t)written;
	}
	buffer[ARDENT_MAX_SINK_DESC_LEN - 1] = '\0';
	ossl_crypto_mutex_unlock(ctx->mutex);
}

void ardent_log(ARDENT_LOGGING_CTX *ctx, LogLevel level, const char* module,
				const char *fmt, ...)
{
	size_t idx;
	va_list args;

	if (!ctx || !ctx->sink_count || !fmt)
		return;
	ossl_crypto_mutex_lock(ctx->mutex);
	for (idx = 0; idx < ctx->sink_count; ++idx) {
		const LOG_SINK *sink = &ctx->sinks[idx];
		if (ardent_trace_sink_enabled)
			ardent_trace_fmt("ARDENT-SINK", "Writing msg to sink '%s'.", sink->name);
		/* A callback may consume its va_list; restart it for each sink. */
		va_start(args, fmt);
		sink->fn->write_fn(sink->ctx, level, module, fmt, args);
		va_end(args);
	}
	ossl_crypto_mutex_unlock(ctx->mutex);
}

void ardent_log_data(ARDENT_LOGGING_CTX *ctx, LogLevel level,
					const char* module, const char* label,
					unsigned char *bytes, size_t bytes_len)
{
	size_t idx;

	if (!ctx || !ctx->sink_count || (!bytes && bytes_len))
		return;
	ossl_crypto_mutex_lock(ctx->mutex);
	for (idx = 0; idx < ctx->sink_count; ++idx) {
		const LOG_SINK *sink = &ctx->sinks[idx];
		if (ardent_trace_sink_enabled)
			ardent_trace_fmt("ARDENT-SINK", "Writing data to sink '%s'.", sink->name);
		sink->fn->write_data_fn(sink->ctx, level, module, label, bytes, bytes_len);
	}
	ossl_crypto_mutex_unlock(ctx->mutex);
}
