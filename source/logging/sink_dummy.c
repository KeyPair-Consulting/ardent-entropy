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
 * DEVLOPER'S NOTE:
 * This do-nothing sink is an essential startup-only ASLR workaround.
 * It is never registered for caller use and is never returned by
 * ardent_logging_new(). It preserves the dummy sink callback table in the
 * startup pointer-preaccess sequence described at the top of
 * ardent_logging.c. Do not remove or rename it without replaying the ASLR
 * startup regression against a clean, unrandomized execution environment.
 */

#include <stdio.h>

#include "ardent/ardent.h"
#include "ardent/ardent_names.h"

/* ************************************************************************************************
 * ************************************************************************************************
 * CONFIGURATION
 * ************************************************************************************************
 * ***********************************************************************************************/
 
/* ************************************************************************************************
 * ************************************************************************************************
 * SINK Functions
 * ************************************************************************************************
 * ***********************************************************************************************/
 
static void *new_log_dummy(void* prov_ctx)
{
	(void)prov_ctx;
	if (ardent_trace_sink_enabled) {
		ardent_trace("ARDENT-SINK", __func__);
	}
	return ardent_zalloc(1);
}

static void free_log_dummy(void *sink_ctx)
{
	if (ardent_trace_sink_enabled) {
		ardent_trace("ARDENT-SINK", __func__);
	}
	ardent_free(sink_ctx);
}

static const char* get_name_dummy(void *sink_ctx)
{
	(void)sink_ctx;
	return "DUMMY";
}

static LogLevel get_level_dummy(void *sink_ctx)
{
	(void)sink_ctx;
	return LOG_LVL_FATAL;
}

static void write_log_dummy(void *sink_ctx, LogLevel level, const char* module, const char* fmt, va_list args)
{
	(void)sink_ctx;
	(void)level;
	(void)module;
	(void)fmt;
	(void)args;
	if (ardent_trace_sink_enabled) {
		ardent_trace("ARDENT-SINK", __func__);
	}
	return;
}

static void write_log_data_dummy(void *sink_ctx, LogLevel level, const char* module, const char* label, unsigned char *bytes, size_t bytes_len)
{
	(void)sink_ctx;
	(void)level;
	(void)module;
	(void)label;
	(void)bytes;
	(void)bytes_len;
	if (ardent_trace_sink_enabled) {
		ardent_trace("ARDENT-SINK", __func__);
	}
    return;
}

EXPORT_VISIBILITY_HIDDEN
const SINK_FUNCTIONS sink_dummy = {
	.new_fn = &new_log_dummy,
	.free_fn = &free_log_dummy,
	.name_fn = &get_name_dummy,
	.level_fn = &get_level_dummy,
	.write_fn = &write_log_dummy,
	.write_data_fn = &write_log_data_dummy
};

