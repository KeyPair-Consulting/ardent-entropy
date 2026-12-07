#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>

#include "ardent/ardent.h"
#include "ardent/ardent_seed_stub.h"

#define EXPORT_DEFAULT __attribute__((visibility("default")))

#define SOURCE_MODE_COUNTER 0
#define SOURCE_MODE_STUCK 1
#define SOURCE_MODE_FAIL_NEW 2
#define SOURCE_MODE_FAIL_GATHER 3
#define SOURCE_MODE_FATAL 4
#define SOURCE_MODE_SHORT_READ 5
#define SOURCE_MODE_EXACT_CAPACITY 6
#define SOURCE_MODE_OVERSIZED 7
#define SOURCE_MODE_NULL_NAME 8
#define SOURCE_MODE_EMPTY_NAME 9

typedef struct test_seed_source_st {
    char name[32];
    uint32_t state;
    uint32_t mode;
    size_t position;
    size_t gather_calls;
} TEST_SEED_SOURCE;

static uint8_t counter_byte(size_t position)
{
    uint64_t value = (position + 1) * 6364136223846793005ULL
                   + 1442695040888963407ULL;
    return (uint8_t)(value >> 33);
}

static TEST_SEED_SOURCE *source_new(uint32_t mode,
                                    void *prov_ctx,
                                    uint32_t idx,
                                    ARDENT_RESULT *errnum)
{
    TEST_SEED_SOURCE *source;

    (void)prov_ctx;
    (void)idx;

    source = (TEST_SEED_SOURCE *)calloc(1, sizeof(*source));
    if (!source) {
        if (errnum)
            *errnum = ARDENT_R_MALLOC_FAIL;
        return NULL;
    }

    source->mode = mode;
    source->state = ARDENT_RAND_STATE_READY;
    snprintf(source->name, sizeof(source->name), "ardent-test-source");

    if (mode == SOURCE_MODE_FAIL_NEW) {
        if (errnum)
            *errnum = ARDENT_R_SEED_INIT_FAIL;
        free(source);
        return NULL;
    }

    return source;
}

static void *new_counter(void *prov_ctx, uint32_t idx, ARDENT_RESULT *errnum)
{
    return source_new(SOURCE_MODE_COUNTER, prov_ctx, idx, errnum);
}

static void *new_stuck(void *prov_ctx, uint32_t idx, ARDENT_RESULT *errnum)
{
    return source_new(SOURCE_MODE_STUCK, prov_ctx, idx, errnum);
}

static void *new_fail(void *prov_ctx, uint32_t idx, ARDENT_RESULT *errnum)
{
    return source_new(SOURCE_MODE_FAIL_NEW, prov_ctx, idx, errnum);
}

static void *new_fail_gather(void *prov_ctx, uint32_t idx, ARDENT_RESULT *errnum)
{
    return source_new(SOURCE_MODE_FAIL_GATHER, prov_ctx, idx, errnum);
}

static void *new_fatal(void *prov_ctx, uint32_t idx, ARDENT_RESULT *errnum)
{
    return source_new(SOURCE_MODE_FATAL, prov_ctx, idx, errnum);
}

static void *new_short_read(void *prov_ctx, uint32_t idx, ARDENT_RESULT *errnum)
{
    return source_new(SOURCE_MODE_SHORT_READ, prov_ctx, idx, errnum);
}

static void *new_exact_capacity(void *prov_ctx, uint32_t idx, ARDENT_RESULT *errnum)
{
    return source_new(SOURCE_MODE_EXACT_CAPACITY, prov_ctx, idx, errnum);
}

static void *new_oversized(void *prov_ctx, uint32_t idx, ARDENT_RESULT *errnum)
{
    return source_new(SOURCE_MODE_OVERSIZED, prov_ctx, idx, errnum);
}

static void *new_null_name(void *prov_ctx, uint32_t idx, ARDENT_RESULT *errnum)
{
    return source_new(SOURCE_MODE_NULL_NAME, prov_ctx, idx, errnum);
}

static void *new_empty_name(void *prov_ctx, uint32_t idx, ARDENT_RESULT *errnum)
{
    return source_new(SOURCE_MODE_EMPTY_NAME, prov_ctx, idx, errnum);
}

static void source_free(void *source_ctx)
{
    TEST_SEED_SOURCE *source = (TEST_SEED_SOURCE *)source_ctx;

    if (source)
        memset(source, 0, sizeof(*source));
    free(source);
}

static const char *source_name(void *source_ctx)
{
    TEST_SEED_SOURCE *source = (TEST_SEED_SOURCE *)source_ctx;
    if (source && source->mode == SOURCE_MODE_NULL_NAME)
        return NULL;
    if (source && source->mode == SOURCE_MODE_EMPTY_NAME)
        return "";
    return source ? source->name : "ardent-test-source";
}

static uint32_t source_state(void *source_ctx)
{
    TEST_SEED_SOURCE *source = (TEST_SEED_SOURCE *)source_ctx;
    return source ? source->state : ARDENT_RAND_STATE_UNINITIALISED;
}

static ARDENT_RESULT source_gather(void *source_ctx,
                                   unsigned char *out,
                                   size_t *out_len,
                                   size_t nbits)
{
    TEST_SEED_SOURCE *source = (TEST_SEED_SOURCE *)source_ctx;
    size_t requested;
    size_t i;

    if (!source)
        return ARDENT_R_NULL_ARG;
    if (!out_len)
        return ARDENT_R_NULL_ARG;
    if (source->state == ARDENT_RAND_STATE_ERROR)
        return ARDENT_R_SEED_IN_ERROR_STATE;

    requested = (nbits + 7) / 8;

    if (!out) {
        *out_len = requested;
        return ARDENT_R_SUCCESS;
    }

    /* These modes check the wrapper's advertised request-sized capacity.
     * The oversized mode writes only within it, then corrupts length metadata.
     */
    if ((source->mode == SOURCE_MODE_EXACT_CAPACITY
         || source->mode == SOURCE_MODE_OVERSIZED) && *out_len != requested)
        return ARDENT_R_SEED_BUFFER_TOO_SMALL;

    if (source->mode == SOURCE_MODE_FAIL_GATHER && source->gather_calls == 0) {
        ++source->gather_calls;
        *out_len = 0;
        return ARDENT_R_ERROR_RETRIEVING_ENTROPY;
    }

    if (source->mode == SOURCE_MODE_FATAL && source->gather_calls == 0) {
        ++source->gather_calls;
        source->state = ARDENT_RAND_STATE_ERROR;
        *out_len = 0;
        return ARDENT_R_SEED_FATAL_ERROR;
    }

    ++source->gather_calls;

    if (source->mode == SOURCE_MODE_SHORT_READ && requested > 8)
        requested = 8;

    for (i = 0; i < requested; ++i) {
        if (source->mode == SOURCE_MODE_STUCK)
            out[i] = 0x42;
        else
            out[i] = counter_byte(source->position++);
    }

    *out_len = source->mode == SOURCE_MODE_OVERSIZED ? SIZE_MAX : requested;
    return ARDENT_R_SUCCESS;
}

static STUB_FUNCTIONS counter_functions = {
    new_counter,
    source_free,
    source_gather,
    source_name,
    source_state
};

EXPORT_DEFAULT STUB_FUNCTIONS ardent_test_counter_source = {
    new_counter,
    source_free,
    source_gather,
    source_name,
    source_state
};

EXPORT_DEFAULT STUB_FUNCTIONS ardent_test_stuck_source = {
    new_stuck,
    source_free,
    source_gather,
    source_name,
    source_state
};

EXPORT_DEFAULT STUB_FUNCTIONS ardent_test_fail_new_source = {
    new_fail,
    source_free,
    source_gather,
    source_name,
    source_state
};

EXPORT_DEFAULT STUB_FUNCTIONS ardent_test_fail_gather_source = {
    new_fail_gather,
    source_free,
    source_gather,
    source_name,
    source_state
};

EXPORT_DEFAULT STUB_FUNCTIONS ardent_test_fatal_source = {
    new_fatal,
    source_free,
    source_gather,
    source_name,
    source_state
};

EXPORT_DEFAULT STUB_FUNCTIONS ardent_test_short_read_source = {
    new_short_read,
    source_free,
    source_gather,
    source_name,
    source_state
};

EXPORT_DEFAULT STUB_FUNCTIONS ardent_test_exact_capacity_source = {
    new_exact_capacity, source_free, source_gather, source_name, source_state
};

EXPORT_DEFAULT STUB_FUNCTIONS ardent_test_oversized_source = {
    new_oversized, source_free, source_gather, source_name, source_state
};

EXPORT_DEFAULT STUB_FUNCTIONS ardent_test_null_name_source = {
    new_null_name, source_free, source_gather, source_name, source_state
};

EXPORT_DEFAULT STUB_FUNCTIONS ardent_test_empty_name_source = {
    new_empty_name, source_free, source_gather, source_name, source_state
};
