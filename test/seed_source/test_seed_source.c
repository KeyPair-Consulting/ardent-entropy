#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>

#include "ardent/ardent.h"
#include "ardent/ardent_seed_stub.h"

#define TEST_SUPPORT_EXIT_SKIPPED 77

static void print_usage(const char *program)
{
    printf("ARDent External Seed-Source Contract Test Application\n");
    printf("Usage: %s [OPTION]\n\n", program);
    printf("Options:\n");
    printf("  --list                 List groups and individual tests\n");
    printf("  --group <name>         Run the source-contract group\n");
    printf("  --test <name>          Run one individual source test\n");
    printf("  --all                  Run every test and print a master summary\n");
    printf("  -h, --help             Show this help\n\n");
    printf("Groups:\n");
    printf("  source-contract        Scripted external seed-source callback contracts\n\n");
}

static void print_list(void)
{
    printf("Seed-source test groups:\n");
    printf("  source-contract\n");
    printf("\nSeed-source tests:\n");
    printf("  function-slots\n");
    printf("  counter-source\n");
    printf("  stuck-source\n");
    printf("  fail-new\n");
    printf("  recoverable-gather-failure\n");
    printf("  fatal-gather-failure\n");
    printf("  short-read\n");
}

static STUB_FUNCTIONS *load_functions(const char *library,
                                      const char *symbol,
                                      void **handle)
{
    void *dso;
    STUB_FUNCTIONS *functions;

    dso = dlopen(library, RTLD_LAZY | RTLD_LOCAL);
    if (!dso)
        return NULL;

    functions = (STUB_FUNCTIONS *)dlsym(dso, symbol);
    if (!functions) {
        dlclose(dso);
        return NULL;
    }

    *handle = dso;
    return functions;
}

static int test_function_slots(const char *library)
{
    void *handle = NULL;
    STUB_FUNCTIONS *functions = load_functions(library,
                                                "ardent_test_counter_source",
                                                &handle);

    if (!functions) {
        if (handle)
            dlclose(handle);
        return 0;
    }

    if (!functions->new_fn || !functions->free_fn || !functions->gather_fn
        || !functions->get_name_fn || !functions->get_state_fn) {
        dlclose(handle);
        return 0;
    }

    dlclose(handle);
    return 1;
}

static int exercise_source(const char *library,
                           const char *symbol,
                           unsigned char *bytes,
                           size_t bytes_len,
                           ARDENT_RESULT *first_result,
                           uint32_t *state,
                           const char **name)
{
    void *handle = NULL;
    STUB_FUNCTIONS *functions;
    void *context;
    ARDENT_RESULT errnum = ARDENT_R_SUCCESS;
    ARDENT_RESULT result;
    size_t length = bytes_len;

    functions = load_functions(library, symbol, &handle);
    if (!functions)
        return 0;

    context = functions->new_fn(NULL, 1, &errnum);
    if (!context) {
        if (first_result)
            *first_result = errnum;
        dlclose(handle);
        return 1;
    }

    if (name)
        *name = functions->get_name_fn(context);
    if (state)
        *state = functions->get_state_fn(context);

    result = functions->gather_fn(context, bytes, &length, bytes_len * 8);
    if (first_result)
        *first_result = result;

    if (bytes_len == 0)
        length = 0;

    if (state)
        *state = functions->get_state_fn(context);
    functions->free_fn(context);
    dlclose(handle);
    return 1;
}

static int test_counter_source(const char *library)
{
    unsigned char bytes[32];
    ARDENT_RESULT result = ARDENT_R_SUCCESS;
    uint32_t state = 0;
    const char *name = NULL;

    memset(bytes, 0, sizeof(bytes));
    if (!exercise_source(library, "ardent_test_counter_source",
                         bytes, sizeof(bytes), &result, &state, &name))
        return 0;

    if (result != ARDENT_R_SUCCESS || state != ARDENT_RAND_STATE_READY)
        return 0;

    {
        size_t i;
        int changed = 0;
        for (i = 1; i < sizeof(bytes); ++i)
            changed |= bytes[i] != bytes[0];
        if (!changed || !name)
            return 0;
    }
    return 1;
}

static int test_stuck_source(const char *library)
{
    unsigned char bytes[32];
    ARDENT_RESULT result = ARDENT_R_SUCCESS;
    uint32_t state = 0;
    size_t i;

    memset(bytes, 0, sizeof(bytes));
    if (!exercise_source(library, "ardent_test_stuck_source",
                         bytes, sizeof(bytes), &result, &state, NULL))
        return 0;

    if (result != ARDENT_R_SUCCESS || state != ARDENT_RAND_STATE_READY)
        return 0;

    for (i = 0; i < sizeof(bytes); ++i)
        if (bytes[i] != 0x42)
            return 0;
    return 1;
}

static int test_fail_new(const char *library)
{
    void *handle = NULL;
    STUB_FUNCTIONS *functions = load_functions(library,
                                                "ardent_test_fail_new_source",
                                                &handle);
    ARDENT_RESULT errnum = ARDENT_R_SUCCESS;

    if (!functions)
        return 0;

    if (functions->new_fn(NULL, 1, &errnum) != NULL)
        goto fail;
    dlclose(handle);
    return errnum == ARDENT_R_SEED_INIT_FAIL;

fail:
    dlclose(handle);
    return 0;
}

static int test_recoverable_failure(const char *library)
{
    unsigned char bytes[32];
    ARDENT_RESULT result = ARDENT_R_SUCCESS;
    uint32_t state = 0;

    memset(bytes, 0, sizeof(bytes));
    if (!exercise_source(library, "ardent_test_fail_gather_source",
                         bytes, sizeof(bytes), &result, &state, NULL))
        return 0;

    return result == ARDENT_R_ERROR_RETRIEVING_ENTROPY
        && state == ARDENT_RAND_STATE_READY;
}

static int test_fatal_failure(const char *library)
{
    unsigned char bytes[32];
    ARDENT_RESULT result = ARDENT_R_SUCCESS;
    uint32_t state = 0;

    memset(bytes, 0, sizeof(bytes));
    if (!exercise_source(library, "ardent_test_fatal_source",
                         bytes, sizeof(bytes), &result, &state, NULL))
        return 0;

    return result == ARDENT_R_SEED_FATAL_ERROR
        && state == ARDENT_RAND_STATE_ERROR;
}

static int test_short_read(const char *library)
{
    void *handle = NULL;
    STUB_FUNCTIONS *functions;
    void *context;
    ARDENT_RESULT errnum = ARDENT_R_SUCCESS;
    ARDENT_RESULT result;
    unsigned char bytes[32] = {0};
    size_t length = sizeof(bytes);

    functions = load_functions(library,
                               "ardent_test_short_read_source",
                               &handle);
    if (!functions)
        return 0;

    context = functions->new_fn(NULL, 1, &errnum);
    if (!context) {
        dlclose(handle);
        return 0;
    }

    result = functions->gather_fn(context, bytes, &length, sizeof(bytes) * 8);
    functions->free_fn(context);
    dlclose(handle);

    return result == ARDENT_R_SUCCESS && length == 8;
}

int main(int argc, char **argv)
{
    static const char *tests[] = {
        "function-slots",
        "counter-source",
        "stuck-source",
        "fail-new",
        "recoverable-gather-failure",
        "fatal-gather-failure",
        "short-read"
    };
    const char *library;
    unsigned int i;

    if (argc < 3)
        return 1;

    if (strcmp(argv[1], "--library") != 0)
        return 1;
    library = argv[2];

    if (argc == 3) {
        fprintf(stderr, "Seed-source test requires --list, --group, --test, or --all\n");
        return 1;
    }

    for (i = 3; i < (unsigned int)argc; ++i) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        }
        if (strcmp(argv[i], "--list") == 0) {
            print_list();
            return 0;
        }
        if (strcmp(argv[i], "--test") == 0) {
            int result;

            if (++i >= (unsigned int)argc)
                return 1;
#ifdef ARDENT_DISABLE_EXTERNAL
            printf("SKIPPED: external seed-source contract test requires runtime external loading\n");
            return TEST_SUPPORT_EXIT_SKIPPED;
#endif
            if (strcmp(argv[i], "function-slots") == 0)
                result = test_function_slots(library);
            else if (strcmp(argv[i], "counter-source") == 0)
                result = test_counter_source(library);
            else if (strcmp(argv[i], "stuck-source") == 0)
                result = test_stuck_source(library);
            else if (strcmp(argv[i], "fail-new") == 0)
                result = test_fail_new(library);
            else if (strcmp(argv[i], "recoverable-gather-failure") == 0)
                result = test_recoverable_failure(library);
            else if (strcmp(argv[i], "fatal-gather-failure") == 0)
                result = test_fatal_failure(library);
            else if (strcmp(argv[i], "short-read") == 0)
                result = test_short_read(library);
            else {
                fprintf(stderr, "Unknown seed-source test: %s\n", argv[i]);
                print_list();
                return 1;
            }

            if (!result) {
                fprintf(stderr, "Seed-source test FAILED: %s\n", argv[i]);
                return 1;
            }
            printf("Seed-source test PASSED: %s\n", argv[i]);
            return 0;
        }
        if (strcmp(argv[i], "--group") == 0 || strcmp(argv[i], "--all") == 0) {
            unsigned int j;
            int passed = 0;
            int failed = 0;

#ifdef ARDENT_DISABLE_EXTERNAL
            printf("SKIPPED: external seed-source contract tests require runtime external loading\n");
            return TEST_SUPPORT_EXIT_SKIPPED;
#endif
            if (strcmp(argv[i], "--group") == 0) {
                if (++i >= (unsigned int)argc)
                    return 1;
                if (strcmp(argv[i], "source-contract") != 0)
                    return 1;
            }

            for (j = 0; j < sizeof(tests) / sizeof(tests[0]); ++j) {
                int result;

                if (strcmp(tests[j], "function-slots") == 0)
                    result = test_function_slots(library);
                else if (strcmp(tests[j], "counter-source") == 0)
                    result = test_counter_source(library);
                else if (strcmp(tests[j], "stuck-source") == 0)
                    result = test_stuck_source(library);
                else if (strcmp(tests[j], "fail-new") == 0)
                    result = test_fail_new(library);
                else if (strcmp(tests[j], "recoverable-gather-failure") == 0)
                    result = test_recoverable_failure(library);
                else if (strcmp(tests[j], "fatal-gather-failure") == 0)
                    result = test_fatal_failure(library);
                else
                    result = test_short_read(library);

                printf("TEST %-35s %s\n", tests[j], result ? "PASS" : "FAIL");
                if (result)
                    ++passed;
                else
                    ++failed;
            }

            printf("********************\n");
            printf("Seed-source master summary: %d passed, %d failed\n", passed, failed);
            return failed == 0 ? 0 : 1;
        }

        fprintf(stderr, "Unknown seed-source test option: %s\n", argv[i]);
        print_usage(argv[0]);
        return 1;
    }

    return 1;
}
