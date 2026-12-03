#ifndef ARDENT_TEST_SUPPORT_H
#define ARDENT_TEST_SUPPORT_H

#include <stddef.h>

#include "openssl/provider.h"
#include "openssl/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TEST_SUPPORT_EXIT_SKIPPED 77

typedef struct test_support_context_st {
    OSSL_LIB_CTX *libctx;
    OSSL_PROVIDER *provider;
} TEST_SUPPORT_CONTEXT;

typedef struct test_support_options_st {
    int optest;
    const char *openssl_default;
    const char *openssl_secondary;
    const char *module_directory;
    const char *logging_syslog;
    const char *logging_stderr;
    const char *logging_none;
    const char *logging_level_info;
    const char *logging_invalid_level;
    const char *logging_external_invalid;
    const char *logging_external_valid;
    const char *seeding_rbg2;
    const char *seeding_rbg3;
    const char *seeding_no_validated;
    const char *seeding_rdseed;
    const char *seeding_osrand;
    const char *seeding_invalid;
    const char *integrity_mismatch;
    const char *seeding_unknown;
    const char *seeding_missing;
    const char *seeding_external_counter;
    const char *seeding_rdrand;
    const char *seeding_all_sources_partial;
    const char *seeding_mixed_external_rdseed;
    const char *seeding_mixed_external_osrand;
    const char *seeding_fixture_fail_new;
    const char *seeding_fixture_fail_gather;
    const char *seeding_fixture_fatal;
    const char *seeding_fixture_short_read;
    const char *seeding_fixture_stuck;
} TEST_SUPPORT_OPTIONS;

void test_support_print_openssl_errors(const char *prefix);

int test_support_load_provider(TEST_SUPPORT_CONTEXT *context,
                               const char *config_file,
                               const char *provider_name,
                               const char *module_directory);

void test_support_unload_provider(TEST_SUPPORT_CONTEXT *context);

int test_support_get_provider_params(OSSL_PROVIDER *provider);

int test_support_make_preserve_directory(const char *subsystem,
                                         const char *test_name,
                                         char *path,
                                         size_t path_size);

long test_support_file_size(const char *path);
int test_support_file_range_contains(const char *path,
                                     long start_offset,
                                     const char *text);
int test_support_module_contains(const char *module_directory,
                                 const char *module_name,
                                 const char *text);

TEST_SUPPORT_OPTIONS test_support_default_options(void);
int test_support_parse_path_options(int argc, char **argv,
                                    TEST_SUPPORT_OPTIONS *options);

#ifdef __cplusplus
}
#endif

#endif
