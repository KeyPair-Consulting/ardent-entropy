#include "test_support.h"

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>
#include <stdlib.h>

#include "openssl/crypto.h"
#include "openssl/err.h"
#include "openssl/params.h"
#include "openssl/core_names.h"

#include "ardent/ardent.h"
#include "ardent/ardent_names.h"

void test_support_print_openssl_errors(const char *prefix)
{
    unsigned long error;

    while ((error = ERR_get_error()) != 0) {
        char reason[256];

        if (ERR_reason_error_string(error))
            snprintf(reason, sizeof(reason), "%s", ERR_reason_error_string(error));
        else
            snprintf(reason, sizeof(reason), "OpenSSL error 0x%lx", error);
        fprintf(stderr, "%s%s%s (0x%lx)\n",
                prefix ? prefix : "",
                prefix ? ": " : "",
                reason,
                error);
    }
}

int test_support_load_provider(TEST_SUPPORT_CONTEXT *context,
                               const char *config_file,
                               const char *provider_name,
                               const char *module_directory)
{
    if (!context || !config_file || !provider_name)
        return 0;

    memset(context, 0, sizeof(*context));

    context->libctx = OSSL_LIB_CTX_new();
    if (!context->libctx) {
        fprintf(stderr, "Failed to allocate an OpenSSL library context\n");
        test_support_print_openssl_errors("OpenSSL");
        return 0;
    }

    if (module_directory)
        OSSL_PROVIDER_set_default_search_path(context->libctx, module_directory);

    OSSL_LIB_CTX_set_conf_diagnostics(context->libctx, 1);
    if (!OSSL_LIB_CTX_load_config(context->libctx, config_file)) {
        fprintf(stderr, "Failed to load test OpenSSL configuration '%s'\n", config_file);
        test_support_print_openssl_errors("OpenSSL");
        OSSL_LIB_CTX_free(context->libctx);
        context->libctx = NULL;
        return 0;
    }

    context->provider = OSSL_PROVIDER_load(context->libctx, provider_name);
    if (!context->provider) {
        fprintf(stderr, "Failed to load provider '%s'\n", provider_name);
        test_support_print_openssl_errors("OpenSSL");
        OSSL_LIB_CTX_free(context->libctx);
        context->libctx = NULL;
        return 0;
    }

    return 1;
}

void test_support_unload_provider(TEST_SUPPORT_CONTEXT *context)
{
    if (!context)
        return;

    if (context->provider) {
        OSSL_PROVIDER_unload(context->provider);
        context->provider = NULL;
    }
    if (context->libctx) {
        OSSL_LIB_CTX_free(context->libctx);
        context->libctx = NULL;
    }
}

int test_support_get_provider_params(OSSL_PROVIDER *provider)
{
    const char *name = NULL;
    const char *version = NULL;
    const char *buildinfo = NULL;
    const char *seed_sources = NULL;
    int status = -1;
    int restricted = -1;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_ptr(OSSL_PROV_PARAM_NAME, (char **)&name, 0),
        OSSL_PARAM_construct_utf8_ptr(OSSL_PROV_PARAM_VERSION, (char **)&version, 0),
        OSSL_PARAM_construct_utf8_ptr(OSSL_PROV_PARAM_BUILDINFO, (char **)&buildinfo, 0),
        OSSL_PARAM_construct_int(OSSL_PROV_PARAM_STATUS, &status),
        OSSL_PARAM_construct_int(ARDENT_PROV_PARAM_RESTRICTED_MODE, &restricted),
        OSSL_PARAM_construct_utf8_ptr(ARDENT_PROV_PARAM_SEED_SOURCES, (char **)&seed_sources, 0),
        OSSL_PARAM_construct_end()
    };

    if (!provider)
        return 0;

    if (!OSSL_PROVIDER_get_params(provider, params)) {
        test_support_print_openssl_errors("Provider parameter query failed");
        return 0;
    }

    if (!name || !version || !buildinfo || status != 1)
        return 0;

    printf("Provider name: %s\n", name);
    printf("Provider version: %s\n", version);
    printf("Provider build: %s\n", buildinfo);
    printf("Provider status: running\n");
    printf("Restricted entropy counting: %s\n", restricted == 1 ? "enabled" : "disabled");
    if (seed_sources)
        printf("Seed sources:\n%s\n", seed_sources);

    return 1;
}

int test_support_make_preserve_directory(const char *subsystem,
                                         const char *test_name,
                                         char *path,
                                         size_t path_size)
{
    char build_dir[4096];

    if (!subsystem || !test_name || !path || path_size == 0)
        return 0;

    if (!getcwd(build_dir, sizeof(build_dir)))
        return 0;

    snprintf(path, path_size, "%s/test-results/%s/%s", build_dir, subsystem, test_name);
    if (mkdir(path, 0700) == 0)
        return 1;
    if (errno == EEXIST)
        return 1;

    fprintf(stderr, "Failed to create preserved test directory '%s': %s\n", path, strerror(errno));
    return 0;
}

long test_support_file_size(const char *path)
{
    FILE *file;
    long size;

    if (!path)
        return -1;
    file = fopen(path, "rb");
    if (!file)
        return -1;
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return -1;
    }
    size = ftell(file);
    fclose(file);
    return size;
}

int test_support_file_range_contains(const char *path,
                                     long start_offset,
                                     const char *text)
{
    FILE *file;
    char *buffer;
    long size;
    size_t text_len;

    if (!path || !text || start_offset < 0)
        return 0;

    text_len = strlen(text);
    size = test_support_file_size(path);
    if (size < 0 || start_offset > size)
        return 0;

    file = fopen(path, "rb");
    if (!file)
        return 0;
    if (fseek(file, start_offset, SEEK_SET) != 0) {
        fclose(file);
        return 0;
    }

    buffer = malloc((size_t)(size - start_offset) + 1);
    if (!buffer) {
        fclose(file);
        return 0;
    }

    if (fread(buffer, 1, (size_t)(size - start_offset), file) == 0 && size > start_offset) {
        free(buffer);
        fclose(file);
        return 0;
    }

    buffer[size - start_offset] = '\0';
    fclose(file);

    if (text_len == 0) {
        free(buffer);
        return 1;
    }

    int found = strstr(buffer, text) != NULL;
    free(buffer);
    return found;
}

#ifndef ARDENT_TEST_OPENSSL_DEFAULT
#define ARDENT_TEST_OPENSSL_DEFAULT ""
#endif
#ifndef ARDENT_TEST_OPENSSL_SECONDARY
#define ARDENT_TEST_OPENSSL_SECONDARY ""
#endif
#ifndef ARDENT_TEST_MODULE_DIRECTORY
#define ARDENT_TEST_MODULE_DIRECTORY ""
#endif
#ifndef ARDENT_TEST_LOGGING_SYSLOG
#define ARDENT_TEST_LOGGING_SYSLOG ""
#endif
#ifndef ARDENT_TEST_LOGGING_STDERR
#define ARDENT_TEST_LOGGING_STDERR ""
#endif
#ifndef ARDENT_TEST_LOGGING_NONE
#define ARDENT_TEST_LOGGING_NONE ""
#endif
#ifndef ARDENT_TEST_LOGGING_LEVEL_INFO
#define ARDENT_TEST_LOGGING_LEVEL_INFO ""
#endif
#ifndef ARDENT_TEST_LOGGING_INVALID_LEVEL
#define ARDENT_TEST_LOGGING_INVALID_LEVEL ""
#endif
#ifndef ARDENT_TEST_LOGGING_EXTERNAL_INVALID
#define ARDENT_TEST_LOGGING_EXTERNAL_INVALID ""
#endif
#ifndef ARDENT_TEST_LOGGING_EXTERNAL_VALID
#define ARDENT_TEST_LOGGING_EXTERNAL_VALID ""
#endif
#ifndef ARDENT_TEST_SEEDING_RBG2
#define ARDENT_TEST_SEEDING_RBG2 ""
#endif
#ifndef ARDENT_TEST_SEEDING_RBG3
#define ARDENT_TEST_SEEDING_RBG3 ""
#endif
#ifndef ARDENT_TEST_SEEDING_NO_VALIDATED
#define ARDENT_TEST_SEEDING_NO_VALIDATED ""
#endif
#ifndef ARDENT_TEST_SEEDING_RDSEED
#define ARDENT_TEST_SEEDING_RDSEED ""
#endif
#ifndef ARDENT_TEST_SEEDING_OSRAND
#define ARDENT_TEST_SEEDING_OSRAND ""
#endif
#ifndef ARDENT_TEST_SEEDING_INVALID
#define ARDENT_TEST_SEEDING_INVALID ""
#endif
#ifndef ARDENT_TEST_SEEDING_UNKNOWN
#define ARDENT_TEST_SEEDING_UNKNOWN ""
#endif
#ifndef ARDENT_TEST_SEEDING_MISSING
#define ARDENT_TEST_SEEDING_MISSING ""
#endif
#ifndef ARDENT_TEST_SEEDING_EXTERNAL_COUNTER
#define ARDENT_TEST_SEEDING_EXTERNAL_COUNTER ""
#endif
#ifndef ARDENT_TEST_SEEDING_RDRAND
#define ARDENT_TEST_SEEDING_RDRAND ""
#endif
#ifndef ARDENT_TEST_SEEDING_ALL_SOURCES_PARTIAL
#define ARDENT_TEST_SEEDING_ALL_SOURCES_PARTIAL ""
#endif
#ifndef ARDENT_TEST_INTEGRITY_MISMATCH
#define ARDENT_TEST_INTEGRITY_MISMATCH ""
#endif
#ifndef ARDENT_TEST_SEEDING_MIXED_EXTERNAL_RDSEED
#define ARDENT_TEST_SEEDING_MIXED_EXTERNAL_RDSEED ""
#endif
#ifndef ARDENT_TEST_SEEDING_MIXED_EXTERNAL_OSRAND
#define ARDENT_TEST_SEEDING_MIXED_EXTERNAL_OSRAND ""
#endif
#ifndef ARDENT_TEST_SEEDING_FIXTURE_FAIL_NEW
#define ARDENT_TEST_SEEDING_FIXTURE_FAIL_NEW ""
#endif
#ifndef ARDENT_TEST_SEEDING_FIXTURE_FAIL_GATHER
#define ARDENT_TEST_SEEDING_FIXTURE_FAIL_GATHER ""
#endif
#ifndef ARDENT_TEST_SEEDING_FIXTURE_FATAL
#define ARDENT_TEST_SEEDING_FIXTURE_FATAL ""
#endif
#ifndef ARDENT_TEST_SEEDING_FIXTURE_SHORT_READ
#define ARDENT_TEST_SEEDING_FIXTURE_SHORT_READ ""
#endif
#ifndef ARDENT_TEST_SEEDING_FIXTURE_STUCK
#define ARDENT_TEST_SEEDING_FIXTURE_STUCK ""
#endif

TEST_SUPPORT_OPTIONS test_support_default_options(void)
{
    TEST_SUPPORT_OPTIONS options = {
        .optest = 0,
        .openssl_default = ARDENT_TEST_OPENSSL_DEFAULT,
        .openssl_secondary = ARDENT_TEST_OPENSSL_SECONDARY,
        .module_directory = ARDENT_TEST_MODULE_DIRECTORY,
        .logging_syslog = ARDENT_TEST_LOGGING_SYSLOG,
        .logging_stderr = ARDENT_TEST_LOGGING_STDERR,
        .logging_none = ARDENT_TEST_LOGGING_NONE,
        .logging_level_info = ARDENT_TEST_LOGGING_LEVEL_INFO,
        .logging_invalid_level = ARDENT_TEST_LOGGING_INVALID_LEVEL,
        .logging_external_invalid = ARDENT_TEST_LOGGING_EXTERNAL_INVALID,
        .logging_external_valid = ARDENT_TEST_LOGGING_EXTERNAL_VALID,
        .seeding_rbg2 = ARDENT_TEST_SEEDING_RBG2,
        .seeding_rbg3 = ARDENT_TEST_SEEDING_RBG3,
        .seeding_no_validated = ARDENT_TEST_SEEDING_NO_VALIDATED,
        .seeding_rdseed = ARDENT_TEST_SEEDING_RDSEED,
        .seeding_osrand = ARDENT_TEST_SEEDING_OSRAND,
        .seeding_invalid = ARDENT_TEST_SEEDING_INVALID,
        .integrity_mismatch = ARDENT_TEST_INTEGRITY_MISMATCH,
        .seeding_unknown = ARDENT_TEST_SEEDING_UNKNOWN,
        .seeding_missing = ARDENT_TEST_SEEDING_MISSING,
        .seeding_external_counter = ARDENT_TEST_SEEDING_EXTERNAL_COUNTER,
        .seeding_rdrand = ARDENT_TEST_SEEDING_RDRAND,
        .seeding_all_sources_partial = ARDENT_TEST_SEEDING_ALL_SOURCES_PARTIAL,
        .seeding_mixed_external_rdseed = ARDENT_TEST_SEEDING_MIXED_EXTERNAL_RDSEED,
        .seeding_mixed_external_osrand = ARDENT_TEST_SEEDING_MIXED_EXTERNAL_OSRAND,
        .seeding_fixture_fail_new = ARDENT_TEST_SEEDING_FIXTURE_FAIL_NEW,
        .seeding_fixture_fail_gather = ARDENT_TEST_SEEDING_FIXTURE_FAIL_GATHER,
        .seeding_fixture_fatal = ARDENT_TEST_SEEDING_FIXTURE_FATAL,
        .seeding_fixture_short_read = ARDENT_TEST_SEEDING_FIXTURE_SHORT_READ,
        .seeding_fixture_stuck = ARDENT_TEST_SEEDING_FIXTURE_STUCK
    };
#ifdef FIPS_OPTEST
    options.optest = 1;
#endif
    return options;
}

int test_support_parse_path_options(int argc, char **argv,
                                    TEST_SUPPORT_OPTIONS *options)
{
    int i;

    if (!options)
        return 0;

    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--optest") == 0)
            options->optest = 1;
        else if (strcmp(argv[i], "--openssl-default") == 0 && i + 1 < argc)
            options->openssl_default = argv[++i];
        else if (strcmp(argv[i], "--openssl-secondary") == 0 && i + 1 < argc)
            options->openssl_secondary = argv[++i];
        else if (strcmp(argv[i], "--module-directory") == 0 && i + 1 < argc)
            options->module_directory = argv[++i];
        else if (strcmp(argv[i], "--logging-syslog") == 0 && i + 1 < argc)
            options->logging_syslog = argv[++i];
        else if (strcmp(argv[i], "--logging-stderr") == 0 && i + 1 < argc)
            options->logging_stderr = argv[++i];
        else if (strcmp(argv[i], "--logging-none") == 0 && i + 1 < argc)
            options->logging_none = argv[++i];
        else if (strcmp(argv[i], "--logging-level-info") == 0 && i + 1 < argc)
            options->logging_level_info = argv[++i];
        else if (strcmp(argv[i], "--logging-invalid-level") == 0 && i + 1 < argc)
            options->logging_invalid_level = argv[++i];
        else if (strcmp(argv[i], "--logging-external-invalid") == 0 && i + 1 < argc)
            options->logging_external_invalid = argv[++i];
        else if (strcmp(argv[i], "--logging-external-valid") == 0 && i + 1 < argc)
            options->logging_external_valid = argv[++i];
        else if (strcmp(argv[i], "--seeding-rbg2") == 0 && i + 1 < argc)
            options->seeding_rbg2 = argv[++i];
        else if (strcmp(argv[i], "--seeding-rbg3") == 0 && i + 1 < argc)
            options->seeding_rbg3 = argv[++i];
        else if (strcmp(argv[i], "--seeding-no-validated") == 0 && i + 1 < argc)
            options->seeding_no_validated = argv[++i];
        else if (strcmp(argv[i], "--seeding-rdseed") == 0 && i + 1 < argc)
            options->seeding_rdseed = argv[++i];
        else if (strcmp(argv[i], "--seeding-osrand") == 0 && i + 1 < argc)
            options->seeding_osrand = argv[++i];
        else if (strcmp(argv[i], "--seeding-invalid") == 0 && i + 1 < argc)
            options->seeding_invalid = argv[++i];
        else if (strcmp(argv[i], "--seeding-unknown") == 0 && i + 1 < argc)
            options->seeding_unknown = argv[++i];
        else if (strcmp(argv[i], "--seeding-missing") == 0 && i + 1 < argc)
            options->seeding_missing = argv[++i];
        else if (strcmp(argv[i], "--integrity-mismatch") == 0 && i + 1 < argc)
            options->integrity_mismatch = argv[++i];
        else if (strcmp(argv[i], "--seeding-external-counter") == 0 && i + 1 < argc)
            options->seeding_external_counter = argv[++i];
        else if (strcmp(argv[i], "--seeding-rdrand") == 0 && i + 1 < argc)
            options->seeding_rdrand = argv[++i];
        else if (strcmp(argv[i], "--seeding-all-sources-partial") == 0 && i + 1 < argc)
            options->seeding_all_sources_partial = argv[++i];
        else if (strcmp(argv[i], "--seeding-mixed-external-rdseed") == 0 && i + 1 < argc)
            options->seeding_mixed_external_rdseed = argv[++i];
        else if (strcmp(argv[i], "--seeding-mixed-external-osrand") == 0 && i + 1 < argc)
            options->seeding_mixed_external_osrand = argv[++i];
        else if (strcmp(argv[i], "--seeding-fixture-fail-new") == 0 && i + 1 < argc)
            options->seeding_fixture_fail_new = argv[++i];
        else if (strcmp(argv[i], "--seeding-fixture-fail-gather") == 0 && i + 1 < argc)
            options->seeding_fixture_fail_gather = argv[++i];
        else if (strcmp(argv[i], "--seeding-fixture-fatal") == 0 && i + 1 < argc)
            options->seeding_fixture_fatal = argv[++i];
        else if (strcmp(argv[i], "--seeding-fixture-short-read") == 0 && i + 1 < argc)
            options->seeding_fixture_short_read = argv[++i];
        else if (strcmp(argv[i], "--seeding-fixture-stuck") == 0 && i + 1 < argc)
            options->seeding_fixture_stuck = argv[++i];
    }

    return 1;
}

int test_support_module_contains(const char *module_directory,
                                 const char *module_name,
                                 const char *text)
{
    char path[4096];
    FILE *file;
    unsigned char buffer[4096];
    size_t text_len;
    size_t matched = 0;

    if (!module_directory || !module_name || !text)
        return 0;

    snprintf(path, sizeof(path), "%s/%s", module_directory, module_name);
    file = fopen(path, "rb");
    if (!file)
        return 0;

    text_len = strlen(text);
    for (;;) {
        size_t count = fread(buffer, 1, sizeof(buffer), file);
        size_t i;

        for (i = 0; i < count; ++i) {
            if (buffer[i] == (unsigned char)text[matched]) {
                ++matched;
                if (matched == text_len) {
                    fclose(file);
                    return 1;
                }
            } else {
                matched = 0;
            }
        }
        if (count < sizeof(buffer))
            break;
    }

    fclose(file);
    return 0;
}
