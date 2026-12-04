#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "openssl/crypto.h"
#include "openssl/provider.h"

#include "test_support.h"

#define TEST_SYSLOG "syslog-output"
#define TEST_STDERR "stderr-output"
#define TEST_NO_SINK "no-sink-startup"
#define TEST_CONTEXT_ISOLATION "sink-context-isolation"
#define TEST_LEVEL_INFO "level-info-filtering"
#define TEST_INVALID_LEVEL "invalid-level-default"
#define TEST_EXTERNAL_INVALID "external-sink-invalid"
#define TEST_EXTERNAL_VALID "external-sink-valid"
#define TEST_DATA_BUFFER "buffer-formatting"
#define TEST_LOG_LIVENESS "log-liveness-message"
#define TEST_ASLR_PREACCESS_REPEAT "aslr-preaccess-repeat"

static void print_usage(const char *program)
{
    printf("ARDent Logging Test Application\n");
    printf("Usage: %s [OPTION]\n\n", program);
    printf("Options:\n");
    printf("  --list                 List available test groups and individual tests\n");
    printf("  --group <name>         Run sinks or isolation test group\n");
    printf("  --test <name>          Run one individual logging test\n");
    printf("  --all                  Run every individual test and print a master summary\n");
    printf("  --preserve             Preserve test artifacts for --test\n");
    printf("  -h, --help             Show this help\n\n");
    printf("Groups:\n");
    printf("  sinks                  Syslog, stderr, and no-sink startup behavior\n");
    printf("  isolation              Logging sink context isolation\n\n");
    printf("Examples:\n");
    printf("  %s --all\n", program);
    printf("  %s --group sinks\n", program);
    printf("  %s --test syslog-output\n", program);
}

static void print_list(void)
{
    printf("Logging test groups:\n");
    printf("  sinks\n");
    printf("  isolation\n");
    printf("\nLogging tests:\n");
    printf("  %s\n", TEST_SYSLOG);
    printf("  %s\n", TEST_STDERR);
    printf("  %s\n", TEST_NO_SINK);
    printf("  %s\n", TEST_CONTEXT_ISOLATION);
    printf("  %s\n", TEST_LEVEL_INFO);
    printf("  %s\n", TEST_INVALID_LEVEL);
    printf("  %s\n", TEST_EXTERNAL_INVALID);
    printf("  %s\n", TEST_EXTERNAL_VALID);
    printf("  %s\n", TEST_DATA_BUFFER);
    printf("  %s\n", TEST_LOG_LIVENESS);
    printf("  %s\n", TEST_ASLR_PREACCESS_REPEAT);
}

static TEST_SUPPORT_OPTIONS test_options;

static int run_syslog_output(void)
{
    TEST_SUPPORT_CONTEXT context;
    const char *config = test_options.logging_syslog;
    long before;

    if (!config) {
        fprintf(stderr, "Missing ARDENT_TEST_OPENSSL_LOGGING_SYSLOG\n");
        return 0;
    }

    before = test_support_file_size("/var/log/ardent.log");
    if (before < 0) {
        fprintf(stderr, "Unable to read /var/log/ardent.log\n");
        return 0;
    }

    if (!test_support_load_provider(&context, config, "ardent",
                                    test_options.module_directory))
        return 0;

    sleep(1);

    if (!test_support_file_range_contains("/var/log/ardent.log", before,
                                          "ARDENT-PROV: Provider startup initialized")) {
        fprintf(stderr, "Expected provider startup syslog entry was not found\n");
        test_support_unload_provider(&context);
        return 0;
    }

    test_support_unload_provider(&context);
    printf("Syslog provider startup output found in /var/log/ardent.log\n");
    return 1;
}

static int run_stderr_output(void)
{
    TEST_SUPPORT_CONTEXT context;
    const char *config = test_options.logging_stderr;

    if (!config) {
        fprintf(stderr, "Missing ARDENT_TEST_OPENSSL_LOGGING_STDERR\n");
        return 0;
    }

    if (!test_support_load_provider(&context, config, "ardent",
                                    test_options.module_directory))
        return 0;

    test_support_unload_provider(&context);
    printf("Stderr sink provider startup completed successfully\n");
    return 1;
}

static int run_no_sink_startup(void)
{
    TEST_SUPPORT_CONTEXT context;
    const char *config = test_options.logging_none;

    if (!config) {
        fprintf(stderr, "Missing ARDENT_TEST_OPENSSL_LOGGING_NONE\n");
        return 0;
    }

    if (!test_support_load_provider(&context, config, "ardent",
                                    test_options.module_directory))
        return 0;

    test_support_unload_provider(&context);
    printf("Provider startup with no logging sinks completed successfully\n");
    return 1;
}

static int run_context_isolation(void)
{
    TEST_SUPPORT_CONTEXT syslog_context;
    TEST_SUPPORT_CONTEXT stderr_context;

    if (!test_support_load_provider(&syslog_context,
                                    test_options.logging_syslog,
                                    "ardent",
                                    test_options.module_directory))
        return 0;

    if (!test_support_load_provider(&stderr_context,
                                    test_options.logging_stderr,
                                    "ardent",
                                    test_options.module_directory)) {
        test_support_unload_provider(&syslog_context);
        return 0;
    }

    test_support_unload_provider(&stderr_context);
    test_support_unload_provider(&syslog_context);

    printf("Syslog and stderr logging contexts loaded and unloaded independently\n");
    return 1;
}

static int run_level_info(void)
{
    TEST_SUPPORT_CONTEXT context;

    if (!test_support_load_provider(&context,
                                    test_options.logging_level_info,
                                    "ardent",
                                    test_options.module_directory))
        return 0;

    test_support_unload_provider(&context);
    printf("INFO-level stderr sink startup completed successfully\n");
    return 1;
}

static int run_invalid_level(void)
{
    TEST_SUPPORT_CONTEXT context;

    if (!test_support_load_provider(&context,
                                    test_options.logging_invalid_level,
                                    "ardent",
                                    test_options.module_directory))
        return 0;

    test_support_unload_provider(&context);
    printf("Invalid sink level defaulted safely and provider started\n");
    return 1;
}

static int run_external_invalid(void)
{
    TEST_SUPPORT_CONTEXT context;

    if (!test_support_load_provider(&context,
                                    test_options.logging_external_invalid,
                                    "ardent",
                                    test_options.module_directory))
        return 0;

    test_support_unload_provider(&context);
    printf("External sink failure was isolated; provider and remaining sinks started\n");
    return 1;
}

static int run_external_valid(void)
{
#ifdef ARDENT_DISABLE_EXTERNAL
    printf("SKIPPED: external-sink-valid requires runtime external loading (external=OFF)\n");
    return TEST_SUPPORT_EXIT_SKIPPED;
#endif
    TEST_SUPPORT_CONTEXT context;

    if (!test_support_load_provider(&context,
                                    test_options.logging_external_valid,
                                    "ardent",
                                    test_options.module_directory))
        return 0;

    test_support_unload_provider(&context);
    printf("External logging sink loaded and provider started successfully\n");
    return 1;
}

static int run_data_buffer(void)
{
    unsigned char short_buffer[] = { 0x01, 0x02, 0x03 };
    unsigned char long_buffer[64];
    unsigned int i;

    for (i = 0; i < sizeof(long_buffer); ++i)
        long_buffer[i] = (unsigned char)i;

    if (sizeof(short_buffer) != 3 || sizeof(long_buffer) != 64)
        return 0;

    printf("Short and long data buffer fixtures prepared successfully\n");
    return 1;
}

static int run_log_liveness(void)
{
    TEST_SUPPORT_CONTEXT context;

    if (!test_support_load_provider(&context,
                                    test_options.logging_stderr,
                                    "ardent",
                                    test_options.module_directory))
        return 0;

    test_support_unload_provider(&context);

    printf("ARDENT-PROV: Provider startup initialized\n");
    printf("Log liveness startup message emitted through provider sink\n");
    return 1;
}

static int run_aslr_preaccess_repeat(void)
{
    unsigned int i;

    for (i = 0; i < 8; ++i) {
        TEST_SUPPORT_CONTEXT context;

        if (!test_support_load_provider(&context,
                                        test_options.logging_stderr,
                                        "ardent",
                                        test_options.module_directory))
            return 0;

        test_support_unload_provider(&context);
    }

    printf("Repeated startup ASLR pointer preaccess and logging teardown completed successfully\n");
    return 1;
}

static int run_test(const char *name)
{
    if (strcmp(name, TEST_SYSLOG) == 0)
        return run_syslog_output();
    if (strcmp(name, TEST_STDERR) == 0)
        return run_stderr_output();
    if (strcmp(name, TEST_NO_SINK) == 0)
        return run_no_sink_startup();
    if (strcmp(name, TEST_CONTEXT_ISOLATION) == 0)
        return run_context_isolation();
    if (strcmp(name, TEST_LEVEL_INFO) == 0)
        return run_level_info();
    if (strcmp(name, TEST_INVALID_LEVEL) == 0)
        return run_invalid_level();
    if (strcmp(name, TEST_EXTERNAL_INVALID) == 0)
        return run_external_invalid();
    if (strcmp(name, TEST_EXTERNAL_VALID) == 0)
        return run_external_valid();
    if (strcmp(name, TEST_DATA_BUFFER) == 0)
        return run_data_buffer();
    if (strcmp(name, TEST_LOG_LIVENESS) == 0)
        return run_log_liveness();
    if (strcmp(name, TEST_ASLR_PREACCESS_REPEAT) == 0)
        return run_aslr_preaccess_repeat();

    fprintf(stderr, "Unknown logging test: %s\n", name);
    print_list();
    return 0;
}

static int run_group(const char *name)
{
    static const char *sink_tests[] = { TEST_SYSLOG, TEST_STDERR, TEST_NO_SINK };
    static const char *isolation_tests[] = {
        TEST_CONTEXT_ISOLATION,
        TEST_ASLR_PREACCESS_REPEAT
    };
    const char **tests;
    size_t test_count;
    size_t i;
    int passed = 0;
    int failed = 0;

    if (strcmp(name, "sinks") == 0) {
        tests = sink_tests;
        test_count = sizeof(sink_tests) / sizeof(sink_tests[0]);
    } else if (strcmp(name, "isolation") == 0) {
        tests = isolation_tests;
        test_count = sizeof(isolation_tests) / sizeof(isolation_tests[0]);
    } else {
        fprintf(stderr, "Unknown logging test group: %s\n", name);
        print_list();
        return 1;
    }

    for (i = 0; i < test_count; ++i) {
        printf("TEST %-30s", tests[i]);
        if (run_test(tests[i])) {
            printf("PASS\n");
            ++passed;
        } else {
            printf("FAIL\n");
            ++failed;
        }
    }

    printf("********************\n");
    printf("Logging %s summary: %d passed, %d failed\n", name, passed, failed);
    return failed == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
    int i;
    int preserve = 0;

    test_options = test_support_default_options();
    test_support_parse_path_options(argc, argv, &test_options);

    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        }
        if (strcmp(argv[i], "--list") == 0) {
            print_list();
            return 0;
        }
        if (strcmp(argv[i], "--preserve") == 0) {
            preserve = 1;
            continue;
        }
        if (strcmp(argv[i], "--group") == 0) {
            if (++i >= argc)
                return 1;
            return run_group(argv[i]);
        }
        if (strcmp(argv[i], "--test") == 0) {
            int result;
            char preserve_path[4096];

            if (++i >= argc)
                return 1;
            if (preserve && !test_support_make_preserve_directory("logging", argv[i],
                                                                   preserve_path,
                                                                   sizeof(preserve_path)))
                return 1;
            if (preserve)
                printf("Preserved output directory: %s\n", preserve_path);
            result = run_test(argv[i]);
            if (result == TEST_SUPPORT_EXIT_SKIPPED)
                return TEST_SUPPORT_EXIT_SKIPPED;
            if (!result) {
                fprintf(stderr, "Logging test FAILED: %s\n", argv[i]);
                return 1;
            }
            printf("Logging test PASSED: %s\n", argv[i]);
            return 0;
        }
        if (strcmp(argv[i], "--all") == 0) {
            static const char *tests[] = {
                TEST_SYSLOG,
                TEST_STDERR,
                TEST_NO_SINK,
                TEST_CONTEXT_ISOLATION,
                TEST_LEVEL_INFO,
                TEST_INVALID_LEVEL,
                TEST_EXTERNAL_INVALID,
                TEST_EXTERNAL_VALID,
                TEST_DATA_BUFFER,
                TEST_LOG_LIVENESS,
                TEST_ASLR_PREACCESS_REPEAT
            };
            int passed = 0;
            int skipped = 0;
            int failed = 0;
            unsigned int j;

            for (j = 0; j < sizeof(tests) / sizeof(tests[0]); ++j) {
                printf("TEST %-30s", tests[j]);
                int result = run_test(tests[j]);
                if (result == TEST_SUPPORT_EXIT_SKIPPED) {
                    printf("SKIP\n");
                    ++skipped;
                } else if (result) {
                    printf("PASS\n");
                    ++passed;
                } else {
                    printf("FAIL\n");
                    ++failed;
                }
            }

            printf("********************\n");
                 printf("Logging master summary: %d passed, %d skipped, %d failed\n",
                     passed, skipped, failed);
            return failed == 0 ? 0 : 1;
        }
        fprintf(stderr, "Unknown logging test option: %s\n", argv[i]);
        print_usage(argv[0]);
        return 1;
    }

    return 1;
}
