#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "openssl/bio.h"
#include "openssl/crypto.h"

#include "ardent/ardent_cpuinfo.h"
#include "test_support.h"

static TEST_SUPPORT_OPTIONS test_options;

static int test_cpu_feature_consistency(void)
{
    CPUIDinfo info;

    get_cpuid(&info, 0, 0);
    if (check_is_intel() && check_is_amd())
        return 0;
    if (check_rdrand_support() && !check_is_intel() && !check_is_amd())
        return 0;
    if (check_rdseed_support() && !check_is_intel() && !check_is_amd())
        return 0;
    return 1;
}

static int test_missing_config(void)
{
    TEST_SUPPORT_CONTEXT context;

    if (test_support_load_provider(&context,
                                   "/definitely/missing/openssl.cnf",
                                   "ardent",
                                   test_options.module_directory)) {
        test_support_unload_provider(&context);
        return 0;
    }
    return 1;
}

static int test_invalid_config(void)
{
    TEST_SUPPORT_CONTEXT context;

    if (test_support_load_provider(&context,
                                   test_options.seeding_invalid,
                                   "ardent",
                                   test_options.module_directory)) {
        test_support_unload_provider(&context);
        return 0;
    }
    return 1;
}

static int test_unknown_config(void)
{
    TEST_SUPPORT_CONTEXT context;
    if (test_support_load_provider(&context, test_options.seeding_unknown,
                                   "ardent", test_options.module_directory)) {
        test_support_unload_provider(&context);
        return 0;
    }
    return 1;
}

static int test_missing_source_config(void)
{
    TEST_SUPPORT_CONTEXT context;
    if (test_support_load_provider(&context, test_options.seeding_missing,
                                   "ardent", test_options.module_directory)) {
        test_support_unload_provider(&context);
        return 0;
    }
    return 1;
}

static int test_memory_bio_roundtrip(void)
{
    static const unsigned char input[] = "ARDent BIO interoperability test";
    unsigned char output[64] = {0};
    BIO *bio = BIO_new_mem_buf(input, (int)sizeof(input) - 1);
    int read_len;

    if (!bio)
        return 0;
    read_len = BIO_read(bio, output, sizeof(output));
    BIO_free(bio);
    if (read_len != (int)sizeof(input) - 1)
        return 0;
    return memcmp(input, output, sizeof(input) - 1) == 0;
}

static void print_usage(const char *program)
{
    printf("ARDent Runtime Test Application\n");
    printf("Usage: %s [OPTION]\n\n", program);
    printf("Options:\n");
    printf("  --list                 List available test groups and individual tests\n");
    printf("  --group <name>         Run the runtime test group\n");
    printf("  --test <name>          Run one individual runtime test\n");
    printf("  --all                  Run every individual test and print a master summary\n");
    printf("  -h, --help             Show this help\n\n");
    printf("Groups:\n");
    printf("  runtime                CPU, configuration, and BIO runtime tests\n\n");
}

static void print_list(void)
{
    printf("Runtime test groups:\n");
    printf("  runtime\n");
    printf("\nRuntime tests:\n");
    printf("  cpu-feature-consistency\n");
    printf("  missing-config-rejection\n");
    printf("  invalid-config-rejection\n");
    printf("  unknown-config-rejection\n");
    printf("  missing-source-config-rejection\n");
    printf("  memory-bio-roundtrip\n");
}

static int run_test(const char *name)
{
    if (strcmp(name, "cpu-feature-consistency") == 0)
        return test_cpu_feature_consistency();
    if (strcmp(name, "missing-config-rejection") == 0)
        return test_missing_config();
    if (strcmp(name, "invalid-config-rejection") == 0)
        return test_invalid_config();
    if (strcmp(name, "unknown-config-rejection") == 0)
        return test_unknown_config();
    if (strcmp(name, "missing-source-config-rejection") == 0)
        return test_missing_source_config();
    if (strcmp(name, "memory-bio-roundtrip") == 0)
        return test_memory_bio_roundtrip();

    fprintf(stderr, "Unknown runtime test: %s\n", name);
    print_list();
    return 0;
}

int main(int argc, char **argv)
{
    static const char *tests[] = {
        "cpu-feature-consistency",
        "missing-config-rejection",
        "invalid-config-rejection",
        "unknown-config-rejection",
        "memory-bio-roundtrip",
        "missing-source-config-rejection"
    };
    unsigned int i;

    test_options = test_support_default_options();
    test_support_parse_path_options(argc, argv, &test_options);

    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    for (i = 1; i < (unsigned int)argc; ++i) {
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

            if (++i >= (unsigned int)argc) {
                fprintf(stderr, "--test requires a name\n");
                return 1;
            }
            result = run_test(argv[i]);
            if (!result) {
                fprintf(stderr, "Runtime test FAILED: %s\n", argv[i]);
                return 1;
            }
            printf("Runtime test PASSED: %s\n", argv[i]);
            return 0;
        }
        if (strcmp(argv[i], "--group") == 0) {
            unsigned int j;
            int passed = 0;
            int failed = 0;

            if (++i >= (unsigned int)argc) {
                fprintf(stderr, "--group requires a name\n");
                return 1;
            }
            if (strcmp(argv[i], "runtime") != 0) {
                fprintf(stderr, "Unknown runtime test group: %s\n", argv[i]);
                print_list();
                return 1;
            }

            for (j = 0; j < sizeof(tests) / sizeof(tests[0]); ++j) {
                int result = run_test(tests[j]);
                printf("TEST %-35s %s\n", tests[j], result ? "PASS" : "FAIL");
                if (result)
                    ++passed;
                else
                    ++failed;
            }

            printf("********************\n");
            printf("Runtime runtime summary: %d passed, %d failed\n", passed, failed);
            return failed == 0 ? 0 : 1;
        }
        if (strcmp(argv[i], "--all") == 0) {
            unsigned int j;
            int passed = 0;
            int failed = 0;

            for (j = 0; j < sizeof(tests) / sizeof(tests[0]); ++j) {
                int result = run_test(tests[j]);
                printf("TEST %-35s %s\n", tests[j], result ? "PASS" : "FAIL");
                if (result)
                    ++passed;
                else
                    ++failed;
            }

            printf("********************\n");
            printf("Runtime master summary: %d passed, %d failed\n", passed, failed);
            return failed == 0 ? 0 : 1;
        }

        fprintf(stderr, "Unknown runtime test option: %s\n", argv[i]);
        print_usage(argv[0]);
        return 1;
    }

    return 1;
}
