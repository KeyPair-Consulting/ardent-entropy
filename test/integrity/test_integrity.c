#include <stdio.h>
#include <string.h>
#include <errno.h>

#include "ardent/ardent.h"
#include "ardent_integrity.h"
#include "test_support.h"
#include "openssl/err.h"

static TEST_SUPPORT_OPTIONS test_options;

static int test_valid_module_mac(void)
{
    unsigned char mac[32];
    size_t mac_len = sizeof(mac);
    char module[1024];

    snprintf(module, sizeof(module), "%s/ardent.so", test_options.module_directory);
    if (integrity_check_file(module, NULL, 0, mac, &mac_len) != ARDENT_R_SUCCESS)
        return 0;

    return mac_len == sizeof(mac);
}

static int test_missing_module(void)
{
    unsigned char mac[32];
    size_t mac_len = sizeof(mac);

    ARDENT_RESULT result = integrity_check_file("/definitely/missing/ardent.so", NULL, 0,
                                                mac, &mac_len);
    return result == ARDENT_R_FILE_NOT_VALID;
}

static int test_invalid_arguments(void)
{
    unsigned char mac[32];
    size_t mac_len = sizeof(mac);

    if (integrity_check_file(NULL, NULL, 0, mac, &mac_len) != ARDENT_R_INVALID_ARG)
        return 0;
    if (integrity_check_file("anything", NULL, 0, NULL, &mac_len) != ARDENT_R_SUCCESS)
        return 0;
    mac_len = 1;
    if (integrity_check_file("anything", NULL, 0, mac, &mac_len) != ARDENT_R_INVALID_ARG)
        return 0;
    return 1;
}

static int test_mismatched_provider_mac(void)
{
    TEST_SUPPORT_CONTEXT context;

    if (test_support_load_provider(&context,
                                   test_options.integrity_mismatch,
                                   "ardent",
                                   test_options.module_directory)) {
        test_support_unload_provider(&context);
        return 0;
    }
    ERR_clear_error();
    return 1;
}

static void print_usage(const char *program)
{
    printf("ARDent Integrity Test Application\n");
    printf("Usage: %s [OPTION]\n\n", program);
    printf("Options:\n");
    printf("  --list                 List available test groups and individual tests\n");
    printf("  --group <name>         Run the integrity test group\n");
    printf("  --test <name>          Run one individual integrity test\n");
    printf("  --all                  Run every individual test and print a master summary\n");
    printf("  -h, --help             Show this help\n\n");
    printf("Groups:\n");
    printf("  integrity              Module HMAC and integrity tests\n\n");
}

static void print_list(void)
{
    printf("Integrity test groups:\n");
    printf("  integrity\n");
    printf("\nIntegrity tests:\n");
    printf("  valid-module-mac\n");
    printf("  missing-module\n");
    printf("  invalid-integrity-arguments\n");
    printf("  mismatched-provider-mac\n");
}

static int run_test(const char *name)
{
    if (strcmp(name, "valid-module-mac") == 0)
        return test_valid_module_mac();
    if (strcmp(name, "missing-module") == 0)
        return test_missing_module();
    if (strcmp(name, "invalid-integrity-arguments") == 0)
        return test_invalid_arguments();
    if (strcmp(name, "mismatched-provider-mac") == 0)
        return test_mismatched_provider_mac();

    fprintf(stderr, "Unknown integrity test: %s\n", name);
    print_list();
    return 0;
}

int main(int argc, char **argv)
{
    static const char *tests[] = {
        "valid-module-mac",
        "missing-module",
        "invalid-integrity-arguments",
        "mismatched-provider-mac"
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

            if (++i >= (unsigned int)argc)
                return 1;
            result = run_test(argv[i]);
            if (!result) {
                fprintf(stderr, "Integrity test FAILED: %s\n", argv[i]);
                return 1;
            }
            printf("Integrity test PASSED: %s\n", argv[i]);
            return 0;
        }
        if (strcmp(argv[i], "--group") == 0 || strcmp(argv[i], "--all") == 0) {
            unsigned int j;
            int passed = 0;
            int failed = 0;

            if (strcmp(argv[i], "--group") == 0) {
                if (++i >= (unsigned int)argc)
                    return 1;
                if (strcmp(argv[i], "integrity") != 0) {
                    fprintf(stderr, "Unknown integrity test group: %s\n", argv[i]);
                    return 1;
                }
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
            printf("Integrity master summary: %d passed, %d failed\n", passed, failed);
            return failed == 0 ? 0 : 1;
        }

        fprintf(stderr, "Unknown integrity test option: %s\n", argv[i]);
        print_usage(argv[0]);
        return 1;
    }

    return 1;
}
