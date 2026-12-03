#include <stdio.h>
#include <string.h>

#include "openssl/crypto.h"
#include "openssl/evp.h"
#include "openssl/rand.h"
#include "openssl/provider.h"
#include "openssl/err.h"

#include "ardent/ardent_names.h"
#include "test_support.h"

static const char *const GROUP_DEFAULT = "lifecycle";
static const char *const TEST_LOAD_DEFAULT = "load-default-context";
static const char *const TEST_LOAD_SECONDARY = "load-secondary-context";
static const char *const TEST_PROVIDER_PARAMS = "provider-parameters";
static const char *const TEST_RAND_DEFAULT = "generate-rand-default";
static const char *const TEST_RAND_SECONDARY = "generate-rand-secondary";
static const char *const TEST_RELOAD = "repeat-load-unload";
static const char *const TEST_TWO_CONTEXTS = "independent-library-contexts";
static const char *const TEST_SANITY = "provider-sanity-status";
static TEST_SUPPORT_OPTIONS test_options;

static void print_usage(const char *program)
{
    printf("ARDent Provider Test Application\n");
    printf("Usage: %s [OPTION]\n\n", program);
    printf("Options:\n");
    printf("  --list                 List available test groups and individual tests\n");
    printf("  --group <name>         Run one named test group\n");
    printf("  --test <name>          Run one individual test\n");
    printf("  --all                  Run every individual test and print a master summary\n");
    printf("  --preserve             Preserve test artifacts for --test\n");
    printf("  -h, --help             Show this help\n\n");
    printf("Groups:\n");
    printf("  lifecycle              Provider loading, parameters, contexts, RAND, and teardown\n\n");
    printf("Examples:\n");
    printf("  %s --all\n", program);
    printf("  %s --group lifecycle\n", program);
    printf("  %s --test load-default-context\n", program);
}

static void print_list(void)
{
    printf("Provider test groups:\n");
    printf("  lifecycle\n");
    printf("\nProvider tests:\n");
    printf("  %s\n", TEST_LOAD_DEFAULT);
    printf("  %s\n", TEST_LOAD_SECONDARY);
    printf("  %s\n", TEST_PROVIDER_PARAMS);
    printf("  %s\n", TEST_RAND_DEFAULT);
    printf("  %s\n", TEST_RAND_SECONDARY);
    printf("  %s\n", TEST_RELOAD);
    printf("  %s\n", TEST_TWO_CONTEXTS);
    printf("  %s\n", TEST_SANITY);
}

static const char *test_config_default(void)
{
    return test_options.openssl_default;
}

static const char *test_config_secondary(void)
{
    return test_options.openssl_secondary;
}

static const char *test_module_directory(void)
{
    return test_options.module_directory;
}

static int test_load_default(void)
{
    TEST_SUPPORT_CONTEXT context;
    int ok;

    const char *config = test_config_default();
    if (!config) {
        fprintf(stderr, "Missing ARDENT_TEST_OPENSSL_DEFAULT\n");
        return 0;
    }

    ok = test_support_load_provider(&context, config, "ardent", test_module_directory());
    if (!ok)
        return 0;

    ok = test_support_get_provider_params(context.provider);
    test_support_unload_provider(&context);
    return ok;
}

static int test_load_secondary(void)
{
    TEST_SUPPORT_CONTEXT context;
    int ok;

    const char *config = test_config_secondary();
    if (!config) {
        fprintf(stderr, "Missing ARDENT_TEST_OPENSSL_SECONDARY\n");
        return 0;
    }

    ok = test_support_load_provider(&context, config, "ardent", test_module_directory());
    if (!ok)
        return 0;

    ok = test_support_get_provider_params(context.provider);
    test_support_unload_provider(&context);
    return ok;
}

static int test_provider_params(void)
{
    TEST_SUPPORT_CONTEXT context;
    int ok;

    if (!test_support_load_provider(&context,
                                    test_config_default(),
                                    "ardent",
                                    test_module_directory()))
        return 0;

    ok = test_support_get_provider_params(context.provider);
    test_support_unload_provider(&context);
    return ok;
}

static int generate_rand(const char *config_name, const char *context_name)
{
    TEST_SUPPORT_CONTEXT context;
    EVP_RAND *rand = NULL;
    EVP_RAND_CTX *rand_ctx = NULL;
    unsigned char bytes[32];
    int all_zero = 1;
    size_t i;

    if (!test_support_load_provider(&context,
                                    config_name,
                                    "ardent",
                                    test_module_directory()))
        return 0;

    rand = EVP_RAND_fetch(context.libctx, "SEED-SRC", "provider=ardent");
    if (!rand) {
        fprintf(stderr, "[%s] Failed to fetch SEED-SRC\n", context_name);
        test_support_print_openssl_errors("OpenSSL");
        test_support_unload_provider(&context);
        return 0;
    }

    rand_ctx = EVP_RAND_CTX_new(rand, NULL);
    if (!rand_ctx) {
        fprintf(stderr, "[%s] Failed to create SEED-SRC context\n", context_name);
        test_support_print_openssl_errors("OpenSSL");
        EVP_RAND_free(rand);
        test_support_unload_provider(&context);
        return 0;
    }

    if (!EVP_RAND_instantiate(rand_ctx, 128, 0, NULL, 0, NULL)) {
        fprintf(stderr, "[%s] Failed to instantiate SEED-SRC\n", context_name);
        test_support_print_openssl_errors("OpenSSL");
        EVP_RAND_CTX_free(rand_ctx);
        EVP_RAND_free(rand);
        test_support_unload_provider(&context);
        return 0;
    }

    if (!EVP_RAND_generate(rand_ctx, bytes, sizeof(bytes), 128, 0, NULL, 0)) {
        fprintf(stderr, "[%s] Failed to generate 32 bytes\n", context_name);
        test_support_print_openssl_errors("OpenSSL");
        EVP_RAND_CTX_free(rand_ctx);
        EVP_RAND_free(rand);
        test_support_unload_provider(&context);
        return 0;
    }

    for (i = 0; i < sizeof(bytes); ++i)
        all_zero &= bytes[i] == 0;

    EVP_RAND_CTX_free(rand_ctx);
    EVP_RAND_free(rand);
    test_support_unload_provider(&context);

    if (all_zero) {
        fprintf(stderr, "[%s] Generated output unexpectedly contained only zeros\n", context_name);
        return 0;
    }

    printf("[%s] Generated 32 bytes successfully\n", context_name);
    return 1;
}

static int test_rand_default(void)
{
    return generate_rand(test_config_default(), "default");
}

static int test_rand_secondary(void)
{
    return generate_rand(test_config_secondary(), "secondary");
}

static int test_reload(void)
{
    unsigned int i;

    for (i = 0; i < 3; ++i) {
        TEST_SUPPORT_CONTEXT context;
        if (!test_support_load_provider(&context,
                                        i & 1 ? test_config_secondary() : test_config_default(),
                                        "ardent",
                                        test_module_directory()))
            return 0;
        if (!test_support_get_provider_params(context.provider)) {
            test_support_unload_provider(&context);
            return 0;
        }
        test_support_unload_provider(&context);
    }

    return 1;
}

static int test_two_contexts(void)
{
    TEST_SUPPORT_CONTEXT first;
    TEST_SUPPORT_CONTEXT second;

    if (!test_support_load_provider(&first, test_config_default(), "ardent",
                                    test_module_directory()))
        return 0;
    if (!test_support_load_provider(&second, test_config_secondary(), "ardent",
                                    test_module_directory())) {
        test_support_unload_provider(&first);
        return 0;
    }

    if (!test_support_get_provider_params(first.provider) ||
        !test_support_get_provider_params(second.provider)) {
        test_support_unload_provider(&second);
        test_support_unload_provider(&first);
        return 0;
    }

    test_support_unload_provider(&second);
    test_support_unload_provider(&first);
    return 1;
}

static int test_provider_sanity(void)
{
    TEST_SUPPORT_CONTEXT context;

    if (!test_support_load_provider(&context, test_config_default(), "ardent",
                                    test_module_directory()))
        return 0;

    if (!test_support_get_provider_params(context.provider)) {
        test_support_unload_provider(&context);
        return 0;
    }

    test_support_unload_provider(&context);
    return 1;
}

static int run_test(const char *name)
{
    if (strcmp(name, TEST_LOAD_DEFAULT) == 0)
        return test_load_default();
    if (strcmp(name, TEST_LOAD_SECONDARY) == 0)
        return test_load_secondary();
    if (strcmp(name, TEST_PROVIDER_PARAMS) == 0)
        return test_provider_params();
    if (strcmp(name, TEST_RAND_DEFAULT) == 0)
        return test_rand_default();
    if (strcmp(name, TEST_RAND_SECONDARY) == 0)
        return test_rand_secondary();
    if (strcmp(name, TEST_RELOAD) == 0)
        return test_reload();
    if (strcmp(name, TEST_TWO_CONTEXTS) == 0)
        return test_two_contexts();
    if (strcmp(name, TEST_SANITY) == 0)
        return test_provider_sanity();

    fprintf(stderr, "Unknown provider test: %s\n", name);
    print_list();
    return 0;
}

static int run_group(const char *name)
{
    static const char *tests[] = {
        TEST_LOAD_DEFAULT,
        TEST_LOAD_SECONDARY,
        TEST_PROVIDER_PARAMS,
        TEST_RAND_DEFAULT,
        TEST_RAND_SECONDARY,
        TEST_RELOAD,
        TEST_TWO_CONTEXTS,
        TEST_SANITY
    };
    unsigned int i;
    int failed = 0;
    int passed = 0;

    if (strcmp(name, GROUP_DEFAULT) != 0) {
        fprintf(stderr, "Unknown provider test group: %s\n", name);
        print_list();
        return 1;
    }

    for (i = 0; i < sizeof(tests) / sizeof(tests[0]); ++i) {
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
    printf("Provider lifecycle summary: %d passed, %d failed\n", passed, failed);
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
            if (++i >= argc) {
                fprintf(stderr, "--group requires a name\n");
                return 1;
            }
            return run_group(argv[i]);
        }
        if (strcmp(argv[i], "--test") == 0) {
            char preserve_path[4096];

            if (++i >= argc) {
                fprintf(stderr, "--test requires a name\n");
                return 1;
            }
            if (preserve && !test_support_make_preserve_directory("provider", argv[i], preserve_path, sizeof(preserve_path)))
                return 1;
            if (preserve)
                printf("Preserved output directory: %s\n", preserve_path);
            if (!run_test(argv[i])) {
                fprintf(stderr, "Provider test FAILED: %s\n", argv[i]);
                return 1;
            }
            printf("Provider test PASSED: %s\n", argv[i]);
            return 0;
        }
        if (strcmp(argv[i], "--all") == 0) {
            static const char *tests[] = {
                TEST_LOAD_DEFAULT,
                TEST_LOAD_SECONDARY,
                TEST_PROVIDER_PARAMS,
                TEST_RAND_DEFAULT,
                TEST_RAND_SECONDARY,
                TEST_RELOAD,
                TEST_TWO_CONTEXTS,
                TEST_SANITY
            };
            int passed = 0;
            int failed = 0;
            unsigned int j;

            for (j = 0; j < sizeof(tests) / sizeof(tests[0]); ++j) {
                printf("TEST %-30s", tests[j]);
                if (run_test(tests[j])) {
                    printf("PASS\n");
                    ++passed;
                } else {
                    printf("FAIL\n");
                    ++failed;
                }
            }

            printf("********************\n");
            printf("Provider master summary: %d/%zu passed, %d failed\n",
                   passed, sizeof(tests) / sizeof(tests[0]), failed);
            return failed == 0 ? 0 : 1;
        }
        fprintf(stderr, "Unknown provider test option: %s\n", argv[i]);
        print_usage(argv[0]);
        return 1;
    }

    return 1;
}
