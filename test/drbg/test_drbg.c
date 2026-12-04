#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include "ardent/ardent.h"
#include "crypto/drbg.h"
#include "seeding/seed_control.h"

ARDENT_RESULT drbg_generate_ex(ARDENT_DRBG_CTX *ctx,
                               uint8_t *rand,
                               uint32_t rand_len,
                               const uint8_t *entropy,
                               size_t entropy_len,
                               const uint8_t *additional,
                               uint32_t additional_len);

#define TEST_RBG2_REPRODUCE "rbg2-deterministic-reproduction"
#define TEST_RBG3_REPRODUCE "rbg3-deterministic-reproduction"
#define TEST_PERSONALIZATION "personalization-sensitivity"
#define TEST_ENTROPY "entropy-stream-sensitivity"
#define TEST_NONDEGENERATE "non-degenerate-output"
#define TEST_GATHER_FAILURE "instantiate-gather-failure"
#define TEST_GENERATE_UNINSTANTIATED "generate-before-instantiate"
#define TEST_ZEROIZATION "uninstantiate-zeroization"
#define TEST_MAX_REQUEST "maximum-request-deterministic"
#define TEST_REQUEST_TOO_LARGE "request-too-large"
#define TEST_GOLDEN "golden-vector"

static uint64_t scripted_position;
static uint32_t scripted_salt;
static int scripted_fail_at;
static int scripted_calls;

static void reset_script(uint32_t salt, int fail_at)
{
    scripted_position = 0;
    scripted_salt = salt;
    scripted_fail_at = fail_at;
    scripted_calls = 0;
}

static uint8_t scripted_byte(uint64_t position, uint32_t salt)
{
    uint64_t value = (position + 1) * 6364136223846793005ULL
                   + (uint64_t)salt * 1442695040888963407ULL;
    return (uint8_t)(value >> 33);
}

ARDENT_RESULT seed_control_gather(SEED_CONTROL_CTX *ctx,
                                  uint8_t **out,
                                  size_t *out_len,
                                  size_t nbits,
                                  int validated)
{
    size_t byte_count;
    uint8_t *buffer;
    size_t i;

    (void)ctx;
    (void)validated;

    if (!out || !out_len)
        return ARDENT_R_INVALID_ARG;

    if (scripted_fail_at >= 0 && scripted_calls >= scripted_fail_at) {
        ++scripted_calls;
        *out = NULL;
        *out_len = 0;
        return ARDENT_R_SEED_FATAL_ERROR;
    }

    ++scripted_calls;
    byte_count = (nbits + 7) / 8;
    buffer = (uint8_t *)malloc(byte_count);
    if (!buffer)
        return ARDENT_R_MALLOC_FAIL;

    for (i = 0; i < byte_count; ++i)
        buffer[i] = scripted_byte(scripted_position++, scripted_salt);

    *out = buffer;
    *out_len = byte_count;
    return ARDENT_R_SUCCESS;
}

int ardent_trace_seed_enabled = 0;

void ardent_trace_fmt(const char *module, const char *format, ...)
{
    (void)module;
    (void)format;
}

void ardent_log(ARDENT_LOGGING_CTX *ctx, LogLevel level,
                const char *module, const char *format, ...)
{
    (void)ctx;
    (void)level;
    (void)module;
    (void)format;
}

const unsigned char ardent_integrity_key[] = { 0xA5 };
const size_t ardent_integrity_key_len = sizeof(ardent_integrity_key);

static void print_usage(const char *program)
{
    printf("ARDent DRBG Mechanism Test Application\n");
    printf("Usage: %s [OPTION]\n\n", program);
    printf("Options:\n");
    printf("  --list                 List available test groups and individual tests\n");
    printf("  --group <name>         Run the drbg test group\n");
    printf("  --test <name>          Run one individual DRBG test\n");
    printf("  --all                  Run every individual test and print a master summary\n");
    printf("  --vectors <directory>  Directory containing golden-vector fixtures\n");
    printf("  -h, --help             Show this help\n\n");
    printf("Groups:\n");
    printf("  drbg                   Deterministic DRBG mechanism tests\n\n");
}

static void print_list(void)
{
    printf("DRBG test groups:\n");
    printf("  drbg\n");
    printf("\nDRBG tests:\n");
    printf("  %s\n", TEST_RBG2_REPRODUCE);
    printf("  %s\n", TEST_RBG3_REPRODUCE);
    printf("  %s\n", TEST_PERSONALIZATION);
    printf("  %s\n", TEST_ENTROPY);
    printf("  %s\n", TEST_NONDEGENERATE);
    printf("  %s\n", TEST_GATHER_FAILURE);
    printf("  %s\n", TEST_GENERATE_UNINSTANTIATED);
    printf("  %s\n", TEST_ZEROIZATION);
    printf("  %s\n", TEST_MAX_REQUEST);
    printf("  %s\n", TEST_REQUEST_TOO_LARGE);
    printf("  %s\n", TEST_GOLDEN);
}

static int generate_session(uint32_t salt,
                            RBG_ENTROPY_MODE mode,
                            const uint8_t *personalization,
                            uint32_t personalization_len,
                            uint8_t *output,
                            uint32_t output_len)
{
    ARDENT_RESULT result = ARDENT_R_SUCCESS;
    ARDENT_DRBG_CTX *ctx;

    reset_script(salt, -1);
    ctx = (ARDENT_DRBG_CTX *)drbg_new(NULL, NULL, mode, &result);
    if (!ctx)
        return 0;

    result = drbg_instantiate(ctx, ARDENT_SECURITY_STRENGTH_BITS,
                              personalization, personalization_len);
    if (result == ARDENT_R_SUCCESS)
        result = drbg_generate(ctx, output, output_len);

    drbg_uninstantiate(ctx);
    drbg_free(ctx);
    return result == ARDENT_R_SUCCESS;
}

static int test_reproduction(RBG_ENTROPY_MODE mode,
                             uint32_t salt,
                             const char *personalization)
{
    uint8_t first[128];
    uint8_t second[128];

    memset(first, 0, sizeof(first));
    memset(second, 0, sizeof(second));

    return generate_session(salt, mode,
                            (const uint8_t *)personalization,
                            (uint32_t)strlen(personalization),
                            first, sizeof(first))
        && generate_session(salt, mode,
                            (const uint8_t *)personalization,
                            (uint32_t)strlen(personalization),
                            second, sizeof(second))
        && memcmp(first, second, sizeof(first)) == 0;
}

static int test_rbg2_reproduction(void)
{
    return test_reproduction(ENTROPY_MODE_RBG2, 0x2222u,
                             "ardent-test-personalization-a");
}

static int test_rbg3_reproduction(void)
{
    return test_reproduction(ENTROPY_MODE_RBG3, 0x1111u,
                             "ardent-test-personalization-a");
}

static int test_personalization(void)
{
    static const uint8_t first_name[] = "ardent-test-personalization-a";
    static const uint8_t second_name[] = "ardent-test-personalization-b";
    uint8_t first[128];
    uint8_t second[128];

    return generate_session(0x1111u, ENTROPY_MODE_RBG3,
                            first_name, sizeof(first_name) - 1,
                            first, sizeof(first))
        && generate_session(0x1111u, ENTROPY_MODE_RBG3,
                            second_name, sizeof(second_name) - 1,
                            second, sizeof(second))
        && memcmp(first, second, sizeof(first)) != 0;
}

static int test_entropy(void)
{
    static const uint8_t personalization[] = "ardent-test-personalization-a";
    uint8_t first[128];
    uint8_t second[128];

    return generate_session(0x1111u, ENTROPY_MODE_RBG3,
                            personalization, sizeof(personalization) - 1,
                            first, sizeof(first))
        && generate_session(0x9999u, ENTROPY_MODE_RBG3,
                            personalization, sizeof(personalization) - 1,
                            second, sizeof(second))
        && memcmp(first, second, sizeof(first)) != 0;
}

static int test_nondegenerate(void)
{
    static const uint8_t personalization[] = "ardent-test-personalization-a";
    uint8_t output[128];
    size_t i;

    if (!generate_session(0x1111u, ENTROPY_MODE_RBG3,
                          personalization, sizeof(personalization) - 1,
                          output, sizeof(output)))
        return 0;

    for (i = 1; i < sizeof(output); ++i)
        if (output[i] != output[0])
            return 1;
    return 0;
}

static int test_gather_failure(void)
{
    ARDENT_RESULT result = ARDENT_R_SUCCESS;
    ARDENT_DRBG_CTX *ctx;

    reset_script(0x1111u, 0);
    ctx = (ARDENT_DRBG_CTX *)drbg_new(NULL, NULL,
                                      ENTROPY_MODE_RBG3, &result);
    if (!ctx)
        return 0;

    result = drbg_instantiate(ctx, ARDENT_SECURITY_STRENGTH_BITS, NULL, 0);
    drbg_uninstantiate(ctx);
    drbg_free(ctx);
    return result != ARDENT_R_SUCCESS;
}

static int test_generate_uninstantiated(void)
{
    ARDENT_RESULT result = ARDENT_R_SUCCESS;
    ARDENT_DRBG_CTX *ctx;
    uint8_t output[32];

    reset_script(0x1111u, -1);
    ctx = (ARDENT_DRBG_CTX *)drbg_new(NULL, NULL,
                                      ENTROPY_MODE_RBG3, &result);
    if (!ctx)
        return 0;

    result = drbg_generate(ctx, output, sizeof(output));
    drbg_free(ctx);
    return result != ARDENT_R_SUCCESS;
}

static int test_zeroization(void)
{
    ARDENT_RESULT result = ARDENT_R_SUCCESS;
    ARDENT_DRBG_CTX *ctx;
    uint8_t output[64];
    static const uint8_t personalization[] = "ardent-test-personalization-a";

    reset_script(0x1111u, -1);
    ctx = (ARDENT_DRBG_CTX *)drbg_new(NULL, NULL,
                                      ENTROPY_MODE_RBG3, &result);
    if (!ctx)
        return 0;

    result = drbg_instantiate(ctx, ARDENT_SECURITY_STRENGTH_BITS,
                              personalization, sizeof(personalization) - 1);
    if (result != ARDENT_R_SUCCESS)
        goto fail;

    result = drbg_generate(ctx, output, sizeof(output));
    if (result != ARDENT_R_SUCCESS)
        goto fail;

    drbg_uninstantiate(ctx);
    result = drbg_verify_zeroization(ctx) ? ARDENT_R_SUCCESS : ARDENT_R_INTERNAL_HASH_FAIL;
    drbg_free(ctx);
    return result == ARDENT_R_SUCCESS;

fail:
    drbg_uninstantiate(ctx);
    drbg_free(ctx);
    return 0;
}

static int test_maximum_request(void)
{
    uint8_t first[DRBG_MAX_BYTES_PER_REQUEST];
    uint8_t second[DRBG_MAX_BYTES_PER_REQUEST];

    return generate_session(0x3333u, ENTROPY_MODE_RBG3, NULL, 0,
                            first, sizeof(first))
        && generate_session(0x3333u, ENTROPY_MODE_RBG3, NULL, 0,
                            second, sizeof(second))
        && memcmp(first, second, sizeof(first)) == 0;
}

static int test_request_too_large(void)
{
    ARDENT_RESULT result;
    ARDENT_DRBG_CTX *ctx;
    uint8_t output[DRBG_MAX_BYTES_PER_REQUEST + 1];

    reset_script(0x1111u, -1);
    ctx = (ARDENT_DRBG_CTX *)drbg_new(NULL, NULL,
                                      ENTROPY_MODE_RBG3, &result);
    if (!ctx)
        return 0;

    result = drbg_instantiate(ctx, ARDENT_SECURITY_STRENGTH_BITS, NULL, 0);
    if (result != ARDENT_R_SUCCESS) {
        drbg_free(ctx);
        return 0;
    }

    result = drbg_generate_ex(ctx, output, sizeof(output), NULL, 0, NULL, 0);
    drbg_uninstantiate(ctx);
    drbg_free(ctx);
    return result == ARDENT_R_DRBG_REQUEST_TOO_LARGE;
}

static int test_golden(const char *vectors_directory)
{
    static const uint8_t personalization[] = "ardent-golden-vector";
    static const char filename[] = "drbg_rbg3_kat.hex";
    uint8_t output[64];
    char actual[131];
    char expected[131];
    char path[1024];
    FILE *fixture;
    size_t i;

    if (!vectors_directory)
        return 2;

    if (!generate_session(0x60D5EEDu, ENTROPY_MODE_RBG3,
                          personalization, sizeof(personalization) - 1,
                          output, sizeof(output)))
        return 0;

    for (i = 0; i < sizeof(output); ++i)
        snprintf(actual + 2 * i, 3, "%02x", output[i]);

    snprintf(path, sizeof(path), "%s/%s", vectors_directory, filename);

    if (getenv("ARDENT_UPDATE_GOLDEN") != NULL) {
        fixture = fopen(path, "w");
        if (!fixture)
            return 0;
        fprintf(fixture, "%s\n", actual);
        fclose(fixture);
        return 1;
    }

    fixture = fopen(path, "r");
    if (!fixture || !fgets(expected, sizeof(expected), fixture)) {
        if (fixture)
            fclose(fixture);
        return 2;
    }

    fclose(fixture);
    expected[strcspn(expected, "\r\n")] = '\0';
    return strcmp(actual, expected) == 0 ? 1 : 0;
}

static int run_test(const char *name,
                    const char *vectors_directory)
{
    if (strcmp(name, TEST_RBG2_REPRODUCE) == 0)
        return test_rbg2_reproduction();
    if (strcmp(name, TEST_RBG3_REPRODUCE) == 0)
        return test_rbg3_reproduction();
    if (strcmp(name, TEST_PERSONALIZATION) == 0)
        return test_personalization();
    if (strcmp(name, TEST_ENTROPY) == 0)
        return test_entropy();
    if (strcmp(name, TEST_NONDEGENERATE) == 0)
        return test_nondegenerate();
    if (strcmp(name, TEST_GATHER_FAILURE) == 0)
        return test_gather_failure();
    if (strcmp(name, TEST_GENERATE_UNINSTANTIATED) == 0)
        return test_generate_uninstantiated();
    if (strcmp(name, TEST_ZEROIZATION) == 0)
        return test_zeroization();
    if (strcmp(name, TEST_MAX_REQUEST) == 0)
        return test_maximum_request();
    if (strcmp(name, TEST_REQUEST_TOO_LARGE) == 0)
        return test_request_too_large();
    if (strcmp(name, TEST_GOLDEN) == 0)
        return test_golden(vectors_directory);

    fprintf(stderr, "Unknown DRBG test: %s\n", name);
    print_list();
    return 0;
}

int main(int argc, char **argv)
{
    static const char *tests[] = {
        TEST_RBG2_REPRODUCE,
        TEST_RBG3_REPRODUCE,
        TEST_PERSONALIZATION,
        TEST_ENTROPY,
        TEST_NONDEGENERATE,
        TEST_GATHER_FAILURE,
        TEST_GENERATE_UNINSTANTIATED,
        TEST_ZEROIZATION,
        TEST_MAX_REQUEST,
        TEST_REQUEST_TOO_LARGE,
        TEST_GOLDEN
    };
    const char *vectors_directory = NULL;
    unsigned int i;

    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    for (i = 1; i < (unsigned int)argc; ++i) {
        if (strcmp(argv[i], "--vectors") == 0) {
            if (++i >= (unsigned int)argc)
                return 1;
            vectors_directory = argv[i];
            continue;
        }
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
            result = run_test(argv[i], vectors_directory);
            if (result == 2) {
                printf("SKIPPED: golden-vector fixture unavailable: %s\n", argv[i]);
                return 77;
            }
            if (!result) {
                fprintf(stderr, "DRBG test FAILED: %s\n", argv[i]);
                return 1;
            }
            printf("DRBG test PASSED: %s\n", argv[i]);
            return 0;
        }
        if (strcmp(argv[i], "--group") == 0 || strcmp(argv[i], "--all") == 0) {
            unsigned int j;
            int passed = 0;
            int skipped = 0;
            int failed = 0;

            if (strcmp(argv[i], "--group") == 0) {
                if (++i >= (unsigned int)argc) {
                    fprintf(stderr, "--group requires a name\n");
                    return 1;
                }
                if (strcmp(argv[i], "drbg") != 0) {
                    fprintf(stderr, "Unknown DRBG test group: %s\n", argv[i]);
                    print_list();
                    return 1;
                }
            }

            for (j = 0; j < sizeof(tests) / sizeof(tests[0]); ++j) {
                int result = run_test(tests[j], vectors_directory);

                printf("TEST %-35s", tests[j]);
                if (result == 2) {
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
            printf("DRBG master summary: %d passed, %d skipped, %d failed\n",
                   passed, skipped, failed);
            return failed == 0 ? 0 : 1;
        }

        fprintf(stderr, "Unknown DRBG test option: %s\n", argv[i]);
        print_usage(argv[0]);
        return 1;
    }

    return 1;
}
