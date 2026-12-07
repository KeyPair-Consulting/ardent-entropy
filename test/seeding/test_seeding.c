#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <float.h>
#include <math.h>

#include "openssl/crypto.h"
#include "openssl/evp.h"
#include "openssl/err.h"

#include "ardent/ardent.h"
#include "ardent/ardent_names_optest.h"
#include "ardent/ardent_cpuinfo.h"
#include "seeding/ringbuffer.h"
#include "seeding/seed_sources.h"
#include "test_support.h"

/* Sizing-only tests do not link source implementations. Supply inert tables
 * for the header's unused source catalog; no source callbacks are exercised.
 */
const STUB_FUNCTIONS stub_jitter = { 0 };
const STUB_FUNCTIONS stub_rdseed = { 0 };
const STUB_FUNCTIONS stub_rdrand = { 0 };
const STUB_FUNCTIONS stub_osrand = { 0 };
const STUB_FUNCTIONS stub_extern = { 0 };

#define TEST_RBG2 "rbg2-seed-generate"
#define TEST_RBG3 "rbg3-seed-generate"
#define TEST_NO_VALIDATED "no-validated-source"
#define TEST_RDSEED_ONLY "rdseed-only"
#define TEST_OSRAND_ONLY "osrand-only"
#define TEST_RDRAND_ONLY "rdrand-only"
#define TEST_OPTEST_RBG2_GATHER "optest-rbg2-gather"
#define TEST_OPTEST_RDSEED_NEW "optest-rdseed-startup-failure"
#define TEST_OPTEST_RDSEED_GATHER "optest-rdseed-gather-failure"
#define TEST_OPTEST_RDSEED_FATAL "optest-rdseed-fatal-failure"
#define TEST_RING_CREATE "ring-create-free"
#define TEST_RING_ORDER "ring-enqueue-dequeue"
#define TEST_RING_FULL "ring-full-empty"
#define TEST_RING_WRAP "ring-wrap-around"
#define TEST_RING_INVALID "ring-invalid-size"
#define TEST_RING_FLUSH "ring-flush-reset"
#define TEST_RING_PARTIAL "ring-partial-wrap"
#define TEST_RING_INVALID_IO "ring-invalid-pointer-length"
#define TEST_EXTERNAL_COUNTER "external-counter-source"
#define TEST_REQ_ALL_PARTIAL "req-all-sources-partial-failure"
#define TEST_REQ_HARDWARE "req-hardware-source"
#define TEST_MIXED_EXTERNAL_RDSEED "mixed-external-rdseed"
#define TEST_MIXED_EXTERNAL_OSRAND "mixed-external-osrand"
#define TEST_FIXTURE_FAIL_NEW "fixture-fail-new"
#define TEST_FIXTURE_FAIL_GATHER "fixture-recoverable-gather-failure"
#define TEST_FIXTURE_FATAL "fixture-fatal-gather-failure"
#define TEST_FIXTURE_SHORT_READ "fixture-short-read"
#define TEST_FIXTURE_STUCK "fixture-stuck-source"

static TEST_SUPPORT_OPTIONS test_options;

static void print_usage(const char *program)
{
    printf("ARDent Seeding Test Application\n");
    printf("Usage: %s [OPTION]\n\n", program);
    printf("Options:\n");
    printf("  --list                 List available test groups and individual tests\n");
    printf("  --group <name>         Run modes, failures, ringbuffer, or optest group\n");
    printf("  --test <name>          Run one individual seeding test\n");
    printf("  --all                  Run every individual test and print a master summary\n");
    printf("  --preserve             Preserve test artifacts for --test\n");
    printf("  -h, --help             Show this help\n\n");
    printf("Groups:\n");
    printf("  modes                  RBG2 and RBG3 entropy modes\n");
    printf("  failures               Missing validated-source startup behavior\n");
    printf("  ringbuffer             Ring-buffer functional behavior\n");
    printf("  optest                 Operational-test hooks present in the provider binary\n\n");
    printf("Examples:\n");
    printf("  %s --all\n", program);
    printf("  %s --group modes\n", program);
    printf("  %s --test rbg2-seed-generate\n", program);
}

static void print_list(void)
{
    printf("Seeding test groups:\n");
    printf("  sources\n");
    printf("  modes\n");
    printf("  failures\n");
    printf("  ringbuffer\n");
    printf("  optest\n");
    printf("\nSeeding tests:\n");
    printf("  %s\n", TEST_RBG2);
    printf("  %s\n", TEST_RBG3);
    printf("  %s\n", TEST_NO_VALIDATED);
    printf("  %s\n", TEST_RDSEED_ONLY);
    printf("  %s\n", TEST_OSRAND_ONLY);
    printf("  %s (FIPS_OPTEST)\n", TEST_OPTEST_RBG2_GATHER);
    printf("  %s (FIPS_OPTEST)\n", TEST_OPTEST_RDSEED_NEW);
    printf("  %s (FIPS_OPTEST)\n", TEST_OPTEST_RDSEED_GATHER);
    printf("  %s (FIPS_OPTEST)\n", TEST_OPTEST_RDSEED_FATAL);
    printf("  %s\n", TEST_RING_CREATE);
    printf("  %s\n", TEST_RING_ORDER);
    printf("  %s\n", TEST_RING_FULL);
    printf("  %s\n", TEST_RING_WRAP);
    printf("  %s\n", TEST_RING_INVALID);
    printf("  %s\n", TEST_RING_FLUSH);
    printf("  %s\n", TEST_RING_PARTIAL);
    printf("  %s\n", TEST_RING_INVALID_IO);
    printf("  %s\n", TEST_EXTERNAL_COUNTER);
    printf("  %s\n", TEST_RDRAND_ONLY);
    printf("  %s\n", TEST_REQ_ALL_PARTIAL);
    printf("  %s\n", TEST_REQ_HARDWARE);
    printf("  %s\n", TEST_MIXED_EXTERNAL_RDSEED);
    printf("  %s\n", TEST_MIXED_EXTERNAL_OSRAND);
    printf("  %s\n", TEST_FIXTURE_FAIL_NEW);
    printf("  %s\n", TEST_FIXTURE_FAIL_GATHER);
    printf("  %s\n", TEST_FIXTURE_FATAL);
    printf("  %s\n", TEST_FIXTURE_SHORT_READ);
    printf("  %s\n", TEST_FIXTURE_STUCK);
}

static int generate_from_config(const char *config_name,
                                const char *context_name,
                                unsigned char *bytes,
                                size_t bytes_len)
{
    TEST_SUPPORT_CONTEXT context;
    EVP_RAND *rand = NULL;
    EVP_RAND_CTX *rand_ctx = NULL;
    int ok = 0;

    if (!test_support_load_provider(&context,
                                    config_name,
                                    "ardent",
                                    test_options.module_directory))
        return 0;

    rand = EVP_RAND_fetch(context.libctx, "SEED-SRC", "provider=ardent");
    if (!rand)
        goto end;

    rand_ctx = EVP_RAND_CTX_new(rand, NULL);
    if (!rand_ctx)
        goto end;

    if (!EVP_RAND_instantiate(rand_ctx, 128, 0, NULL, 0, NULL))
        goto end;

    if (!EVP_RAND_generate(rand_ctx, bytes, bytes_len, 128, 0, NULL, 0))
        goto end;

    ok = 1;

end:
    if (!ok)
        test_support_print_openssl_errors(context_name);
    EVP_RAND_CTX_free(rand_ctx);
    EVP_RAND_free(rand);
    test_support_unload_provider(&context);
    return ok;
}

static int test_rbg2(void)
{
    unsigned char bytes[32];
    size_t i;

    memset(bytes, 0, sizeof(bytes));
    if (!generate_from_config(test_options.seeding_rbg2,
                              "RBG2 generate", bytes, sizeof(bytes)))
        return 0;

    for (i = 0; i < sizeof(bytes); ++i)
        if (bytes[i] != 0)
            return 1;

    fprintf(stderr, "RBG2 generated only zero bytes\n");
    return 0;
}

static int test_rbg3(void)
{
    unsigned char bytes[32];

    memset(bytes, 0, sizeof(bytes));
    if (!generate_from_config(test_options.seeding_rbg3,
                              "RBG3 generate", bytes, sizeof(bytes)))
        return 0;

    return 1;
}

static int test_no_validated(void)
{
    TEST_SUPPORT_CONTEXT context;

    if (test_support_load_provider(&context,
                                   test_options.seeding_no_validated,
                                   "ardent",
                                   test_options.module_directory)) {
        test_support_unload_provider(&context);
        fprintf(stderr, "Provider unexpectedly loaded without a validated source\n");
        return 0;
    }

    ERR_clear_error();
    return 1;
}

static int optest_enabled(void)
{
    return test_support_module_contains(test_options.module_directory,
                                       "ardent.so",
                                       "ARDENT_OPTEST_RBG2_GATHER");
}

static int test_optest_rbg2_gather(void)
{
    unsigned char bytes[32];

    if (!optest_enabled()) {
        printf("SKIPPED: FIPS_OPTEST RBG2 gather test requires FIPS_OPTEST build\n");
        return TEST_SUPPORT_EXIT_SKIPPED;
    }

    setenv("ARDENT_OPTEST_RBG2_GATHER", "1", 1);
    {
        int generated = generate_from_config(test_options.seeding_rbg2,
                                             "OPTEST RBG2 gather", bytes, sizeof(bytes));
        unsetenv("ARDENT_OPTEST_RBG2_GATHER");
        if (!generated) {
            fprintf(stderr, "OPTEST RBG2 gather fallback did not generate output\n");
            return 0;
        }
    }
    return 1;
}

static int test_ring_create(void)
{
    RING_CTX *ring = NULL;

    if (ring_new(&ring, 64) != ARDENT_R_SUCCESS)
        return 0;
    if (ring_count(ring) != 0 || ring_space(ring) != 64) {
        ring_free(ring);
        return 0;
    }
    ring_free(ring);
    return 1;
}

static int test_ring_order(void)
{
    RING_CTX *ring = NULL;
    unsigned char in[] = { 1, 2, 3, 4 };
    unsigned char out[4] = { 0 };

    if (ring_new(&ring, 64) != ARDENT_R_SUCCESS)
        return 0;
    if (ring_enqueue(ring, in, sizeof(in)) != ARDENT_R_SUCCESS)
        goto fail;
    if (ring_count(ring) != sizeof(in) || ring_space(ring) != 64 - sizeof(in))
        goto fail;
    if (ring_dequeue(ring, out, sizeof(out)) != ARDENT_R_SUCCESS)
        goto fail;
    if (memcmp(in, out, sizeof(in)) != 0)
        goto fail;
    ring_free(ring);
    return 1;

fail:
    ring_free(ring);
    return 0;
}

static int test_ring_full(void)
{
    RING_CTX *ring = NULL;
    unsigned char data[32] = { 0xA5 };
    unsigned char out[32] = { 0 };

    if (ring_new(&ring, 32) != ARDENT_R_SUCCESS)
        return 0;
    if (ring_enqueue(ring, data, sizeof(data)) != ARDENT_R_SUCCESS)
        goto fail;
    if (ring_enqueue(ring, data, 1) != ARDENT_R_RING_FULL)
        goto fail;
    if (ring_dequeue(ring, out, sizeof(out)) != ARDENT_R_SUCCESS)
        goto fail;
    if (ring_count(ring) != 0)
        goto fail;
    if (ring_dequeue(ring, out, 1) != ARDENT_R_RING_EMPTY)
        goto fail;
    ring_free(ring);
    return 1;

fail:
    ring_free(ring);
    return 0;
}

static int test_ring_wrap(void)
{
    RING_CTX *ring = NULL;
    unsigned char first[16] = { 1 };
    unsigned char second[16] = { 2 };
    unsigned char out[16] = { 0 };

    if (ring_new(&ring, 32) != ARDENT_R_SUCCESS)
        return 0;
    if (ring_enqueue(ring, first, sizeof(first)) != ARDENT_R_SUCCESS)
        goto fail;
    if (ring_dequeue(ring, out, sizeof(out)) != ARDENT_R_SUCCESS)
        goto fail;
    if (ring_enqueue(ring, first, sizeof(first)) != ARDENT_R_SUCCESS)
        goto fail;
    if (ring_enqueue(ring, second, sizeof(second)) != ARDENT_R_SUCCESS)
        goto fail;
    if (ring_dequeue(ring, out, sizeof(out)) != ARDENT_R_SUCCESS)
        goto fail;
    if (out[0] != 1)
        goto fail;
    if (ring_dequeue(ring, out, sizeof(out)) != ARDENT_R_SUCCESS)
        goto fail;
    if (out[0] != 2)
        goto fail;
    ring_free(ring);
    return 1;

fail:
    ring_free(ring);
    return 0;
}

static int test_ring_config(const char *value, ARDENT_RESULT expected_reason)
{
    char path[] = "ardent-ring-config-XXXXXX";
    FILE *file;
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *provider = NULL;
    unsigned long error;
    int fd, written, closed, configured, loaded = 0, found_reason = 0;
    int ok = 0;

    fd = mkstemp(path);
    if (fd < 0)
        return 0;
    file = fdopen(fd, "w");
    if (!file) {
        close(fd);
        unlink(path);
        return 0;
    }

    /* Reuse the configured OSRAND fixture and override the ring size.
     * Quoting preserves empty strings and trailing junk for the provider parser.
     * The fixture is synchronous, so even large accepted sizes allocate no ring.
     * Defer activation to OSSL_PROVIDER_load() so configuration loading does not
     * discard the provider initialization error before we inspect its reason.
     */
    written = fprintf(file, ".include \"%s\"\n\n[ardent_sect]\n"
                            "activate = 0\n\n[osrand_sect]\n"
                            "1.ring-size = \"%s\"\n",
                      test_options.seeding_osrand, value);
    closed = fclose(file);
    if (written < 0 || closed != 0)
        goto end;

    libctx = OSSL_LIB_CTX_new();
    if (!libctx)
        goto end;
    if (!OSSL_PROVIDER_set_default_search_path(libctx,
                                              test_options.module_directory))
        goto end;
    OSSL_LIB_CTX_set_conf_diagnostics(libctx, 1);
    ERR_clear_error();
    configured = OSSL_LIB_CTX_load_config(libctx, path);
    if (configured)
        provider = OSSL_PROVIDER_load(libctx, "ardent");
    loaded = configured && provider != NULL;

    /* Do not use the usual loader: it drains the error queue on failure.
     * Require the precise provider reason, not just a generic load failure.
     */
    while ((error = ERR_get_error()) != 0) {
        if (ERR_GET_LIB(error) >= ERR_LIB_USER
            && ERR_GET_REASON(error) == (int)expected_reason)
            found_reason = 1;
    }
    ok = expected_reason == ARDENT_R_SUCCESS ? loaded : !loaded && found_reason;
    if (!ok)
        fprintf(stderr, "Ring configuration '%s': loaded=%d, expected reason=%u, found=%d\n",
                value, loaded, expected_reason, found_reason);

end:
    OSSL_PROVIDER_unload(provider);
    OSSL_LIB_CTX_free(libctx);
    unlink(path);
    ERR_clear_error();
    return ok;
}

static int test_gather_sizing(void)
{
    SEED_STUB_INFO info = { 0 };
    static const struct {
        uint32_t full_entropy;
        double density;
        uint32_t block_size;
        size_t nbits;
        uint32_t expected_bits;
        size_t expected_bytes;
    } cases[] = {
        { 1, 0.0, 0, 0, 0, 0 },
        { 1, 0.0, 0, 256, 256, 32 },
        { 1, 0.0, 0, 257, 257, 33 },
        { 1, 0.0, 512, 256, 512, 64 },
        { 1, 0.0, 0, UINT32_MAX - 7, UINT32_MAX - 7, 536870911 },
        { 1, 0.0, 0, UINT32_MAX, UINT32_MAX, 536870912 },
        { 0, 1.0, 0, UINT32_MAX, UINT32_MAX, 536870912 },
        { 0, 0.5, 0, 2147483647, 4294967294U, 536870912 },
        { 0, 0.5, 0, 2147483648U, 0, 0 },
        { 0, 0.75, 0, 1, 2, 1 },
        { 0, 0.75, 0, 257, 343, 43 },
        { 0, 0.75, 512, 257, 512, 64 },
        { 0, 0.0, 512, 256, 0, 0 },
        { 0, -0.5, 512, 256, 0, 0 },
        { 0, 1.5, 512, 256, 0, 0 },
        { 0, NAN, 512, 256, 0, 0 },
        { 0, INFINITY, 512, 256, 0, 0 },
        { 0, -INFINITY, 512, 256, 0, 0 },
        { 0, DBL_MIN, 512, 256, 0, 0 },
#if SIZE_MAX > UINT32_MAX
        { 1, 0.0, 512, (size_t)UINT32_MAX + 1, 0, 0 },
        { 0, 1.0, 512, (size_t)UINT32_MAX + 1, 0, 0 },
#endif
    };
    size_t i;

    if (seed_get_gather_sz(NULL, 256) != 0)
        return 0;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        size_t bits, bytes;

        info.full_entropy = cases[i].full_entropy;
        info.entropy_per_bit = cases[i].density;
        info.block_size = cases[i].block_size;
        bits = seed_get_gather_sz(&info, cases[i].nbits);
        bytes = bits / 8 + (bits % 8 != 0);
        if (bits != cases[i].expected_bits || bytes != cases[i].expected_bytes) {
            fprintf(stderr, "Gather sizing case %zu: got %zu bits/%zu bytes, expected %u/%zu\n",
                    i, bits, bytes, cases[i].expected_bits, cases[i].expected_bytes);
            return 0;
        }
    }
    return 1;
}

static int test_ring_invalid(void)
{
    RING_CTX *ring = NULL;
    static const struct {
        const char *value;
        ARDENT_RESULT reason;
    } cases[] = {
        { "", ARDENT_R_RING_INVALID_SIZE },
        { "garbage", ARDENT_R_RING_INVALID_SIZE },
        { "64junk", ARDENT_R_RING_INVALID_SIZE },
        { "64.0", ARDENT_R_RING_INVALID_SIZE },
        { "64 ", ARDENT_R_RING_INVALID_SIZE },
        { "-64", ARDENT_R_RING_INVALID_SIZE },
        { "0", ARDENT_R_RING_INVALID_SIZE },
        { "2147483648", ARDENT_R_RING_INVALID_SIZE },
        { "4294967295", ARDENT_R_RING_INVALID_SIZE },
        { "4294967296", ARDENT_R_RING_INVALID_SIZE },
        { "4294967360", ARDENT_R_RING_INVALID_SIZE },
        { "18446744073709551616", ARDENT_R_RING_INVALID_SIZE },
        { "63", ARDENT_R_RING_NOT_POWER_OF_TWO },
        { "2147483647", ARDENT_R_RING_NOT_POWER_OF_TWO },
        { "64", ARDENT_R_SUCCESS },
        { "1073741824", ARDENT_R_SUCCESS }
    };
    size_t i;

    /* Keep the existing registration and counts while checking sizing bounds. */
    if (!test_gather_sizing())
        return 0;
    if (ring_new(&ring, 63) != ARDENT_R_RING_NOT_POWER_OF_TWO || ring != NULL) {
        ring_free(ring);
        return 0;
    }
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        if (!test_ring_config(cases[i].value, cases[i].reason))
            return 0;
    }
    return 1;
}

static int test_rdseed_only(void)
{
    unsigned char bytes[32];

    memset(bytes, 0, sizeof(bytes));
    if (!generate_from_config(test_options.seeding_rdseed,
                              "RDSEED-only generate", bytes, sizeof(bytes)))
        return 0;

    return 1;
}

static int test_osrand_only(void)
{
    unsigned char bytes[32];

    memset(bytes, 0, sizeof(bytes));
    if (!generate_from_config(test_options.seeding_osrand,
                              "OSRAND-only generate", bytes, sizeof(bytes)))
        return 0;

    return 1;
}

static int test_rdrand_only(void)
{
    unsigned char bytes[32];

    if (!check_rdrand_support()) {
        printf("SKIPPED: RDRAND unavailable on this CPU\n");
        return TEST_SUPPORT_EXIT_SKIPPED;
    }

    memset(bytes, 0, sizeof(bytes));
    if (!generate_from_config(test_options.seeding_rdrand,
                              "RDRAND-only generate", bytes, sizeof(bytes)))
        return 0;

    return 1;
}

static int test_optest_rdseed_startup(void)
{
    TEST_SUPPORT_CONTEXT context;

    if (!optest_enabled()) {
        printf("SKIPPED: FIPS_OPTEST RDSEED startup test requires FIPS_OPTEST build\n");
        return TEST_SUPPORT_EXIT_SKIPPED;
    }

    setenv("ARDENT_OPTEST_SEED_RDSEED_NEW", "1", 1);
    {
        int loaded = test_support_load_provider(&context,
                                                test_options.seeding_rdseed,
                                                "ardent",
                                                test_options.module_directory);
        unsetenv("ARDENT_OPTEST_SEED_RDSEED_NEW");
        if (loaded) {
            test_support_unload_provider(&context);
            fprintf(stderr, "RDSEED startup unexpectedly succeeded under OPTEST failure hook\n");
            return 0;
        }
    }
    ERR_clear_error();
    return 1;
}

static int test_optest_rdseed_fault(const char *variable)
{
    unsigned char bytes[32];

    if (!optest_enabled()) {
        printf("SKIPPED: FIPS_OPTEST RDSEED gather test requires FIPS_OPTEST build\n");
        return TEST_SUPPORT_EXIT_SKIPPED;
    }

    setenv(variable, "1", 1);
    {
        int generated = generate_from_config(test_options.seeding_rdseed,
                                             "OPTEST RDSEED fault", bytes, sizeof(bytes));
        unsetenv(variable);
        if (generated) {
            fprintf(stderr, "RDSEED gather unexpectedly succeeded under OPTEST fault hook\n");
            return 0;
        }
    }
    ERR_clear_error();
    return 1;
}

static int test_optest_rdseed_gather(void)
{
    return test_optest_rdseed_fault("ARDENT_OPTEST_SEED_RDSEED_GATHER");
}

static int test_optest_rdseed_fatal(void)
{
    return test_optest_rdseed_fault("ARDENT_OPTEST_SEED_RDSEED_FATAL");
}

static int test_ring_flush(void)
{
    RING_CTX *ring = NULL;
    unsigned char data[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };

    if (ring_new(&ring, 32) != ARDENT_R_SUCCESS)
        return 0;
    if (ring_enqueue(ring, data, sizeof(data)) != ARDENT_R_SUCCESS)
        goto fail;
    ring_flush(ring);
    if (ring_count(ring) != 0 || ring_space(ring) != 32)
        goto fail;
    if (ring_dequeue(ring, data, 1) != ARDENT_R_RING_EMPTY)
        goto fail;
    ring_free(ring);
    return 1;

fail:
    ring_free(ring);
    return 0;
}

static int test_ring_partial(void)
{
    RING_CTX *ring = NULL;
    unsigned char first[6] = { 1, 2, 3, 4, 5, 6 };
    unsigned char second[5] = { 7, 8, 9, 10, 11 };
    unsigned char out[8] = { 0 };

    if (ring_new(&ring, 8) != ARDENT_R_SUCCESS)
        return 0;
    if (ring_enqueue(ring, first, sizeof(first)) != ARDENT_R_SUCCESS)
        goto fail;
    if (ring_dequeue(ring, out, 4) != ARDENT_R_SUCCESS)
        goto fail;
    if (out[0] != 1 || out[3] != 4)
        goto fail;
    if (ring_enqueue(ring, second, sizeof(second)) != ARDENT_R_SUCCESS)
        goto fail;
    if (ring_dequeue(ring, out, 7) != ARDENT_R_SUCCESS)
        goto fail;
    if (out[0] != 5 || out[1] != 6 || out[2] != 7 || out[6] != 11)
        goto fail;
    ring_free(ring);
    return 1;

fail:
    ring_free(ring);
    return 0;
}

static int test_ring_invalid_io(void)
{
    RING_CTX *ring = NULL;
    unsigned char byte = 0;

    if (ring_new(&ring, 8) != ARDENT_R_SUCCESS)
        return 0;
    if (ring_enqueue(ring, NULL, 1) != ARDENT_R_INVALID_ARG)
        goto fail;
    if (ring_enqueue(ring, &byte, 0) != ARDENT_R_INVALID_ARG)
        goto fail;
    if (ring_dequeue(ring, NULL, 1) != ARDENT_R_INVALID_ARG)
        goto fail;
    if (ring_dequeue(ring, &byte, 0) != ARDENT_R_INVALID_ARG)
        goto fail;
    if (ring_enqueue(NULL, &byte, 1) != ARDENT_R_INVALID_ARG)
        goto fail;
    if (ring_new(&ring, 0) == ARDENT_R_SUCCESS)
        goto fail;
    ring_free(ring);
    return 1;

fail:
    ring_free(ring);
    return 0;
}

static int test_external_counter(void)
{
    unsigned char bytes[32];

    memset(bytes, 0, sizeof(bytes));
    if (!generate_from_config(test_options.seeding_external_counter,
                              "External counter source generate",
                              bytes, sizeof(bytes)))
        return 0;

    return 1;
}

static int test_req_all_partial(void)
{
    unsigned char bytes[32];

    memset(bytes, 0, sizeof(bytes));
    if (generate_from_config(test_options.seeding_all_sources_partial,
                             "req-all-sources partial failure",
                             bytes, sizeof(bytes)))
        return 0;

    return 1;
}

static int test_req_hardware(void)
{
    TEST_SUPPORT_CONTEXT context;

    if (!check_rdrand_support() && !check_rdseed_support()) {
        printf("SKIPPED: req-hardware-source test requires RDRAND or RDSEED support\n");
        return TEST_SUPPORT_EXIT_SKIPPED;
    }

    if (!test_support_load_provider(&context,
                                    test_options.seeding_rdrand,
                                    "ardent",
                                    test_options.module_directory))
        return 0;

    test_support_unload_provider(&context);
    return 1;
}

static int test_mixed_external_rdseed(void)
{
    unsigned char bytes[32];

    if (!check_rdseed_support()) {
        printf("SKIPPED: mixed external/RDSEED test requires RDSEED support\n");
        return TEST_SUPPORT_EXIT_SKIPPED;
    }

    memset(bytes, 0, sizeof(bytes));
    if (!generate_from_config(test_options.seeding_mixed_external_rdseed,
                              "Mixed external/RDSEED generate",
                              bytes, sizeof(bytes)))
        return 0;

    return 1;
}

static int test_mixed_external_osrand(void)
{
    unsigned char bytes[32];

    memset(bytes, 0, sizeof(bytes));
    if (!generate_from_config(test_options.seeding_mixed_external_osrand,
                              "Mixed external/OSRAND generate",
                              bytes, sizeof(bytes)))
        return 0;

    return 1;
}

/* Override only the callback symbol in the existing synchronous fixture.
 * A successful exact-capacity baseline distinguishes rejection from broken
 * fixture/configuration setup; no registrations or configured files are added.
 */
static int test_fixture_symbol(const char *symbol, int expect_success)
{
    char path[] = "ardent-external-contract-XXXXXX";
    unsigned char bytes[32];
    FILE *file;
    int fd, written, closed, generated;

    fd = mkstemp(path);
    if (fd < 0)
        return 0;
    file = fdopen(fd, "w");
    if (!file) {
        close(fd);
        unlink(path);
        return 0;
    }
    written = fprintf(file, ".include \"%s\"\n\n[extseed_sect]\n"
                            "1.functions = %s\n",
                      test_options.seeding_fixture_short_read, symbol);
    closed = fclose(file);
    if (written < 0 || closed != 0) {
        unlink(path);
        return 0;
    }
    memset(bytes, 0, sizeof(bytes));
    generated = generate_from_config(path, symbol, bytes, sizeof(bytes));
    unlink(path);
    if (generated != expect_success) {
        fprintf(stderr, "External fixture %s: generated=%d, expected=%d\n",
                symbol, generated, expect_success);
        return 0;
    }
    return 1;
}

static int test_fixture_fail_new(void)
{
    unsigned char bytes[32];
    if (!test_fixture_symbol("ardent_test_exact_capacity_source", 1)
        || !test_fixture_symbol("ardent_test_null_name_source", 0)
        || !test_fixture_symbol("ardent_test_empty_name_source", 0))
        return 0;
    memset(bytes, 0, sizeof(bytes));
    return !generate_from_config(test_options.seeding_fixture_fail_new,
                                 "Fixture fail-new rejection",
                                 bytes, sizeof(bytes));
}

static int test_fixture_fail_gather(void)
{
    unsigned char bytes[32];
    memset(bytes, 0, sizeof(bytes));
    return !generate_from_config(test_options.seeding_fixture_fail_gather,
                                 "Fixture recoverable gather rejection",
                                 bytes, sizeof(bytes));
}

static int test_fixture_fatal(void)
{
    unsigned char bytes[32];
    memset(bytes, 0, sizeof(bytes));
    return !generate_from_config(test_options.seeding_fixture_fatal,
                                 "Fixture fatal gather rejection",
                                 bytes, sizeof(bytes));
}

static int test_fixture_short_read(void)
{
    unsigned char bytes[32];
    if (!test_fixture_symbol("ardent_test_exact_capacity_source", 1)
        || !test_fixture_symbol("ardent_test_oversized_source", 0))
        return 0;
    memset(bytes, 0, sizeof(bytes));
    return !generate_from_config(test_options.seeding_fixture_short_read,
                                 "Fixture short-read provider rejection",
                                 bytes, sizeof(bytes));
}

static int test_fixture_stuck(void)
{
    unsigned char bytes[32];

    memset(bytes, 0, sizeof(bytes));
    if (!generate_from_config(test_options.seeding_fixture_stuck,
                              "Fixture stuck source provider generation",
                              bytes, sizeof(bytes)))
        return 0;

    return 1;
}

static int run_test(const char *name)
{
#ifdef ARDENT_DISABLE_EXTERNAL
    if (strcmp(name, TEST_EXTERNAL_COUNTER) == 0
        || strcmp(name, TEST_MIXED_EXTERNAL_RDSEED) == 0
        || strcmp(name, TEST_MIXED_EXTERNAL_OSRAND) == 0
        || strcmp(name, TEST_FIXTURE_FAIL_NEW) == 0
        || strcmp(name, TEST_FIXTURE_FAIL_GATHER) == 0
        || strcmp(name, TEST_FIXTURE_FATAL) == 0
        || strcmp(name, TEST_FIXTURE_SHORT_READ) == 0
        || strcmp(name, TEST_FIXTURE_STUCK) == 0) {
        printf("SKIPPED: %s requires runtime external loading (external=OFF)\n", name);
        return TEST_SUPPORT_EXIT_SKIPPED;
    }
#endif
    if (strcmp(name, TEST_RBG2) == 0)
        return test_rbg2();
    if (strcmp(name, TEST_RBG3) == 0)
        return test_rbg3();
    if (strcmp(name, TEST_NO_VALIDATED) == 0)
        return test_no_validated();
    if (strcmp(name, TEST_OPTEST_RBG2_GATHER) == 0)
        return test_optest_rbg2_gather();
    if (strcmp(name, TEST_RING_CREATE) == 0)
        return test_ring_create();
    if (strcmp(name, TEST_RING_ORDER) == 0)
        return test_ring_order();
    if (strcmp(name, TEST_RING_FULL) == 0)
        return test_ring_full();
    if (strcmp(name, TEST_RING_WRAP) == 0)
        return test_ring_wrap();
    if (strcmp(name, TEST_RING_INVALID) == 0)
        return test_ring_invalid();
    if (strcmp(name, TEST_RDSEED_ONLY) == 0)
        return test_rdseed_only();
    if (strcmp(name, TEST_OSRAND_ONLY) == 0)
        return test_osrand_only();
    if (strcmp(name, TEST_OPTEST_RDSEED_NEW) == 0)
        return test_optest_rdseed_startup();
    if (strcmp(name, TEST_OPTEST_RDSEED_GATHER) == 0)
        return test_optest_rdseed_gather();
    if (strcmp(name, TEST_OPTEST_RDSEED_FATAL) == 0)
        return test_optest_rdseed_fatal();
    if (strcmp(name, TEST_RING_FLUSH) == 0)
        return test_ring_flush();
    if (strcmp(name, TEST_RING_PARTIAL) == 0)
        return test_ring_partial();
    if (strcmp(name, TEST_RING_INVALID_IO) == 0)
        return test_ring_invalid_io();
    if (strcmp(name, TEST_EXTERNAL_COUNTER) == 0)
        return test_external_counter();
    if (strcmp(name, TEST_RDRAND_ONLY) == 0)
        return test_rdrand_only();
    if (strcmp(name, TEST_REQ_ALL_PARTIAL) == 0)
        return test_req_all_partial();
    if (strcmp(name, TEST_REQ_HARDWARE) == 0)
        return test_req_hardware();
    if (strcmp(name, TEST_MIXED_EXTERNAL_RDSEED) == 0)
        return test_mixed_external_rdseed();
    if (strcmp(name, TEST_MIXED_EXTERNAL_OSRAND) == 0)
        return test_mixed_external_osrand();
    if (strcmp(name, TEST_FIXTURE_FAIL_NEW) == 0)
        return test_fixture_fail_new();
    if (strcmp(name, TEST_FIXTURE_FAIL_GATHER) == 0)
        return test_fixture_fail_gather();
    if (strcmp(name, TEST_FIXTURE_FATAL) == 0)
        return test_fixture_fatal();
    if (strcmp(name, TEST_FIXTURE_SHORT_READ) == 0)
        return test_fixture_short_read();
    if (strcmp(name, TEST_FIXTURE_STUCK) == 0)
        return test_fixture_stuck();

    fprintf(stderr, "Unknown seeding test: %s\n", name);
    #ifdef ARDENT_DISABLE_EXTERNAL
    if (strcmp(name, TEST_EXTERNAL_COUNTER) == 0
        || strcmp(name, TEST_MIXED_EXTERNAL_RDSEED) == 0
        || strcmp(name, TEST_MIXED_EXTERNAL_OSRAND) == 0
        || strcmp(name, TEST_FIXTURE_FAIL_NEW) == 0
        || strcmp(name, TEST_FIXTURE_FAIL_GATHER) == 0
        || strcmp(name, TEST_FIXTURE_FATAL) == 0
        || strcmp(name, TEST_FIXTURE_SHORT_READ) == 0
        || strcmp(name, TEST_FIXTURE_STUCK) == 0) {
        printf("SKIPPED: %s requires runtime external loading (external=OFF)\n", name);
        return TEST_SUPPORT_EXIT_SKIPPED;
    }
    #endif
    print_list();
    return 0;
}

int main(int argc, char **argv)
{
    int i;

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
        if (strcmp(argv[i], "--test") == 0) {
            int result;

            if (++i >= argc)
                return 1;
            result = run_test(argv[i]);
            if (result == TEST_SUPPORT_EXIT_SKIPPED)
                return TEST_SUPPORT_EXIT_SKIPPED;
            if (!result) {
                fprintf(stderr, "Seeding test FAILED: %s\n", argv[i]);
                return 1;
            }
            printf("Seeding test PASSED: %s\n", argv[i]);
            return 0;
        }
        if (strcmp(argv[i], "--group") == 0) {
            const char *name;
            const char *tests[9];
            size_t count;
            size_t j;
            int passed = 0;
            int skipped = 0;
            int failed = 0;

            if (++i >= argc)
                return 1;
            name = argv[i];

            if (strcmp(name, "modes") == 0) {
                tests[0] = TEST_RBG2;
                tests[1] = TEST_RBG3;
                count = 2;
            } else if (strcmp(name, "sources") == 0) {
                tests[0] = TEST_RDSEED_ONLY;
                tests[1] = TEST_OSRAND_ONLY;
                tests[2] = TEST_EXTERNAL_COUNTER;
                tests[3] = TEST_RDRAND_ONLY;
                tests[4] = TEST_MIXED_EXTERNAL_RDSEED;
                tests[5] = TEST_MIXED_EXTERNAL_OSRAND;
                count = 6;
            } else if (strcmp(name, "failures") == 0) {
                tests[0] = TEST_NO_VALIDATED;
                count = 1;
            } else if (strcmp(name, "ringbuffer") == 0) {
                tests[0] = TEST_RING_CREATE;
                tests[1] = TEST_RING_ORDER;
                tests[2] = TEST_RING_FULL;
                tests[3] = TEST_RING_WRAP;
                tests[4] = TEST_RING_INVALID;
                tests[5] = TEST_RING_FLUSH;
                tests[6] = TEST_RING_PARTIAL;
                tests[7] = TEST_RING_INVALID_IO;
                count = 8;
            } else if (strcmp(name, "optest") == 0) {
                tests[0] = TEST_OPTEST_RBG2_GATHER;
                tests[1] = TEST_OPTEST_RDSEED_NEW;
                tests[2] = TEST_OPTEST_RDSEED_GATHER;
                tests[3] = TEST_OPTEST_RDSEED_FATAL;
                count = 4;
            } else {
                fprintf(stderr, "Unknown seeding test group: %s\n", name);
                print_list();
                return 1;
            }

            for (j = 0; j < count; ++j) {
                int result = run_test(tests[j]);
                printf("TEST %-30s", tests[j]);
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
            printf("Seeding %s summary: %d passed, %d skipped, %d failed\n",
                   name, passed, skipped, failed);
            return failed == 0 ? 0 : 1;
        }
        if (strcmp(argv[i], "--all") == 0) {
            static const char *tests[] = {
                TEST_RBG2,
                TEST_RBG3,
                TEST_NO_VALIDATED,
                TEST_RDSEED_ONLY,
                TEST_OSRAND_ONLY,
                TEST_OPTEST_RBG2_GATHER,
                TEST_OPTEST_RDSEED_NEW,
                TEST_OPTEST_RDSEED_GATHER,
                TEST_OPTEST_RDSEED_FATAL,
                TEST_RING_CREATE,
                TEST_RING_ORDER,
                TEST_RING_FULL,
                TEST_RING_WRAP,
                TEST_RING_INVALID,
                TEST_RING_FLUSH,
                TEST_RING_PARTIAL,
                TEST_RING_INVALID_IO,
                TEST_EXTERNAL_COUNTER,
                TEST_RDRAND_ONLY,
                TEST_REQ_ALL_PARTIAL,
                TEST_REQ_HARDWARE,
                TEST_MIXED_EXTERNAL_RDSEED,
                TEST_MIXED_EXTERNAL_OSRAND,
                TEST_FIXTURE_FAIL_NEW,
                TEST_FIXTURE_FAIL_GATHER,
                TEST_FIXTURE_FATAL,
                TEST_FIXTURE_SHORT_READ,
                TEST_FIXTURE_STUCK,
            };
            int passed = 0;
            int skipped = 0;
            int failed = 0;
            unsigned int j;

            for (j = 0; j < sizeof(tests) / sizeof(tests[0]); ++j) {
                int result = run_test(tests[j]);
                printf("TEST %-30s", tests[j]);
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
            printf("Seeding master summary: %d/%zu passed, %d skipped, %d failed\n",
                   passed, sizeof(tests) / sizeof(tests[0]), skipped, failed);
            return failed == 0 ? 0 : 1;
        }
        if (strcmp(argv[i], "--preserve") == 0)
            continue;
        fprintf(stderr, "Unknown seeding test option: %s\n", argv[i]);
        print_usage(argv[0]);
        return 1;
    }

    return 1;
}
