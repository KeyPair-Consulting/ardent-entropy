#include <stdio.h>
#include <string.h>

#include "openssl/crypto.h"
#include "openssl/evp.h"
#include "openssl/core_names.h"
#include "openssl/err.h"

#include "test_support.h"

#define TEST_SEED_SRC "seed-src-fetch"
#define TEST_SHA2 "sha2-256-fetch"
#define TEST_SHA3 "sha3-256-fetch"
#define TEST_HMAC "hmac-fetch"
#define TEST_DIGEST_EMPTY "digest-empty-input"
#define TEST_SHA2_SPLIT "sha2-256-split-update"
#define TEST_SHA3_SPLIT "sha3-256-split-update"
#define TEST_SHA2_DUPCTX "sha2-256-duplicate-context"
#define TEST_SHA3_DUPCTX "sha3-256-duplicate-context"
#define TEST_SHA2_PARAMS "sha2-256-provider-parameters"
#define TEST_SHA3_PARAMS "sha3-256-provider-parameters"
#define TEST_HMAC_SHORT "hmac-short-key-message"
#define TEST_HMAC_LONG "hmac-long-key-message"
#define TEST_HMAC_SPLIT "hmac-split-update"
#define TEST_RAND_CONTEXT_PARAMS "seed-src-context-parameters"
#define TEST_PROVIDER_BOUNDARY "provider-name-fetch-boundary"
#define TEST_RAND_REINIT "seed-src-reinitialize"
#define TEST_SHA2_REPEATED "sha2-256-streaming-equals-one-shot"
#define TEST_SHA3_REPEATED "sha3-256-streaming-equals-one-shot"
#define TEST_HMAC_REPEATED "hmac-streaming-equals-one-shot"

static TEST_SUPPORT_OPTIONS test_options;

static void print_usage(const char *program)
{
    printf("ARDent Crypto Test Application\n");
    printf("Usage: %s [OPTION]\n\n", program);
    printf("Options:\n");
    printf("  --list                 List available test groups and individual tests\n");
    printf("  --group <name>         Run rand or algorithms test group\n");
    printf("  --test <name>          Run one individual crypto test\n");
    printf("  --all                  Run every individual test and print a master summary\n");
    printf("  --preserve             Preserve test artifacts for --test\n");
    printf("  -h, --help             Show this help\n\n");
    printf("Groups:\n");
    printf("  rand                   SEED-SRC EVP-RAND interoperability\n");
    printf("  algorithms             SHA2, SHA3, HMAC, and digest interoperability\n\n");
    printf("ACVP note:\n");
    printf("  SHA/HMAC tests are attempted.  Unavailable provider=ardent fetches are reported as skipped.\n\n");
    printf("Examples:\n");
    printf("  %s --all\n", program);
    printf("  %s --group algorithms\n", program);
    printf("  %s --test sha3-256-fetch\n", program);
}

static void print_list(void)
{
    printf("Crypto test groups:\n");
    printf("  rand\n");
    printf("  algorithms\n");
    printf("\nCrypto tests:\n");
    printf("  %s\n", TEST_SEED_SRC);
    printf("  %s (FIPS_ACVP)\n", TEST_SHA2);
    printf("  %s (FIPS_ACVP)\n", TEST_SHA3);
    printf("  %s (FIPS_ACVP)\n", TEST_HMAC);
    printf("  %s (FIPS_ACVP)\n", TEST_DIGEST_EMPTY);
    printf("  %s (FIPS_ACVP)\n", TEST_SHA2_SPLIT);
    printf("  %s (FIPS_ACVP)\n", TEST_SHA3_SPLIT);
    printf("  %s (FIPS_ACVP)\n", TEST_SHA2_DUPCTX);
    printf("  %s (FIPS_ACVP)\n", TEST_SHA3_DUPCTX);
    printf("  %s (FIPS_ACVP)\n", TEST_SHA2_PARAMS);
    printf("  %s (FIPS_ACVP)\n", TEST_SHA3_PARAMS);
    printf("  %s (FIPS_ACVP)\n", TEST_HMAC_SHORT);
    printf("  %s (FIPS_ACVP)\n", TEST_HMAC_LONG);
    printf("  %s (FIPS_ACVP)\n", TEST_HMAC_SPLIT);
    printf("  %s\n", TEST_RAND_CONTEXT_PARAMS);
    printf("  %s\n", TEST_PROVIDER_BOUNDARY);
    printf("  %s\n", TEST_RAND_REINIT);
    printf("  %s\n", TEST_SHA2_REPEATED);
    printf("  %s\n", TEST_SHA3_REPEATED);
    printf("  %s (FIPS_ACVP)\n", TEST_HMAC_REPEATED);
}

static int test_seed_src(void)
{
    TEST_SUPPORT_CONTEXT context;
    EVP_RAND *rand = NULL;
    EVP_RAND_CTX *rand_ctx = NULL;
    unsigned char bytes[32];
    int ok = 0;

    if (!test_support_load_provider(&context,
                                    test_options.openssl_default,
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

    if (!EVP_RAND_generate(rand_ctx, bytes, sizeof(bytes), 128, 0, NULL, 0))
        goto end;

    ok = 1;

end:
    if (!ok)
        test_support_print_openssl_errors("Crypto SEED-SRC test failed");
    EVP_RAND_CTX_free(rand_ctx);
    EVP_RAND_free(rand);
    test_support_unload_provider(&context);
    return ok;
}

static int test_fetch_digest(const char *name)
{
    TEST_SUPPORT_CONTEXT context;
    EVP_MD *digest = NULL;
    int ok = 0;

    if (!test_support_load_provider(&context,
                                    test_options.openssl_default,
                                    "ardent",
                                    test_options.module_directory))
        return 0;

    digest = EVP_MD_fetch(context.libctx, name, "provider=ardent");
    if (!digest) {
        ERR_clear_error();
        EVP_MD_free(digest);
        test_support_unload_provider(&context);
        printf("SKIPPED: %s fetch unavailable from provider=ardent; FIPS_ACVP=ON required\n", name);
        return TEST_SUPPORT_EXIT_SKIPPED;
    }

    ok = 1;

    if (!ok)
        test_support_print_openssl_errors("Digest fetch failed");

    EVP_MD_free(digest);
    test_support_unload_provider(&context);
    return ok;
}

static int test_sha2(void)
{
    return test_fetch_digest("SHA2-256");
}

static int test_sha3(void)
{
    return test_fetch_digest("SHA3-256");
}

static int test_hmac(void)
{
    TEST_SUPPORT_CONTEXT context;
    EVP_MAC *mac = NULL;
    EVP_MAC_CTX *mac_ctx = NULL;
    int ok = 0;

    if (!test_support_load_provider(&context,
                                    test_options.openssl_default,
                                    "ardent",
                                    test_options.module_directory))
        return 0;

    mac = EVP_MAC_fetch(context.libctx, "HMAC", "provider=ardent");
    if (!mac) {
        ERR_clear_error();
        test_support_unload_provider(&context);
        printf("SKIPPED: HMAC fetch unavailable from provider=ardent; FIPS_ACVP=ON required\n");
        return TEST_SUPPORT_EXIT_SKIPPED;
    }

    mac_ctx = EVP_MAC_CTX_new(mac);
    if (!mac_ctx) {
        fprintf(stderr, "HMAC stage: EVP_MAC_CTX_new failed\n");
        goto end;
    }

    ok = 1;

end:
    if (!ok)
        test_support_print_openssl_errors("HMAC fetch failed");
    EVP_MAC_CTX_free(mac_ctx);
    EVP_MAC_free(mac);
    test_support_unload_provider(&context);
    return ok;
}

static int test_digest_empty(void)
{
    TEST_SUPPORT_CONTEXT context;
    EVP_MD *digest = NULL;
    EVP_MD_CTX *digest_ctx = NULL;
    unsigned char output[EVP_MAX_MD_SIZE];
    unsigned int output_len = 0;
    int ok = 0;

    if (!test_support_load_provider(&context,
                                    test_options.openssl_default,
                                    "ardent",
                                    test_options.module_directory))
        return 0;

    digest = EVP_MD_fetch(context.libctx, "SHA2-256", "provider=ardent");
    if (!digest) {
        ERR_clear_error();
        test_support_unload_provider(&context);
        printf("SKIPPED: SHA2-256 fetch unavailable from provider=ardent; FIPS_ACVP=ON required\n");
        return TEST_SUPPORT_EXIT_SKIPPED;
    }

    digest_ctx = EVP_MD_CTX_new();
    if (!digest_ctx)
        goto end;

    if (!EVP_DigestInit_ex(digest_ctx, digest, NULL))
        goto end;

    if (!EVP_DigestFinal_ex(digest_ctx, output, &output_len))
        goto end;

    ok = output_len == 32;

end:
    if (!ok)
        test_support_print_openssl_errors("Empty SHA2-256 digest failed");
    EVP_MD_CTX_free(digest_ctx);
    EVP_MD_free(digest);
    test_support_unload_provider(&context);
    return ok;
}

static int test_digest_split(const char *name)
{
    TEST_SUPPORT_CONTEXT context;
    EVP_MD *digest = NULL;
    EVP_MD_CTX *ctx = NULL;
    unsigned char output[EVP_MAX_MD_SIZE];
    unsigned int output_len = 0;
    const unsigned char part1[] = "ARDent ";
    const unsigned char part2[] = "crypto split test";
    int ok = 0;

    if (!test_support_load_provider(&context, test_options.openssl_default,
                                    "ardent", test_options.module_directory))
        return 0;

    digest = EVP_MD_fetch(context.libctx, name, "provider=ardent");
    if (!digest) {
        ERR_clear_error();
        test_support_unload_provider(&context);
        printf("SKIPPED: %s fetch unavailable from provider=ardent; FIPS_ACVP=ON required\n", name);
        return TEST_SUPPORT_EXIT_SKIPPED;
    }

    ctx = EVP_MD_CTX_new();
    if (!ctx)
        goto end;
    if (!EVP_DigestInit_ex(ctx, digest, NULL))
        goto end;
    if (!EVP_DigestUpdate(ctx, part1, sizeof(part1) - 1))
        goto end;
    if (!EVP_DigestUpdate(ctx, part2, sizeof(part2) - 1))
        goto end;
    if (!EVP_DigestFinal_ex(ctx, output, &output_len))
        goto end;

    ok = output_len == 32;

end:
    if (!ok)
        test_support_print_openssl_errors("Digest split-update test failed");
    EVP_MD_CTX_free(ctx);
    EVP_MD_free(digest);
    test_support_unload_provider(&context);
    return ok;
}

static int test_digest_duplicate(const char *name)
{
    TEST_SUPPORT_CONTEXT context;
    EVP_MD *digest = NULL;
    EVP_MD_CTX *original = NULL;
    EVP_MD_CTX *duplicate = NULL;
    unsigned char original_output[EVP_MAX_MD_SIZE];
    unsigned char duplicate_output[EVP_MAX_MD_SIZE];
    unsigned int original_len = 0;
    unsigned int duplicate_len = 0;
    const unsigned char message[] = "ARDent duplicate digest context";
    int ok = 0;

    if (!test_support_load_provider(&context, test_options.openssl_default,
                                    "ardent", test_options.module_directory))
        return 0;

    digest = EVP_MD_fetch(context.libctx, name, "provider=ardent");
    if (!digest) {
        ERR_clear_error();
        test_support_unload_provider(&context);
        printf("SKIPPED: %s fetch unavailable from provider=ardent; FIPS_ACVP=ON required\n", name);
        return TEST_SUPPORT_EXIT_SKIPPED;
    }

    original = EVP_MD_CTX_new();
    if (!original)
        goto end;
    if (!EVP_DigestInit_ex(original, digest, NULL))
        goto end;
    if (!EVP_DigestUpdate(original, message, sizeof(message) - 1))
        goto end;

    duplicate = EVP_MD_CTX_new();
    if (!duplicate)
        goto end;

    if (!EVP_MD_CTX_copy(duplicate, original))
        goto end;

    if (!EVP_DigestFinal_ex(original, original_output, &original_len))
        goto end;
    if (!EVP_DigestFinal_ex(duplicate, duplicate_output, &duplicate_len))
        goto end;

    ok = original_len == 32 && duplicate_len == 32 &&
         memcmp(original_output, duplicate_output, 32) == 0;

end:
    if (!ok)
        test_support_print_openssl_errors("Digest duplicate-context test failed");
    EVP_MD_CTX_free(duplicate);
    EVP_MD_CTX_free(original);
    EVP_MD_free(digest);
    test_support_unload_provider(&context);
    return ok;
}

static int test_digest_parameters(const char *name)
{
    TEST_SUPPORT_CONTEXT context;
    EVP_MD *digest = NULL;
    size_t block_size = 0;
    size_t digest_size = 0;
    int ok = 0;

    if (!test_support_load_provider(&context, test_options.openssl_default,
                                    "ardent", test_options.module_directory))
        return 0;

    digest = EVP_MD_fetch(context.libctx, name, "provider=ardent");
    if (!digest) {
        ERR_clear_error();
        test_support_unload_provider(&context);
        printf("SKIPPED: %s fetch unavailable from provider=ardent; FIPS_ACVP=ON required\n", name);
        return TEST_SUPPORT_EXIT_SKIPPED;
    }

    block_size = EVP_MD_get_block_size(digest);
    digest_size = EVP_MD_get_size(digest);

    if (strcmp(name, "SHA2-256") == 0)
        ok = block_size == 64 && digest_size == 32;
    else if (strcmp(name, "SHA3-256") == 0)
        ok = block_size == 136 && digest_size == 32;

    if (!ok)
        fprintf(stderr,
                "%s parameter mismatch: block_size=%zu, digest_size=%zu\n",
                name, block_size, digest_size);

    EVP_MD_free(digest);
    test_support_unload_provider(&context);
    return ok;
}

static int test_sha2_split(void) { return test_digest_split("SHA2-256"); }
static int test_sha3_split(void) { return test_digest_split("SHA3-256"); }
static int test_sha2_duplicate(void) { return test_digest_duplicate("SHA2-256"); }
static int test_sha3_duplicate(void) { return test_digest_duplicate("SHA3-256"); }
static int test_sha2_parameters(void) { return test_digest_parameters("SHA2-256"); }
static int test_sha3_parameters(void) { return test_digest_parameters("SHA3-256"); }

static int test_hmac_operation(const unsigned char *key, size_t key_len,
                               const unsigned char *message, size_t message_len,
                               int split)
{
    TEST_SUPPORT_CONTEXT context;
    EVP_MAC *mac = NULL;
    EVP_MAC_CTX *mac_ctx = NULL;
    OSSL_PARAM params[2];
    unsigned char output[EVP_MAX_MD_SIZE];
    size_t output_len = 0;
    int ok = 0;

    if (!test_support_load_provider(&context, test_options.openssl_default,
                                    "ardent", test_options.module_directory))
        return 0;

    mac = EVP_MAC_fetch(context.libctx, "HMAC", "provider=ardent");
    if (!mac) {
        ERR_clear_error();
        test_support_unload_provider(&context);
        printf("SKIPPED: HMAC fetch unavailable from provider=ardent; FIPS_ACVP=ON required\n");
        return TEST_SUPPORT_EXIT_SKIPPED;
    }

    mac_ctx = EVP_MAC_CTX_new(mac);
    if (!mac_ctx)
        goto end;

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,
                                                "SHA2-256", 0);
    params[1] = OSSL_PARAM_construct_end();

    if (!EVP_MAC_init(mac_ctx, key, key_len, params)) {
        fprintf(stderr, "HMAC stage: EVP_MAC_init failed (keylen=%zu)\n", key_len);
        ERR_print_errors_fp(stderr);
        goto end;
    }

    if (split && message_len > 1) {
        if (!EVP_MAC_update(mac_ctx, message, message_len / 2)) {
            fprintf(stderr, "HMAC stage: EVP_MAC_update(first) failed\n");
            ERR_print_errors_fp(stderr);
            goto end;
        }
        if (!EVP_MAC_update(mac_ctx, message + message_len / 2,
                            message_len - message_len / 2)) {
            fprintf(stderr, "HMAC stage: EVP_MAC_update(second) failed\n");
            ERR_print_errors_fp(stderr);
            goto end;
        }
    } else if (!EVP_MAC_update(mac_ctx, message, message_len)) {
        fprintf(stderr, "HMAC stage: EVP_MAC_update failed (message_len=%zu)\n", message_len);
        ERR_print_errors_fp(stderr);
        goto end;
    }

    if (!EVP_MAC_final(mac_ctx, output, &output_len, sizeof(output))) {
        fprintf(stderr, "HMAC stage: EVP_MAC_final failed\n");
        ERR_print_errors_fp(stderr);
        goto end;
    }

    ok = output_len == 32;

end:
    if (!ok)
        test_support_print_openssl_errors("HMAC interoperability test failed");
    EVP_MAC_CTX_free(mac_ctx);
    EVP_MAC_free(mac);
    test_support_unload_provider(&context);
    return ok;
}

static int test_hmac_short(void)
{
    const unsigned char key[] = "key";
    const unsigned char message[] = "short HMAC message";
    return test_hmac_operation(key, sizeof(key) - 1,
                               message, sizeof(message) - 1, 0);
}

static int test_hmac_long(void)
{
    const unsigned char key[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const unsigned char message[] = "long-key HMAC message";
    return test_hmac_operation(key, sizeof(key) - 1,
                               message, sizeof(message) - 1, 0);
}

static int test_hmac_split(void)
{
    const unsigned char key[] = "split-key";
    const unsigned char message[] = "ARDent HMAC split update interoperability";
    return test_hmac_operation(key, sizeof(key) - 1,
                               message, sizeof(message) - 1, 1);
}

static int test_rand_context_parameters(void)
{
    TEST_SUPPORT_CONTEXT context;
    EVP_RAND *rand = NULL;
    EVP_RAND_CTX *rand_ctx = NULL;
    OSSL_PARAM params[4];
    int state = -1;
    unsigned int strength = 0;
    size_t max_request = 0;
    int ok = 0;

    if (!test_support_load_provider(&context, test_options.openssl_default,
                                    "ardent", test_options.module_directory))
        return 0;

    rand = EVP_RAND_fetch(context.libctx, "SEED-SRC", "provider=ardent");
    if (!rand)
        goto end;

    rand_ctx = EVP_RAND_CTX_new(rand, NULL);
    if (!rand_ctx)
        goto end;

    params[0] = OSSL_PARAM_construct_int(OSSL_RAND_PARAM_STATE, &state);
    params[1] = OSSL_PARAM_construct_uint(OSSL_RAND_PARAM_STRENGTH, &strength);
    params[2] = OSSL_PARAM_construct_size_t(OSSL_RAND_PARAM_MAX_REQUEST, &max_request);
    params[3] = OSSL_PARAM_construct_end();

    if (!EVP_RAND_CTX_get_params(rand_ctx, params))
        goto end;

    ok = state == 0 && strength == 256 && max_request == 8192;

end:
    if (!ok)
        test_support_print_openssl_errors("SEED-SRC context parameter test failed");
    EVP_RAND_CTX_free(rand_ctx);
    EVP_RAND_free(rand);
    test_support_unload_provider(&context);
    return ok;
}

static int test_rand_reinitialize(void)
{
    TEST_SUPPORT_CONTEXT context;
    EVP_RAND *rand = NULL;
    EVP_RAND_CTX *rand_ctx = NULL;
    unsigned char bytes[32];
    int ok = 0;

    if (!test_support_load_provider(&context, test_options.openssl_default,
                                    "ardent", test_options.module_directory))
        return 0;

    rand = EVP_RAND_fetch(context.libctx, "SEED-SRC", "provider=ardent");
    if (!rand)
        goto end;

    rand_ctx = EVP_RAND_CTX_new(rand, NULL);
    if (!rand_ctx)
        goto end;

    if (!EVP_RAND_instantiate(rand_ctx, 128, 0, NULL, 0, NULL))
        goto end;
    if (!EVP_RAND_generate(rand_ctx, bytes, sizeof(bytes), 128, 0, NULL, 0))
        goto end;
    if (!EVP_RAND_uninstantiate(rand_ctx))
        goto end;
    if (!EVP_RAND_instantiate(rand_ctx, 128, 0, NULL, 0, NULL))
        goto end;
    if (!EVP_RAND_generate(rand_ctx, bytes, sizeof(bytes), 128, 0, NULL, 0))
        goto end;

    ok = 1;

end:
    if (!ok)
        test_support_print_openssl_errors("SEED-SRC reinitialize test failed");
    EVP_RAND_CTX_free(rand_ctx);
    EVP_RAND_free(rand);
    test_support_unload_provider(&context);
    return ok;
}

static int test_provider_name_boundary(void)
{
#ifdef ARDENT_DISABLE_EXTERNAL
    printf("SKIPPED: provider-name-fetch-boundary requires runtime external loading (external=OFF)\n");
    return TEST_SUPPORT_EXIT_SKIPPED;
#endif
    TEST_SUPPORT_CONTEXT context;
    EVP_MD *digest = NULL;
    EVP_RAND *rand = NULL;
    int ok = 0;

    if (!test_support_load_provider(&context, test_options.openssl_default,
                                    "ardent", test_options.module_directory))
        return 0;

    rand = EVP_RAND_fetch(context.libctx, "SEED-SRC", "provider=ardent");
    if (!rand)
        goto end;

    digest = EVP_MD_fetch(context.libctx, "SHA2-256", "provider=ardent");
    if (!digest) {
        ERR_clear_error();
        printf("SKIPPED: SHA2-256 fetch unavailable from provider=ardent; FIPS_ACVP=ON required\n");
        ok = TEST_SUPPORT_EXIT_SKIPPED;
        goto end;
    }
    ok = 1;

end:
    if (!ok)
        test_support_print_openssl_errors("Provider name boundary test failed");
    EVP_MD_free(digest);
    EVP_RAND_free(rand);
    test_support_unload_provider(&context);
    return ok;
}

static int test_digest_streaming_equals_one_shot(const char *digest_name)
{
    TEST_SUPPORT_CONTEXT context;
    EVP_MD *digest = NULL;
    EVP_MD_CTX *one_shot = NULL;
    EVP_MD_CTX *streamed = NULL;
    unsigned char one_shot_output[EVP_MAX_MD_SIZE];
    unsigned char streamed_output[EVP_MAX_MD_SIZE];
    unsigned int one_shot_len = 0;
    unsigned int streamed_len = 0;
    static const unsigned char message[] = "ARDent EVP streaming equals one-shot test payload";
    size_t i;
    int ok = 0;

    if (!test_support_load_provider(&context, test_options.openssl_default,
                                    "ardent", test_options.module_directory))
        return 0;

    digest = EVP_MD_fetch(context.libctx, digest_name, "provider=ardent");
    if (!digest) {
        ERR_clear_error();
        test_support_unload_provider(&context);
        printf("SKIPPED: %s fetch unavailable from provider=ardent; FIPS_ACVP=ON required\n", digest_name);
        return TEST_SUPPORT_EXIT_SKIPPED;
    }

    one_shot = EVP_MD_CTX_new();
    streamed = EVP_MD_CTX_new();
    if (!one_shot || !streamed)
        goto end;

    if (!EVP_DigestInit_ex(one_shot, digest, NULL)
        || !EVP_DigestUpdate(one_shot, message, sizeof(message) - 1)
        || !EVP_DigestFinal_ex(one_shot, one_shot_output, &one_shot_len))
        goto end;

    if (!EVP_DigestInit_ex(streamed, digest, NULL))
        goto end;
    for (i = 0; i < sizeof(message) - 1; ++i)
        if (!EVP_DigestUpdate(streamed, message + i, 1))
            goto end;
    if (!EVP_DigestFinal_ex(streamed, streamed_output, &streamed_len))
        goto end;

    ok = one_shot_len == streamed_len
        && streamed_len == 32
        && memcmp(one_shot_output, streamed_output, 32) == 0;

end:
    if (!ok)
        test_support_print_openssl_errors("EVP streaming equality test failed");
    EVP_MD_CTX_free(streamed);
    EVP_MD_CTX_free(one_shot);
    EVP_MD_free(digest);
    test_support_unload_provider(&context);
    return ok;
}

static int test_sha2_repeated_updates(void)
{
    return test_digest_streaming_equals_one_shot("SHA2-256");
}

static int test_sha3_repeated_updates(void)
{
    return test_digest_streaming_equals_one_shot("SHA3-256");
}

static int test_hmac_repeated_updates(void)
{
    static const unsigned char key[] = "repeated-hmac-key";
    static const unsigned char message[] = "ARDent repeated HMAC update test payload";

    TEST_SUPPORT_CONTEXT context;
    EVP_MAC *mac = NULL;
    EVP_MAC_CTX *one_shot = NULL;
    EVP_MAC_CTX *streamed = NULL;
    OSSL_PARAM params[2];
    unsigned char one_shot_output[EVP_MAX_MD_SIZE];
    unsigned char streamed_output[EVP_MAX_MD_SIZE];
    size_t one_shot_len = 0;
    size_t streamed_len = 0;
    size_t i;
    int ok = 0;

    if (!test_support_load_provider(&context, test_options.openssl_default,
                                    "ardent", test_options.module_directory))
        return 0;

    mac = EVP_MAC_fetch(context.libctx, "HMAC", "provider=ardent");
    if (!mac) {
        ERR_clear_error();
        test_support_unload_provider(&context);
        printf("SKIPPED: HMAC fetch unavailable from provider=ardent; FIPS_ACVP=ON required\n");
        return TEST_SUPPORT_EXIT_SKIPPED;
    }

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,
                                                 "SHA2-256", 0);
    params[1] = OSSL_PARAM_construct_end();

    one_shot = EVP_MAC_CTX_new(mac);
    streamed = EVP_MAC_CTX_new(mac);
    if (!one_shot || !streamed)
        goto end;

    if (!EVP_MAC_init(one_shot, key, sizeof(key) - 1, params))
        goto end;
    if (!EVP_MAC_update(one_shot, message, sizeof(message) - 1))
        goto end;
    if (!EVP_MAC_final(one_shot, one_shot_output, &one_shot_len,
                       sizeof(one_shot_output)))
        goto end;

    if (!EVP_MAC_init(streamed, key, sizeof(key) - 1, params))
        goto end;
    for (i = 0; i < sizeof(message) - 1; ++i)
        if (!EVP_MAC_update(streamed, message + i, 1))
            goto end;
    if (!EVP_MAC_final(streamed, streamed_output, &streamed_len,
                       sizeof(streamed_output)))
        goto end;

    ok = one_shot_len == streamed_len
        && one_shot_len == 32
        && memcmp(one_shot_output, streamed_output, 32) == 0;

end:
    if (!ok)
        test_support_print_openssl_errors("Repeated HMAC update test failed");
    EVP_MAC_CTX_free(streamed);
    EVP_MAC_CTX_free(one_shot);
    EVP_MAC_free(mac);
    test_support_unload_provider(&context);
    return ok;
}

static int run_test(const char *name)
{
    if (strcmp(name, TEST_SEED_SRC) == 0) return test_seed_src();
    if (strcmp(name, TEST_SHA2) == 0) return test_sha2();
    if (strcmp(name, TEST_SHA3) == 0) return test_sha3();
    if (strcmp(name, TEST_HMAC) == 0) return test_hmac();
    if (strcmp(name, TEST_DIGEST_EMPTY) == 0) return test_digest_empty();
    if (strcmp(name, TEST_SHA2_SPLIT) == 0) return test_sha2_split();
    if (strcmp(name, TEST_SHA3_SPLIT) == 0) return test_sha3_split();
    if (strcmp(name, TEST_SHA2_DUPCTX) == 0) return test_sha2_duplicate();
    if (strcmp(name, TEST_SHA3_DUPCTX) == 0) return test_sha3_duplicate();
    if (strcmp(name, TEST_SHA2_PARAMS) == 0) return test_sha2_parameters();
    if (strcmp(name, TEST_SHA3_PARAMS) == 0) return test_sha3_parameters();
    if (strcmp(name, TEST_HMAC_SHORT) == 0) return test_hmac_short();
    if (strcmp(name, TEST_HMAC_LONG) == 0) return test_hmac_long();
    if (strcmp(name, TEST_HMAC_SPLIT) == 0) return test_hmac_split();
    if (strcmp(name, TEST_RAND_CONTEXT_PARAMS) == 0) return test_rand_context_parameters();
    if (strcmp(name, TEST_PROVIDER_BOUNDARY) == 0) return test_provider_name_boundary();
    if (strcmp(name, TEST_RAND_REINIT) == 0) return test_rand_reinitialize();
    if (strcmp(name, TEST_SHA2_REPEATED) == 0) return test_sha2_repeated_updates();
    if (strcmp(name, TEST_SHA3_REPEATED) == 0) return test_sha3_repeated_updates();
    if (strcmp(name, TEST_HMAC_REPEATED) == 0) return test_hmac_repeated_updates();
    fprintf(stderr, "Unknown crypto test: %s\n", name);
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
                fprintf(stderr, "Crypto test FAILED: %s\n", argv[i]);
                return 1;
            }
            printf("Crypto test PASSED: %s\n", argv[i]);
            return 0;
        }
        if (strcmp(argv[i], "--group") == 0) {
            const char *names;
            if (++i >= argc)
                return 1;
            if (strcmp(argv[i], "rand") == 0) {
                int result = run_test(TEST_SEED_SRC);
                printf("TEST %-30s", TEST_SEED_SRC);
                if (result) {
                    printf("PASS\n********************\nCrypto rand summary: 1 passed, 0 failed\n");
                    return 0;
                }
                printf("FAIL\n********************\nCrypto rand summary: 0 passed, 1 failed\n");
                return 1;
            }
            if (strcmp(argv[i], "algorithms") == 0) {
                static const char *algorithm_tests[] = {
                    TEST_SHA2, TEST_SHA3, TEST_HMAC, TEST_DIGEST_EMPTY, TEST_SHA2_REPEATED,
                    TEST_SHA2_SPLIT, TEST_SHA3_SPLIT, TEST_SHA2_DUPCTX,
                    TEST_SHA2_PARAMS, TEST_SHA3_PARAMS,
                    TEST_HMAC_SHORT, TEST_HMAC_LONG, TEST_HMAC_SPLIT, TEST_HMAC_REPEATED,
                    TEST_RAND_CONTEXT_PARAMS, TEST_RAND_REINIT, TEST_PROVIDER_BOUNDARY
                };
                int passed = 0, skipped = 0, failed = 0;
                unsigned int j;
                for (j = 0; j < sizeof(algorithm_tests) / sizeof(algorithm_tests[0]); ++j) {
                    int result = run_test(algorithm_tests[j]);
                    printf("TEST %-30s", algorithm_tests[j]);
                    if (result == TEST_SUPPORT_EXIT_SKIPPED) {
                        printf("SKIP\n"); ++skipped;
                    } else if (result) {
                        printf("PASS\n"); ++passed;
                    } else {
                        printf("FAIL\n"); ++failed;
                    }
                }
                printf("********************\n");
                printf("Crypto algorithms summary: %d passed, %d skipped, %d failed\n", passed, skipped, failed);
                return failed == 0 ? 0 : 1;
            }
            names = argv[i];
            fprintf(stderr, "Unknown crypto test group: %s\n", names);
            return 1;
        }
        if (strcmp(argv[i], "--all") == 0) {
            static const char *tests[] = {
                TEST_SEED_SRC, TEST_SHA2, TEST_SHA3, TEST_HMAC, TEST_DIGEST_EMPTY, TEST_SHA2_REPEATED,
                TEST_SHA2_SPLIT, TEST_SHA3_SPLIT, TEST_SHA2_DUPCTX,
                TEST_SHA2_PARAMS, TEST_SHA3_PARAMS, TEST_HMAC_SHORT, TEST_HMAC_LONG,
                TEST_HMAC_SPLIT, TEST_HMAC_REPEATED, TEST_RAND_CONTEXT_PARAMS, TEST_RAND_REINIT, TEST_PROVIDER_BOUNDARY
            };
            int passed = 0, skipped = 0, failed = 0;
            unsigned int j;
            for (j = 0; j < sizeof(tests) / sizeof(tests[0]); ++j) {
                int result = run_test(tests[j]);
                printf("TEST %-30s", tests[j]);
                if (result == TEST_SUPPORT_EXIT_SKIPPED) {
                    printf("SKIP\n"); ++skipped;
                } else if (result) {
                    printf("PASS\n"); ++passed;
                } else {
                    printf("FAIL\n"); ++failed;
                }
            }
            printf("********************\n");
            printf("Crypto master summary: %d/%zu passed, %d skipped, %d failed\n",
                   passed, sizeof(tests) / sizeof(tests[0]), skipped, failed);
            return failed == 0 ? 0 : 1;
        }
        if (strcmp(argv[i], "--preserve") == 0)
            continue;
        fprintf(stderr, "Unknown crypto test option: %s\n", argv[i]);
        print_usage(argv[0]);
        return 1;
    }
    return 1;
}
