#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <string.h>

#include <openssl/internal/thread_arch.h>

#define THREAD_COUNT 8
#define ITERATIONS 2000

typedef struct shared_state_st {
    CRYPTO_MUTEX *mutex;
    long counter;
} SHARED_STATE;

static void *counter_worker(void *arg)
{
    SHARED_STATE *state = arg;
    int i;

    for (i = 0; i < ITERATIONS; ++i) {
        ossl_crypto_mutex_lock(state->mutex);
        ++state->counter;
        ossl_crypto_mutex_unlock(state->mutex);
    }
    return NULL;
}

static int test_mutex_basic(void)
{
    CRYPTO_MUTEX *mutex = ossl_crypto_mutex_new();

    if (!mutex)
        return 0;
    ossl_crypto_mutex_lock(mutex);
    if (ossl_crypto_mutex_try_lock(mutex)) {
        ossl_crypto_mutex_unlock(mutex);
        ossl_crypto_mutex_unlock(mutex);
        ossl_crypto_mutex_free(&mutex);
        return 0;
    }
    ossl_crypto_mutex_unlock(mutex);
    ossl_crypto_mutex_free(&mutex);
    return mutex == NULL;
}

static int test_shared_counter(void)
{
    pthread_t threads[THREAD_COUNT];
    SHARED_STATE state;
    int i;

    state.mutex = ossl_crypto_mutex_new();
    state.counter = 0;
    if (!state.mutex)
        return 0;

    for (i = 0; i < THREAD_COUNT; ++i)
        if (pthread_create(&threads[i], NULL, counter_worker, &state) != 0)
            goto fail;

    for (i = 0; i < THREAD_COUNT; ++i)
        if (pthread_join(threads[i], NULL) != 0)
            goto fail;

    ossl_crypto_mutex_lock(state.mutex);
    if (state.counter != THREAD_COUNT * ITERATIONS) {
        ossl_crypto_mutex_unlock(state.mutex);
        goto fail;
    }
    ossl_crypto_mutex_unlock(state.mutex);
    ossl_crypto_mutex_free(&state.mutex);
    return 1;

fail:
    ossl_crypto_mutex_free(&state.mutex);
    return 0;
}

typedef struct producer_consumer_state_st {
    CRYPTO_MUTEX *mutex;
    long produced;
    long consumed;
} PRODUCER_CONSUMER_STATE;

static void *producer_worker(void *arg)
{
    PRODUCER_CONSUMER_STATE *state = arg;
    int i;

    for (i = 0; i < ITERATIONS; ++i) {
        ossl_crypto_mutex_lock(state->mutex);
        ++state->produced;
        ossl_crypto_mutex_unlock(state->mutex);
    }
    return NULL;
}

static void *consumer_worker(void *arg)
{
    PRODUCER_CONSUMER_STATE *state = arg;

    while (1) {
        ossl_crypto_mutex_lock(state->mutex);
        if (state->produced > state->consumed)
            ++state->consumed;
        else if (state->consumed >= ITERATIONS)
            state->consumed = ITERATIONS;
        ossl_crypto_mutex_unlock(state->mutex);
        if (state->consumed >= ITERATIONS)
            return NULL;
    }
}

static int test_producer_consumer(void)
{
    pthread_t producer;
    pthread_t consumer;
    PRODUCER_CONSUMER_STATE state;

    state.mutex = ossl_crypto_mutex_new();
    state.produced = 0;
    state.consumed = 0;
    if (!state.mutex)
        return 0;

    if (pthread_create(&producer, NULL, producer_worker, &state) != 0)
        goto fail;
    if (pthread_create(&consumer, NULL, consumer_worker, &state) != 0)
        goto fail;
    if (pthread_join(producer, NULL) != 0)
        goto fail;
    if (pthread_join(consumer, NULL) != 0)
        goto fail;

    ossl_crypto_mutex_lock(state.mutex);
    if (state.produced != ITERATIONS || state.consumed != ITERATIONS) {
        ossl_crypto_mutex_unlock(state.mutex);
        goto fail;
    }
    ossl_crypto_mutex_unlock(state.mutex);
    ossl_crypto_mutex_free(&state.mutex);
    return 1;

fail:
    ossl_crypto_mutex_free(&state.mutex);
    return 0;
}

static void print_usage(const char *program)
{
    printf("ARDent Thread Mutex Test Application\n");
    printf("Usage: %s [OPTION]\n\n", program);
    printf("Options:\n");
    printf("  --list                 List available test groups and individual tests\n");
    printf("  --group <name>         Run the mutex test group\n");
    printf("  --test <name>          Run one individual mutex test\n");
    printf("  --all                  Run every individual test and print a master summary\n");
    printf("  -h, --help             Show this help\n\n");
    printf("Groups:\n");
    printf("  mutex                  Mutex and shared-state tests\n\n");
}

static void print_list(void)
{
    printf("Thread test groups:\n");
    printf("  mutex\n");
    printf("\nThread tests:\n");
    printf("  mutex-basic-locking\n");
    printf("  shared-counter-mutex\n");
    printf("  producer-consumer-mutex\n");
}

static int run_test(const char *name)
{
    if (strcmp(name, "mutex-basic-locking") == 0)
        return test_mutex_basic();
    if (strcmp(name, "shared-counter-mutex") == 0)
        return test_shared_counter();
    if (strcmp(name, "producer-consumer-mutex") == 0)
        return test_producer_consumer();

    fprintf(stderr, "Unknown thread test: %s\n", name);
    print_list();
    return 0;
}

int main(int argc, char **argv)
{
    static const char *tests[] = {
        "mutex-basic-locking",
        "shared-counter-mutex",
        "producer-consumer-mutex"
    };
    unsigned int i;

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
                fprintf(stderr, "Thread test FAILED: %s\n", argv[i]);
                return 1;
            }
            printf("Thread test PASSED: %s\n", argv[i]);
            return 0;
        }
        if (strcmp(argv[i], "--group") == 0 || strcmp(argv[i], "--all") == 0) {
            unsigned int j;
            int passed = 0;
            int failed = 0;

            if (strcmp(argv[i], "--group") == 0) {
                if (++i >= (unsigned int)argc)
                    return 1;
                if (strcmp(argv[i], "mutex") != 0) {
                    fprintf(stderr, "Unknown thread test group: %s\n", argv[i]);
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
            printf("Thread mutex summary: %d passed, %d failed\n", passed, failed);
            return failed == 0 ? 0 : 1;
        }

        fprintf(stderr, "Unknown thread test option: %s\n", argv[i]);
        print_usage(argv[0]);
        return 1;
    }

    return 1;
}
