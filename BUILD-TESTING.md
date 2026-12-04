# Building and Running the ARDent Test Suite

## Overview

ARDent test support is opt-in through CMake's `BUILD_TESTING` option. Tests use CTest for group and individual execution and also provide standalone executables for focused debugging.

The suite stages build-local provider test assets rather than depending on a system provider installation:

- Test executables: `build/test/bin/`
- Generated OpenSSL and ARDent configurations: `build/test/config/`
- Staged provider and module fixtures: `build/test/modules/`
- Test working directories: `build/test/work/`

The test build copies `source/ardent.so` into `build/test/modules/ardent.so`, generates its integrity MAC, and generates the OpenSSL configurations used by the test executables.

## Requirements

The test build requires:

- CMake 3.13 or newer.
- A C compiler and, on Linux, POSIX threads.
- An OpenSSL 3.x installation compatible with the ARDent provider APIs.
- The Jitter Entropy library/archive and headers required to build ARDent.
- `BUILD_TESTING=ON`.

Configure OpenSSL locations with `OPENSSL_ROOT` or explicitly with `OPENSSL_LIBDIR`, `OPENSSL_BINDIR`, `OPENSSL_SSLDIR`, and `OPENSSL_MODULES`. CMake requires the resolved directories to be valid.

## Configure and Build

```sh
cmake -S . -B build \
  -DBUILD_TESTING=ON \
  -DOPENSSL_ROOT=/path/to/openssl \
  -Djitter-source=/path/to/jitterentropy

cmake --build build --parallel
```

Explicit directory configuration is also supported:

```sh
cmake -S . -B build \
  -DBUILD_TESTING=ON \
  -DOPENSSL_LIBDIR=/path/to/openssl/lib64 \
  -DOPENSSL_BINDIR=/path/to/openssl/bin \
  -DOPENSSL_SSLDIR=/path/to/openssl/ssl \
  -DOPENSSL_MODULES=/path/to/openssl/lib64/ossl-modules \
  -Djitter-lib=/path/to/libjitterentropy.a \
  -Djitter-include=/path/to/jitterentropy/headers

cmake --build build --parallel
```

Optional build modes are:

- `-DFIPS_OPTEST=ON` enables operational-test hooks for recoverable and fatal seeding failures.
- `-DFIPS_ACVP=ON` enables the ACVP-oriented crypto mechanisms and test mechanisms.

## Run the Full Suite

Run every registered CTest test from the build directory:

```sh
ctest --test-dir build --output-on-failure
```

Useful CTest forms include:

```sh
ctest --test-dir build -N
ctest --test-dir build -L provider --output-on-failure
ctest --test-dir build -R 'crypto|drbg|seeding' --output-on-failure
ctest --test-dir build --repeat until-fail:10
```

CTest tests run in separate build-directory working directories and should not require environment-variable configuration. The test support code receives build-generated absolute paths for OpenSSL configurations and staged modules.

A test that reports conventional CTest exit status `77` is a skip. A provider fetch or optional capability that is unavailable is normally a skip; an actual operation mismatch or setup failure is a failure.

## Standalone Test Applications

Every test application supports:

- `--help` or `-h` — print usage.
- `--list` — list groups and individual tests.
- `--group <name>` — run one test group.
- `--test <name>` — run one individual test.
- `--all` — run every test in that application and print pass, skip, and fail totals.

Some applications add required build-generated options:

- `test_drbg --vectors <directory>` supplies the fixed-vector directory.
- `test_seed_source --library <path>` supplies the staged external seed-source fixture.

These additional options are supplied automatically by CTest.

Example:

```sh
build/test/bin/test_crypto --list
build/test/bin/test_crypto --group algorithms
build/test/bin/test_crypto --test sha3-256-streaming-equals-one-shot
build/test/bin/test_crypto --all
```

The standalone executables are useful for focused debugging, but CTest registration is the authoritative full-suite runner.

## Test Applications

### `test_provider`

Tests provider loading and unloading in default and secondary library contexts, provider parameters, repeated lifecycle operations, independent contexts, provider sanity/status, and EVP-RAND generation.

- Groups: `lifecycle`
- Key tests: `load-default-context`, `load-secondary-context`, `provider-parameters`, `generate-rand-default`, `generate-rand-secondary`, `repeat-load-unload`, `independent-library-contexts`, `provider-sanity-status`

### `test_logging`

Tests syslog, stderr, and no-sink startup; context isolation; level filtering; invalid and external sinks; buffer formatting; and log-liveness behavior.

- Groups: `isolation`, `sinks`
- Key tests: `syslog-output`, `stderr-output`, `no-sink-startup`, `sink-context-isolation`, `level-info-filtering`, `invalid-level-default`, `external-sink-invalid`, `external-sink-valid`, `buffer-formatting`, `log-liveness-message`

### `test_crypto`

Tests EVP-RAND fetching and generation, SHA2/SHA3/HMAC fetching, streaming and split updates, repeated operations and context duplication, provider parameters, reinitialization, and provider-name boundaries.

- Groups: `rand`, `algorithms`
- Key tests include: `seed-src-fetch`, `sha2-256-fetch`, `sha3-256-fetch`, `hmac-fetch`, `digest-empty-input`, `sha2-256-split-update`, `sha3-256-split-update`, `hmac-split-update`, `provider-name-fetch-boundary`, and the three streaming-equals-one-shot tests

Unavailable algorithm fetches are reported as skips. Successful fetch followed by mismatched output or operation failure is reported as a test failure.

### `test_seeding`

Tests RBG2/RBG3 generation, missing validated sources, RDSEED/OSRAND/RDRAND, external-counter and mixed sources, require-all and require-hardware behavior, OPTEST failure hooks, ring-buffer operations, and external source fixture modes.

- Groups: `modes`, `failures`, `ringbuffer`, `optest`, `sources`
- Representative tests: `rbg2-seed-generate`, `rbg3-seed-generate`, `no-validated-source`, `rdseed-only`, `osrand-only`, `external-counter-source`, `mixed-external-rdseed`, `req-all-sources-partial-failure`, `req-hardware-source`, `fixture-fail-new`, `fixture-recoverable-gather-failure`, `fixture-fatal-gather-failure`, `fixture-short-read`, `fixture-stuck-source`

### `test_thread`

Exercises OpenSSL CRYPTO mutex lock/try-lock behavior, shared-counter synchronization, and producer/consumer synchronization using POSIX threads.

- Group: `mutex`
- Tests: `mutex-basic-locking`, `shared-counter-mutex`, `producer-consumer-mutex`

### `test_runtime`

Checks CPU-feature consistency, rejection of missing/invalid/unknown/missing-source configurations, and OpenSSL memory-BIO round trips.

- Group: `runtime`
- Tests: `cpu-feature-consistency`, `missing-config-rejection`, `invalid-config-rejection`, `unknown-config-rejection`, `missing-source-config-rejection`, `memory-bio-roundtrip`

### `test_integrity`

Checks valid module HMAC calculation, missing modules, invalid integrity arguments, and mismatched module MAC/provider startup rejection.

- Group: `integrity`
- Tests: `valid-module-mac`, `missing-module`, `invalid-integrity-arguments`, `mismatched-provider-mac`

### `test_drbg`

Directly tests ARDent DRBG mechanisms without loading `ardent.so`. It uses deterministic scripted seed gather behavior and native ARDent DRBG types/signatures.

- Group: `drbg`
- Tests: `rbg2-deterministic-reproduction`, `rbg3-deterministic-reproduction`, `personalization-sensitivity`, `entropy-stream-sensitivity`, `non-degenerate-output`, `instantiate-gather-failure`, `generate-before-instantiate`, `uninstantiate-zeroization`, `maximum-request-deterministic`, `request-too-large`, `golden-vector`

Run directly with:

```sh
build/test/bin/test_drbg --vectors test/regression/vectors --all
```

The source CMake registration uses `test/regression/vectors` directly, so keep the fixture directory available when invoking CTest.

### `test_seed_source`

Loads the staged `test_ardent_seed_source.so` fixture and validates its callback slots, source state, names, counter behavior, stuck behavior, failure modes, fatal behavior, and short reads.

- Group: `source-contract`
- Tests: `function-slots`, `counter-source`, `stuck-source`, `fail-new`, `recoverable-gather-failure`, `fatal-gather-failure`, `short-read`

Run directly with:

```sh
build/test/bin/test_seed_source \
  --library build/test/modules/ardent_test_seed_source.so \
  --all
```

## CTest Labels

CTest labels provide targeted runs:

- `provider`
- `logging`
- `crypto`
- `seeding`
- `thread`
- `runtime`
- `integrity`
- `drbg`
- `source-contract`
- `group` and `individual`

Examples:

```sh
ctest --test-dir build -L seeding --output-on-failure
ctest --test-dir build -L drbg --output-on-failure
ctest --test-dir build -L individual --output-on-failure
```

## Troubleshooting

If provider startup tests fail:

1. Verify `OPENSSL_ROOT` or all four explicit OpenSSL directory settings.
2. Confirm `build/test/modules/ardent.so` and `build/test/modules/ardent.so.mac` exist.
3. Confirm the test configurations exist in `build/test/config/`.
4. Build again after changing CMake OpenSSL or Jitter Entropy settings.
5. Run the failing CTest test with `--verbose` or invoke the matching executable directly with `--test <name>`.

If an algorithm or OPTEST test is skipped:

- Confirm whether `FIPS_ACVP=ON` or `FIPS_OPTEST=ON` is required for that mechanism.
- Check that the provider module can be loaded by the configured OpenSSL installation.
- Confirm that the selected provider exposes the requested algorithm or hook.
