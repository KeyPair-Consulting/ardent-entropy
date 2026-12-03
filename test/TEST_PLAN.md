# ARDent Test Suite Plan

## Status and Scope

This plan defines a from-scratch test suite for the ARDent provider. It is intended to demonstrate stability and compatibility with OpenSSL for maintainers and validation stakeholders. It is not an ACVP suite and does not duplicate external ACVP vectors or startup CASTs.

The initial compatibility target is OpenSSL 3.5.x, beginning with 3.5.5. The suite will be structured to run against OpenSSL 4.2.x installations once available. Linux is the initial platform. The layout and CMake conventions should remain portable for later platform support.

The existing `test/ARCHIVE` directory is immutable reference material. It will not be modified or used as the live test implementation.

## Objectives

The suite will verify:

- Provider loading and unloading with explicit test configurations.
- Default and secondary OpenSSL library contexts.
- Isolation and differing behavior between default and secondary configurations.
- Provider behavior when subsystem initialization or operation fails.
- OpenSSL API interoperability for provider algorithms and parameters.
- Seeding source combinations and failure behavior.
- DRBG integration, RBG2/RBG3 behavior, rollover hooks, and ring-buffer dependencies.
- Logging provider-context independence, configuration, sinks, reload, and lifecycle behavior.
- Current debugging subsystem behavior without requiring provider-context isolation until that refactor occurs.
- Crypto API integration without reproducing external ACVP vectors or startup CASTs.
- Clean initialization, teardown, reinitialization, and resource behavior.

Stress testing is excluded from the initial suite. Concurrency testing will be limited to lightweight integration cases needed to establish correctness and provider stability.

## CMake and CTest Convention

The suite will use public CMake convention:

- Replace the legacy `tests` build option with `include(CTest)` and `BUILD_TESTING`.
- Build test applications only when `BUILD_TESTING=ON`.
- Register named test groups and individual tests with CTest.
- Do not install test executables.
- Support explicit shipping of test applications later; that must be a separate opt-in install policy.
- Emit test executables to `build/test/bin/`.
- Keep source and build locations independent of the immutable archive.

The suite is expected to support:

```sh
cmake -S . -B build -DBUILD_TESTING=ON -DOPENSSL_ROOT=/path/to/openssl
cmake --build build
ctest --test-dir build --output-on-failure
```

Individual applications and tests may also be run directly from `build/test/bin/`.

CTest's conventional exit code `77` will be used for optional capability or unavailable-dependency skips. The executable will print a short reason before returning the skip status.

## Test Executables

The suite will use independent executables, as follows:

### `test_provider`

Covers provider-level startup, loading, context, configuration, and teardown behavior.

Primary groups:

- Provider module loading and unloading.
- Default library context.
- Default plus secondary library context.
- Distinct provider configurations in separate contexts.
- Missing module or configuration.
- Invalid provider/core parameters.
- Partial subsystem initialization failure.
- Clean and repeated teardown/reinitialization.
- Algorithm fetching and provider dispatch consistency.
- Provider behavior when subsystem initialization fails for an arbitrary reason.

Subsystem-specific configuration validity and failure branching belong in subsystem executables, not this executable.

### `test_seeding`

Covers seeding sources, source combinations, failure handling, RBG modes, rollover hooks, and ring-buffer dependencies.

Primary groups:

- Jitterentropy source behavior.
- RDSEED source behavior.
- RDRAND source behavior.
- OS entropy behavior.
- External entropy source interface using the existing sample external source.
- Single-source configurations.
- Multiple-source configurations.
- Single-source failure.
- Multiple-source partial failure.
- Multiple-source complete failure.
- Hardware-required source operation.
- `require-hardware` behavior on hosts without hardware support.
- RBG2/RBG3 operation.
- Rollover and reseed behavior using existing operational-test hooks where available.
- Ring-buffer enqueue/dequeue, wrapping, empty/full behavior, invalid arguments, and cleanup/reuse.

Not in the initial suite:

- Seeding stress runs.
- Heavy concurrency and timing-heavy ring-buffer stress.
- Every permutation of source combinations.
- External ACVP seed vectors.

### `test_logging`

Covers logging configuration and provider-context behavior.

Primary groups:

- Default and alternate provider-context configuration.
- Context isolation.
- Logging parameter and configuration parsing.
- Invalid and missing logging configuration.
- File, stream, and external sink behavior.
- Sink acquisition/release and lifecycle balance.
- Reload/reconfiguration behavior.
- Concurrent lightweight writes.
- Context teardown while a logger is in use.
- Repeated initialization and teardown.

### `test_crypto`

Covers OpenSSL API integration for DRBG, digest, HMAC, and other algorithms exposed by the provider.

Primary groups:

- Algorithm fetching through the default provider property selection.
- Provider algorithms in default and secondary contexts.
- DRBG instantiation and operation.
- Entropy/nonce success and failure through the seeding subsystem.
- Digest and HMAC fetch/operation behavior.
- Parameters used by provider algorithms.
- Reinitialization and cleanup.
- Invalid algorithm parameters and operation failures.

Startup CASTs and existing ACVP known-answer vectors are not included.

### `test_debugging`

Covers the current static debugging subsystem.

Primary groups:

- Trace configuration parsing.
- Profile configuration parsing.
- Trace and profile sink setup.
- File and combined trace/profile outputs.
- Runtime reload through the existing Unix socket or Windows named-pipe implementation.
- Invalid configuration rejection and reset behavior.
- Debug listener startup and shutdown.
- IPC peer-security configuration.
- Invalid paths and stale socket cleanup.

Provider-context isolation for debugging is not included until that refactor. Tests should avoid assuming it is already context-isolated.

## Directory Hierarchy

A representative source layout is:

```text
test/
├── ARCHIVE/                 # immutable historical tests and CMake files
├── TEST_PLAN.md
├── CMakeLists.txt
├── support/
│   ├── CMakeLists.txt
│   ├── include/
│   └── src/
├── config/
│   ├── openssl_default.cnf
│   ├── openssl_bad_seed.cnf
│   ├── ardent_default.cnf
│   ├── ardent_no_hardware.cnf
│   └── <subsystem>/
├── provider/
│   ├── CMakeLists.txt
│   └── test_provider.c
├── seeding/
│   ├── CMakeLists.txt
│   └── test_seeding.c
├── logging/
│   ├── CMakeLists.txt
│   └── test_logging.c
├── crypto/
│   ├── CMakeLists.txt
│   └── test_crypto.c
├── debugging/
│   ├── CMakeLists.txt
│   └── test_debugging.c
└── scripts/
```

Each subsystem directory will own subsystem-specific test registration and implementation. Shared configuration used by multiple executables belongs in `test/config/`. Subsystem-specific configurations belong in `test/config/<subsystem>/`.

All source names and configuration names will describe their purpose. The naming convention is based on examples such as:

- `openssl_default.cnf`
- `openssl_bad_seed.cnf`
- `ardent_default.cnf`
- `ardent_no_hardware.cnf`

## Shared Test Support Library

Create a test-only static library containing functionality used by multiple subsystem executables. It should cover:

- Named test registration and CLI parsing.
- Test assertion and result reporting.
- OpenSSL and ARDent diagnostic printing.
- Default and secondary OpenSSL library-context setup.
- Explicit provider loading with test configuration files.
- Safe provider/context teardown and reinitialization.
- Temporary build-directory paths and cleanup.
- Stable output-directory selection.
- Environment variable save/set/unset/restore behavior for OPTEST cases.

The support library should use public OpenSSL APIs. It may use ARDent public headers for:

- Provider and configuration parameter names.
- Public result and error codes.
- Public strength, mode, and feature constants.
- Public seed stub interfaces used for the sample external entropy source.
- Public logging/external sink interfaces used in integration tests.

Subsystem-specific setup and assertions remain in the relevant subsystem executable. Internal seeding, ring-buffer, DRBG, debugging, and logging structures should not be hidden behind an overly broad shared API.

## Provider Context Matrix

Every executable that loads the provider should support a common context matrix:

- Default library context only.
- Default library context plus one explicitly created secondary library context.

In the secondary-context cases:

- Load the provider with distinct seeding configuration.
- Load the provider with distinct logging configuration.
- Verify both contexts return valid and expected behavior.
- Verify behavior from one context differs appropriately from the other.
- Verify teardown of one context does not affect the other.

The debugging subsystem is excluded from secondary-context isolation until provider-context refactoring occurs.

OpenSSL configuration loading must be explicit. Tests must not rely on a system or default OpenSSL configuration. Test invocations should set `OPENSSL_CONF` or equivalent library-context configuration explicitly.

## Executable Command-Line Convention

Every subsystem executable should support a small consistent CLI:

```text
--list
--group <group-name>
--test <test-name>
--preserve
```

Requirements:

- `--list` prints named groups, individual test names, and OPTEST-only status.
- `--group <group-name>` runs all tests in that named group.
- `--test <test-name>` runs exactly one named test.
- `--test` does not accept patterns or repeated test lists in the initial design.
- `--preserve` may be used with an individual test invocation.
- `--preserve` has no effect or is unnecessary for group/CTest runs.
- Invalid group and test names are reported with available names.
- Individual tests print human-readable PASS/FAIL and relevant diagnostics.

A group run should continue after an individual failure and print:

- The failed test name.
- A concise failure reason.
- OpenSSL error text, ARDent log entries, or captured diagnostics when available.
- A final group and overall pass/fail summary.

A group run should report the number passed and skipped and should return failure only for actual test failures.

## CTest Registration

CTest should register:

- One test per named executable group.
- One test per individual case for direct debugging and precise CTest isolation.

Names should be stable and readable, for example:

```text
provider.group.lifecycle
provider.test.load-default-context
seeding.group.sources
seeding.test.jitter-single-source
logging.group.context-isolation
crypto.group.api-fetch
```

Group tests support normal CI. Individual tests support focused reruns and precise CTest filtering.

Each group CTest invocation should run from a separate build-directory working directory:

```text
build/test/work/<subsystem>/<group>/
```

The work directory may be cleaned by CTest/CMake but is not an accepted archive location.

## OpenSSL Configuration Files

Configuration files live under `test/config/`.

Common files include:

- A valid default OpenSSL configuration.
- One or more valid ARDent configurations.
- Invalid seed-source and invalid parameter configurations.
- Default and hardware-disabled configurations.
- External seed-source configuration fixtures.
- Logging sink configurations.
- Debug IPC configurations where applicable.

Subsystem-specific configurations live below `test/config/<subsystem>/`.

Tests must use `OPENSSL_ROOT` or derivative CMake settings to locate the selected OpenSSL headers and libraries and must not discover provider binaries or configuration files from a system installation.

For `3.5.5`, the suite should build and run against the configured installation. The same source and CTest layout should be reusable with `4.2.x` by changing `OPENSSL_ROOT` and the provider build/install configuration.

## OPTEST Handling

`FIPS_OPTEST` is already a project build option and must remain separate from production builds.

Rules:

- OPTEST-only cases are discovered and listed when `--list` is used.
- OPTEST-only cases are registered as skipped by CTest when the suite is built without `-DFIPS_OPTEST=ON`.
- CTest output should be concise, for example: `12 passed, 3 skipped (not a FIPS_OPTEST build)`.
- OPTEST cases run normally when `-DFIPS_OPTEST=ON`.
- No OPTEST environment variable may remain set between tests.
- Each OPTEST test sets only the required variable, runs the test, then clears/restores the prior environment state.
- Normal builds need not test that OPTEST variables are ignored.
- No dummy symbol or provider parameter is required unless separately justified for a future operational-test build.

The suite may use existing `ARDENT_OPTEST_*` hooks. New production test hooks require separate consultation before implementation.

## Output and Artifacts

Automatic CTest and group-level runs should not save long-lived artifacts.

Manual individual test invocation with `--preserve` should preserve artifacts beneath:

```text
build/test-results/<subsystem>/<test-name>/
```

The directory for a test name is stable and is replaced on every preserved rerun. Passing and failing manual runs may both be preserved.

CTest result directories and captured stdout/stderr remain under CMake/CTest's normal build output conventions.

Temporary files used during a test should be explicitly cleaned unless `--preserve` is active.

## Seeding and Rollover Testing

The seeding executable should test configuration options thoroughly, while avoiding combinatorial testing of every source/sink permutation.

Case coverage includes:

- Every supported source configuration independently.
- Valid mixed-source configuration.
- One source unavailable or failed at startup.
- One source unavailable or failed during gathering.
- All sources unavailable or failed.
- `require-hardware` with available hardware sources.
- `require-hardware` with no available hardware sources.
- RBG2 and RBG3 operation.
- Reseed and instantiate/reinstantiate behavior.
- Rollover behavior using only existing, approved operational-test hooks or a test build mechanism agreed separately.
- Ring-buffer block ordering and wrap-around behavior.

The suite should not assume a source is usable merely because it is compiled. Hardware capability checks should cause capability-appropriate skips or clear errors rather than false failures.

## Failure and Skip Semantics

- A test pass requires the documented successful provider/API behavior and clean teardown.
- A test failure includes the test name and relevant diagnostics.
- A group continues after an individual failure.
- A missing optional source, hardware feature, or external dependency may be reported as skipped with the reason.
- CMake configuration should continue for missing optional test dependencies.
- CTest should report missing capability/dependency skips rather than silent omission.
- A test requiring a feature not enabled in the provider or build should either be skipped or be registered with an explanatory capability result.

## Stability Checks

The first implementation should include repeatable lifecycle coverage:

- One default context load and unload.
- Default plus secondary context load and unload.
- Repeated provider loading and teardown.
- Subsystem initialization followed by provider teardown.
- Subsystem failure followed by provider teardown.
- Reinitialization in a test process without stale provider state.
- Resource cleanup for log sinks and temporary files.
- OpenSSL error queue clearing and diagnostic capture.

Time-bounded soak and stress runs are not required for the initial suite.

## Implementation Order

1. Add the CMake `BUILD_TESTING` test integration and test-only static support library.
2. Add explicit OpenSSL and ARDent test configurations.
3. Implement `test_provider` and its context-loading matrix.
4. Implement `test_seeding`, starting with source configuration and ring-buffer functional cases.
5. Implement `test_logging`.
6. Implement `test_crypto`.
7. Implement `test_debugging` for current static behavior.
8. Register group and individual CTest entries.
9. Add OPTEST-only cases behind `-DFIPS_OPTEST=ON`.
10. Document direct invocation and preservation options.

## Acceptance Review Guidance

A suitable submission to OpenSSL maintainers should demonstrate:

- Public CMake convention and straightforward build/run instructions.
- Explicit use of the selected OpenSSL installation.
- Independent provider and subsystem executables.
- Default and secondary context coverage.
- Reproducible OpenSSL API interoperability.
- Clear provider and subsystem failure behavior.
- Clean lifecycle and teardown checks.
- Human-readable pass/fail output.
- Named CTest group and individual test results.
- Explicit skips with reasons for unavailable hardware or optional OPTEST cases.
- No ACVP vector duplication and no startup CAST duplication.
