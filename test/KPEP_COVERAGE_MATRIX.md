# KPEP Test Coverage Matrix

## CTest/unit and executable matrix

| ID | KPEP test/application | Testing category | ARDent coverage | Disposition | Plan to integrate |
| --- | --- | --- | --- | --- | --- |
| 1.1 | `unit_crypto_kat` / `test_crypto_kat` | SHA2-256 known-answer test category | Yes — startup CAST/KAT coverage exists | ~~Dismissed as direct-source duplicate~~ | No ATS integration; method-specific or duplicate work is not needed. |
| 1.2 | `unit_crypto_kat` / `test_crypto_kat` | SHA3-256 known-answer test category | Yes | Integrated | Retain in the existing ATS test application and CTest group. |
| 1.3 | `unit_crypto_kat` / `test_crypto_kat` | HMAC/SHA streaming-equals-one-shot | Yes | Integrated | Retain in the existing ATS test application and CTest group. |
| 2.1 | `unit_drbg_kat` / `test_drbg_kat` | RBG2/RBG3 deterministic reproduction | Yes | Integrated | Retain in the existing ATS test application and CTest group. |
| 2.2 | `unit_drbg_kat` / `test_drbg_kat` | Personalization and entropy-stream sensitivity | Yes | Integrated | Retain in the existing ATS test application and CTest group. |
| 2.3 | `unit_drbg_kat` / `test_drbg_kat` | Gather failure and generate-before-instantiate | Yes | Integrated | Retain in the existing ATS test application and CTest group. |
| 2.4 | `unit_drbg_kat` / `test_drbg_kat` | Zeroization, request boundaries, and golden vector | Yes | Integrated | Retain in the existing ATS test application and CTest group. |
| 3 | `unit_error_table` / `test_error_table` | Error-code and reason-string table integrity | No | Defer | No work now; retain as a deferred item for the noted future subsystem. |
| 4.1 | `unit_seed_source` / `test_seed_source` | External source callback contract | Yes | Integrated | Retain in the existing ATS test application and CTest group. |
| 4.2 | `unit_seed_source` / `test_seed_source` | Counter/stuck/short-read source behavior | Yes | Integrated | Retain in the existing ATS test application and CTest group. |
| 4.3 | `unit_seed_source` / `test_seed_source` | Startup/recoverable/fatal source failures | Yes | Integrated | Retain in the existing ATS test application and CTest group. |
| 5.1 | `unit_seed_control_osep` / `test_seed_control_osep` | Source role and claim semantics | No equivalent | ~~Dismissed~~ | No ATS integration; method-specific or duplicate work is not needed. |
| 5.2 | `unit_seed_control_osep` / `test_seed_control_osep` | Cardinality and primary-source fallback | Yes | Integrated | Retain in the existing ATS test application and CTest group. |
| 6 | `unit_stress_resources` / `test_stress_resources` | Resource and malformed-resource constraints | No | Defer | No work now; retain as a deferred item for the noted future subsystem. |
| 7 | `unit_log_liveness` / `test_log_liveness` | Mocked syslog liveness and exact message formatting | Yes | Integrated | Retain in the existing ATS test application and CTest group. |
| 8.1 | `rand_stress_smoke` | Short multi-worker RAND smoke | No | Defer | No work now; retain as a deferred item for the noted future subsystem. |
| 8.2 | `rand_stress_smoke` | Long randomized soak | No | ~~Dismissed from current ATS~~ | No ATS integration; method-specific or duplicate work is not needed. |
| 9.1 | `rand_stress_worker_failure` | Invalid argument/digest and worker-failure handling | Yes | Integrated | Retain in the existing ATS test application and CTest group. |
| 9.2 | `rand_stress_worker_failure` | Multi-worker failure accounting | No | Defer | No work now; retain as a deferred item for the noted future subsystem. |
| 10 | `rand_stress_rejects_too_many_workers` | Excessive worker-count rejection | No equivalent | ~~Dismissed~~ | No ATS integration; method-specific or duplicate work is not needed. |
| 11.1 | `ringbuffer_stress_smoke` | Ringbuffer functional wrap/partial/flush behavior | Yes | Integrated | Retain in the existing ATS test application and CTest group. |
| 11.2 | `ringbuffer_stress_smoke` | Long ringbuffer producer/consumer stress | No | Defer | No work now; retain as a deferred item for the noted future subsystem. |
| 12 | `ringbuffer_rejects_oversize` | Oversize ringbuffer rejection | Yes | Integrated | Retain in the existing ATS test application and CTest group. |
| 13 | `sanity_provider` | Provider startup/status/fetch sanity | Yes | Integrated | Retain in the existing ATS test application and CTest group. |
| 14.1 | `APP_test_ringbuffer` / `test_ringbuffer` | Standalone ringbuffer stress duplication | ~~Dismissed~~ | ~~Dismissed~~ | No ATS integration; method-specific or duplicate work is not needed. |
| 14.2 | `APP_test_ringbuffer` / `test_ringbuffer` | Long standalone ringbuffer stress | No | Defer | No work now; retain as a deferred item for the noted future subsystem. |
| 15.1 | `APP_rand_stress` / `rand_stress` | Short mixed-provider/RBG randomized generation | Partial | Defer | No work now; retain as a deferred item for the noted future subsystem. |
| 15.2 | `APP_rand_stress` / `rand_stress` | Long soak/high-worker RAND stress | No | Defer | No work now; retain as a deferred item for the noted future subsystem. |
| 16 | `test_runtime_config` | Runtime debug trace/profile/IPC/reset | No | ~~Dismissed for current ATS~~ | No ATS integration; method-specific or duplicate work is not needed. |

## Script and fixture matrix

| ID | KPEP test artifact | Testing category | ARDent coverage | Disposition | Plan to integrate |
| --- | --- | --- | --- | --- | --- |
| 17.1 | `sanity/run_entropy_matrix.sh` | Entropy-source activation matrix | Yes | Integrated | Retain in the existing ATS test application and CTest group. |
| 17.2 | `sanity/run_entropy_matrix.sh` | Hardware/source availability handling | Yes | Integrated | Retain in the existing ATS test application and CTest group. |
| 18 | `sanity/sanity_provider.sh` | Provider startup/status/fetch sanity | Yes | Integrated | Retain in the existing ATS test application and CTest group. |
| 19.1 | `fuzz/fuzz_stress_resources.c` | Malformed resource/parser input | No | Defer | No work now; retain as a deferred item for the noted future subsystem. |
| 19.2 | `fuzz/fuzz_stress_resources.c` | CPU/memory constraint fuzzing | No | Defer | No work now; retain as a deferred item for the noted future subsystem. |
| 20 | `fuzz/run_stress_resource_fuzzer.sh` | Fuzzer harness execution | No | ~~Dismissed for current ATS~~ | No ATS integration; method-specific or duplicate work is not needed. |
| 21 | `equivalence/run_manifest.sh` | Stripped-variant equivalence | No equivalent artifact | ~~Dismissed~~ | No ATS integration; method-specific or duplicate work is not needed. |
| 22 | `equivalence/negative_fixtures.sh` | Negative artifact/source fixtures | No equivalent artifact | ~~Dismissed~~ | No ATS integration; method-specific or duplicate work is not needed. |
| 23 | `equivalence/preprocess_diff.sh` | Artifact normalization/diff | No | ~~Dismissed~~ | No ATS integration; method-specific or duplicate work is not needed. |
| 24 | `equivalence/strip_gate.sh` | Stripped-content exclusion gate | No equivalent artifact | ~~Dismissed~~ | No ATS integration; method-specific or duplicate work is not needed. |
| 25 | `regression/vectors/drbg_rbg3_kat.hex` | Fixed DRBG regression vector | Yes | Integrated | Retain in the existing ATS test application and CTest group. |
| 26.1 | `support/kpep_test_source.c` | External-source callback contract | Yes | Integrated | Retain in the existing ATS test application and CTest group. |
| 26.2 | `support/kpep_test_source.c` | Counter/stuck/short/fail/fatal source behavior | Yes | Integrated | Retain in the existing ATS test application and CTest group. |
