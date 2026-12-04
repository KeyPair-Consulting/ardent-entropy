# KPEP Test Coverage Matrix

Scope: the `KeyPair-Consulting/kpep` branch `osep-stripped-variant` test directory compared with the current ARDent acceptance suite.

## CTest/unit and executable matrix

| ID | KPEP test/application | Test description | ARDent coverage | Disposition | Plan to integrate |
| --- | --- | --- | --- | --- | --- |
| 1.1 | `unit_crypto_kat` / `test_crypto_kat` | Direct SHA2-256 known-answer test. | Yes — startup CAST/KAT coverage exists | ~~Dismissed as direct-source duplicate~~ | No ATS integration; method-specific or duplicate work is not needed. |
| 1.2 | `unit_crypto_kat` / `test_crypto_kat` | Direct SHA3-256 known-answer test. | Yes | Integrated | Retain SHA3-256 EVP fetch and streaming coverage in `test_crypto`. |
| 1.3 | `unit_crypto_kat` / `test_crypto_kat` | HMAC/SHA streaming-equals-one-shot known-answer and update behavior. | Yes | Integrated | Retain in `test_crypto` as streaming, split-update, and repeated-context coverage. |
| 2.1 | `unit_drbg_kat` / `test_drbg_kat` | Direct DRBG mechanism tests for RBG2/RBG3 deterministic reproduction using a scripted entropy gather seam. | Yes | Integrated | `test_drbg` directly exercises `drbg.c` with deterministic gather behavior. |
| 2.2 | `unit_drbg_kat` / `test_drbg_kat` | Personalization, entropy-stream sensitivity, and degenerate-output checks. | Yes | Integrated | Retain personalization and entropy-stream sensitivity cases in `test_drbg`. |
| 2.3 | `unit_drbg_kat` / `test_drbg_kat` | Entropy gather failure and generate-before-instantiate state rejection. | Yes | Integrated | Retain gather-failure and pre-instantiation cases in `test_drbg`. |
| 2.4 | `unit_drbg_kat` / `test_drbg_kat` | Zeroization, maximum and oversized requests, and fixed golden-vector behavior. | Yes | Integrated | Retain zeroization, request-boundary, and fixed-vector cases in `test_drbg`. |
| 3 | `unit_error_table` / `test_error_table` | Sequential public error-code and reason-string table integrity, including range and count invariants. | No | Defer | Defer to the project-wide error-reporting refactor. |
| 4.1 | `unit_seed_source` / `test_seed_source` | External seed-source callback contract: function slots, source names, state values, and size handling. | Yes | Integrated | Retain direct callback-contract coverage in `test_seed_source`. |
| 4.2 | `unit_seed_source` / `test_seed_source` | Counter, stuck, and short-read source behavior. | Yes | Integrated | Retain counter, stuck-source, and short-read fixture modes. |
| 4.3 | `unit_seed_source` / `test_seed_source` | Startup, recoverable gather, and fatal gather-source failures. | Yes | Integrated | Retain `fail-new`, recoverable gather, and fatal gather provider fixture modes. |
| 5.1 | `unit_seed_control_osep` / `test_seed_control_osep` | OSEP-specific source roles and claims. | No equivalent | ~~Dismissed~~ | No ARDent-equivalent OSEP role or claim API exists. |
| 5.2 | `unit_seed_control_osep` / `test_seed_control_osep` | Source cardinality, primary/fallback initialization, and all-source/required-source behavior. | Yes | Integrated | Retain source-count, partial-failure, mixed-source, and required-source cases in `test_seeding`. |
| 6 | `unit_stress_resources` / `test_stress_resources` | Resource constraints and malformed stress-resource parsing. | No | Defer | Add a stable resource/parser test surface before integrating this category. |
| 7 | `unit_log_liveness` / `test_log_liveness` | Mocked syslog liveness and exact startup/message formatting. | Yes | Integrated | Retain syslog/stderr/external-sink liveness and buffer-formatting assertions in `test_logging`. |
| 8.1 | `rand_stress_smoke` | Short multi-worker RAND smoke through OpenSSL RAND APIs and ARDent DRBG. | No | Defer | Short provider-RAND operation is covered by crypto/provider tests; worker soak remains deferred. |
| 8.2 | `rand_stress_smoke` | Long randomized multi-worker soak. | No | ~~Dismissed from current ATS~~ | No ATS integration; defer with async/thread lifecycle work. |
| 9.1 | `rand_stress_worker_failure` | Invalid argument/digest and worker-failure handling. | Yes | Integrated | Retain invalid-argument handling in `test_crypto` and provider/RAND tests. |
| 9.2 | `rand_stress_worker_failure` | Multi-worker failure accounting and result propagation. | No | Defer | Defer until multi-worker lifecycle and failure accounting are specified. |
| 10 | `rand_stress_rejects_too_many_workers` | Rejection of excessive worker counts. | No equivalent | ~~Dismissed~~ | ARDent has no corresponding worker-count API or CLI contract. |
| 11.1 | `ringbuffer_stress_smoke` | Ringbuffer functional wrap, partial-I/O, full/empty, flush, and producer/consumer behavior. | Yes | Integrated | Retain deterministic functional coverage in `test_seeding --group ringbuffer`. |
| 11.2 | `ringbuffer_stress_smoke` | Long-duration ringbuffer producer/consumer stress. | No | Defer | Defer with async/thread lifecycle work. |
| 12 | `ringbuffer_rejects_oversize` | Rejection of oversize ringbuffer allocation or I/O requests. | Yes | Integrated | Retain invalid-size, overflow, and oversized-I/O assertions in `test_seeding`. |
| 13 | `sanity_provider` | External/provider sanity checks for startup, status, and algorithm fetch. | Yes | Integrated | Retain provider lifecycle, parameters, status, RAND, and independent-context checks in `test_provider`. |
| 14.1 | `APP_test_ringbuffer` / `test_ringbuffer` | Standalone ringbuffer stress application and duplicate functional coverage. | ~~Dismissed~~ | ~~Dismissed~~ | Consolidate ringbuffer coverage in `test_seeding`; do not maintain a separate stress paradigm. |
| 14.2 | `APP_test_ringbuffer` / `test_ringbuffer` | Long standalone ringbuffer stress. | No | Defer | Defer with ringbuffer and async/thread lifecycle work. |
| 15.1 | `APP_rand_stress` / `rand_stress` | Short randomized generation across mixed provider/RBG configurations. | Partial | Defer | Existing repeated EVP-RAND coverage is sufficient until a stable stress harness is required. |
| 15.2 | `APP_rand_stress` / `rand_stress` | Long soak and high-worker-count RAND stress. | No | Defer | Defer with async/thread and worker-failure lifecycle work. |
| 16 | `test_runtime_config` | Runtime debug trace/profile configuration, IPC, invalid configuration, and reset behavior. | No | ~~Dismissed for current ATS~~ | Defer with debugging-subsystem testing. |

## Script and fixture matrix

| ID | KPEP test artifact | Test description | ARDent coverage | Disposition | Plan to integrate |
| --- | --- | --- | --- | --- | --- |
| 17.1 | `sanity/run_entropy_matrix.sh` | Entropy-source activation matrix across RDSEED, RDRAND, OSRAND, jitter, and external sources. | Yes | Integrated | Retain source activation and mixed-source cases in `test_seeding --group sources`. |
| 17.2 | `sanity/run_entropy_matrix.sh` | Hardware/source availability and restricted-hardware handling. | Yes | Integrated | Retain explicit hardware-unavailable and required-hardware cases in `test_seeding`. |
| 18 | `sanity/sanity_provider.sh` | Shell-based provider startup, status, and fetch sanity. | Yes | Integrated | Retain provider startup/status/fetch sanity in `test_provider`. |
| 19.1 | `fuzz/fuzz_stress_resources.c` | Malformed resource/parser input fuzzing. | No | Defer | Add only after a stable ARDent resource/parser API exists. |
| 19.2 | `fuzz/fuzz_stress_resources.c` | CPU and memory constraint fuzzing. | No | Defer | Defer until resource APIs and constraints become stable. |
| 20 | `fuzz/run_stress_resource_fuzzer.sh` | Resource-fuzzer harness execution. | No | ~~Dismissed for current ATS~~ | No ATS integration until resource fuzzing APIs exist. |
| 21 | `equivalence/run_manifest.sh` | Executes stripped-variant equivalence manifest. | No equivalent artifact | ~~Dismissed~~ | Not applicable to the open-source ARDent acceptance suite. |
| 22 | `equivalence/negative_fixtures.sh` | Negative source and distribution fixture tests. | No equivalent artifact | ~~Dismissed~~ | Not applicable unless ARDent defines artifact or stripped-variant fixtures. |
| 23 | `equivalence/preprocess_diff.sh` | Normalizes generated/distribution artifacts for diff comparison. | No | ~~Dismissed~~ | Keep outside runtime CTest; no equivalent provider behavior is available. |
| 24 | `equivalence/strip_gate.sh` | Verifies stripped variants exclude protected content. | No equivalent artifact | ~~Dismissed~~ | Not applicable to the open-source ARDent acceptance suite. |
| 25 | `regression/vectors/drbg_rbg3_kat.hex` | Fixed RBG3 golden regression vector. | Yes | Integrated | Retain the fixed DRBG regression-vector behavior in `test_drbg`. |
| 26.1 | `support/kpep_test_source.c` | Scripted external entropy-source callback contract fixture. | Yes | Integrated | Retain `test_ardent_seed_source.so` and `test_seed_source`. |
| 26.2 | `support/kpep_test_source.c` | Counter, stuck, short-read, fail-new, recoverable-gather, and fatal-gather source behavior. | Yes | Integrated | Retain direct and provider-level fixture modes in `test_seed_source` and `test_seeding`. |

## Deferred items

- **3:** Error-table integrity — defer to the project-wide error-reporting refactor.
- **6:** Resource constraints/malformed-resource parsing — defer until a stable ARDent resource/parser API exists.
- **8.2, 9.2, 11.2, 14.2, 15.2:** Long soak, multi-worker accounting, ringbuffer stress, and high-worker RAND stress — defer with async/thread lifecycle work.
- **16:** Runtime debug trace/profile/IPC/reset — defer with debugging-subsystem testing.
- **19.1–20:** Resource fuzzing and resource-fuzzer harness — defer until resource APIs become stable.
- **21–24:** Stripped-variant equivalence, negative fixtures, preprocessing diffs, and strip gates — not applicable to the open-source ARDent acceptance suite.
