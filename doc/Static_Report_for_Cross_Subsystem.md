# Static Analysis Report — Cross-Subsystem Interaction Candidates

**Status:** Deferred; interaction analysis will begin after all individually scoped subsystem analyses are complete.
**Scope:** This report collates findings that require inspecting or validating more than one subsystem. It does not itself analyze those external subsystems.

**Logging reference update:** Lifecycle/API references below reflect the
provider-owned logging context refactor, not new interaction analysis or runtime
validation. No build, test, or diagnostic scan was performed for this update;
user inspection and approval remain pending.

## Source: `source/crypto`

1. **Jitterentropy `SHA3_CTX` layout and lifecycle**
   - Previously raised while analyzing `source/crypto/sha3_jent_wrapper.c`.
   - The `sha3_ctx_dup()` concern was removed after `sha3_ctx_dup()` was removed.
   - Dynamic `sha3_oneshot()` allocation should be rechecked against Jitterentropy allocation/free semantics.
   - Relevant crypto code: `source/crypto/sha3_jent_wrapper.c`.

2. **DRBG and seeding interaction**
   - Confirm that `seed_control_gather()` returns buffers and lengths matching DRBG expectations.
   - Confirm entropy and additional-input ownership/lifetime and cleanup semantics.
   - Logging lifecycle reference: internal seeding/controller/async and DRBG
     constructors borrow the provider-owned `ARDENT_LOGGING_CTX`; built-in
     entropy stubs cache it via the provider getter without changing the external
     entropy ABI. Dependent logging users must stop before logger destruction.
   - Relevant crypto code: `source/crypto/drbg.c`.
   - External subsystem: `source/seeding`.

3. **OpenSSL parameter and dispatch contracts**
   - Confirm digest/MAC dispatch signatures, parameter getters/setters, context duplication semantics, and result-length behavior.
   - Relevant crypto code: `source/crypto/sha2.c`, `source/crypto/sha3_jent_wrapper.c`, `source/crypto/hmac.c`, and `source/crypto/drbg.c`.

4. **ARDent security-strength and result/error definitions**
   - Confirm the strength constants, request limits, and error-code meanings used by DRBG and provider wrappers.
   - Relevant crypto code: `source/crypto/drbg.h` and `source/crypto/drbg.c`.

## Source: `source/debug`

1. **OpenSSL mutex/thread API**
   - Validate `ossl_crypto_mutex_*` and `ossl_crypto_thread_*` behavior and lifecycle.
   - Relevant debug code: `source/debug/debug_core.c`.

2. **OpenSSL configuration, BIO, and error APIs**
   - Validate `NCONF_*`, `BIO_*`, and `ERR_*` interactions and lifecycle.
   - Relevant debug code: `source/debug/debug_core.c`.

3. **Provider parameter API**
   - Validate `ardent_get_core_params()` and provider parameter constants.
   - Relevant debug code: `source/debug/debug_core.c`.

4. **External profile structure**
   - Validate `SEED_STUB_INFO` layout and synchronization contract.
   - Relevant debug code: `source/debug/ardent_profile.c`.

5. **External debug callers**
   - Callers may invoke trace/profile APIs concurrently or during shutdown/reconfiguration.
   - Relevant declarations: `source/debug/debug_core.h`.

6. **Debug build/configuration dependencies**
   - Debug feature macros, `ARDent_LIB_CFLAGS`, `ARDent_LIB_LDFLAGS`, and OpenSSL compile settings.
   - Relevant build code: `source/debug/CMakeLists.txt`.

## Source: `source/logging`

1. **OpenSSL mutex/thread API**
   - Lifecycle reference: `ardent_logging_new()` eagerly creates a per-context
     mutex; writes/descriptions and sink release use it. Registration is private
     to unpublished construction, and users must stop before context free.
   - Any future validation of mutex/nested-use behavior remains deferred.
   - Relevant logging code: `source/logging/ardent_logging.c`.

2. **OpenSSL provider parameter lookup**
   - Configuration reference: activation, levels, and external sink settings are
     immutable constructor-time core configuration-file values loaded through
     `ardent_get_core_params()`, with no logging environment overrides.
   - Relevant logging code: `source/logging/ardent_logging.c` and sink parameter loaders.

3. **External shared-library ABI**
   - ABI reference: `SINK_FUNCTIONS` now has instance-returning `new_fn`,
     `free_fn`, and context-taking metadata/write callbacks. External logger
     binaries must be updated and rebuilt; external entropy ABI is unchanged.
     The wrapper frees the external instance before unloading its library.
   - Relevant logging code: `source/logging/sink_extern.c`.

4. **Syslog/system facilities**
   - Validate platform-specific `syslog()` behavior and logging-level mapping.
   - Relevant logging code: `source/logging/sink_syslog.c`.

5. **Trace/logging interaction**
   - Trace calls occur from logging paths while a logging mutex may be held; validate recursion and nested-lifecycle behavior.
   - Relevant logging code: `source/logging/ardent_logging.c` and sink implementations.

6. **ARDent allocator contracts**
   - Validate ownership and failure behavior for `ardent_zalloc()`, `ardent_free()`, and `ardent_cleanse()`.
   - Relevant logging code: binary sink formatting and external/provider lifecycle paths.

7. **Provider initialization/finalization lifecycle**
    - Ownership reference: the provider creates an early shell and calls
       `ardent_logging_new()` immediately after core functions load, before BIO/
       library-context setup and self-tests. It calls `ardent_logging_free()` after
       dependent users stop and the final provider teardown message is emitted.
    - Sink-startup reference: all requested sinks are attempted before a final
       failure if any were requested and none started. No requested sinks is valid;
       partial sink success is accepted. The ASLR dummy/pointer-preaccess workaround
       remains explicitly retained and was not removed or tested.
    - Any future provider lifecycle/unload validation remains deferred.
   - Relevant logging code: `source/logging/ardent_logging.c` and provider lifecycle callers.

## Collation Notes

- Subsystem-specific findings remain in their respective reports.
- Cross-subsystem candidates are maintained centrally in this file.
- When future prompts resolve or add interaction findings, update this file rather than reintroducing them into subsystem reports.
- Do not begin interaction analysis until explicitly requested to do so.
