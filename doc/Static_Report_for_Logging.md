# Static Analysis Report — Logging Refactor Resolution Notes

**Status:** Provider-owned logging context refactor implemented; pending user
inspection and approval. Historical singleton findings below are superseded by
current source, not runtime-validated closure claims.
**Scope:** Logging implementation and documented provider ownership/API
integration. No new cross-subsystem analysis was started.
**Verification:** Source and current changes inspected for this documentation
update. No build, test, or diagnostic scan was performed. The previous report's
diagnostic result applies only to its earlier source snapshot.

## Current lifecycle and contract

- [source/ardent_provider.c](../source/ardent_provider.c) owns
  `ARDENT_LOGGING_CTX`. Immediately after loading core functions it creates an
  early provider shell, calls `ardent_logging_new()`, and gives self-test state
  a borrowed pointer. This precedes BIO/library-context setup and self-tests.
  Teardown stops dependent users, emits the final provider message, then calls
  `ardent_logging_free()`; the logger is not a process-global singleton.
- [source/logging/ardent_logging.c](../source/logging/ardent_logging.c) creates
  the mutex eagerly. Registration is private to construction of an unpublished
  context. Configuration and the published sink set remain immutable; logging
  reads the OpenSSL core configuration file only, with no logging environment
  overrides or prestart target.
- Every requested sink is attempted before the single final sink-startup check
  `any_requested && !any_started`. That condition fails construction; no
  requested sinks is valid. Some failures are tolerated if another sink starts.
  Allocation, mutex, configuration lookup, and pointer-preaccess failures can
  also fail construction independently. Failed construction calls logger free.
- `ardent_log()`, `ardent_log_data()`, and `ardent_get_sinks_descs()` take an
  explicit logger context. NULL/sinkless logging is a no-op. Writes and
  descriptions use its mutex; every text sink receives a fresh `va_list`.
  Callers must stop all logging users before free; the mutex does not make stale
  borrowed pointers safe. Same-logger callback recursion is outside the contract.
- [include/ardent/ardent.h](../include/ardent/ardent.h) defines the breaking
  external logger `SINK_FUNCTIONS` ABI: `new_fn(prov_ctx)` returns an instance,
  `free_fn(sink_ctx)` destroys it, and all metadata/text/binary callbacks receive
  that instance. External logger binaries must be updated and rebuilt. See the
  updated instance-based example in
  [example/external_logging/external_logging.c](../example/external_logging/external_logging.c).
- Internal seeding/controller/async and DRBG constructors borrow the logger.
  Built-in entropy stub contexts cache it via `ardent_provider_get_logging()`
  in private state, preserving the external entropy `STUB_FUNCTIONS` signature
  and shared metadata ABI. See [SEEDING.md](../SEEDING.md).
- The parent updated the
  [external entropy example](../example/external_entropy/external_entropy.c)
  to pass a NULL logger because the unchanged external entropy ABI provides
  neither a borrowed logger argument nor logger access. Those example logging
  calls are no-ops; the provider-side external wrapper retains and uses its
  borrowed provider logger.
- The dummy sink and sink-pointer preaccess ASLR workaround are explicitly
  retained. They were neither removed nor tested during this update; the
  historical workaround rationale is not a new validated ASLR conclusion.

## Historical findings — current source resolution status

Original numbering and severity identify the earlier findings, not a new
severity analysis. Old line locations and singleton-era evidence are stale.

### 1. High — Logging mutex uses unsynchronized lazy initialization

**Status:** Superseded by context-owned eager initialization.

`ardent_logging_new()` creates the mutex before publishing the logger.
`ardent_logging_free()` releases sinks under that mutex and then frees the mutex
and context. The old lazy global mutex and init/fini lifecycle are gone. User
inspection of dependent-user shutdown ordering remains pending.

### 2. High — Sink registration and shutdown are unsynchronized

**Status:** Superseded by private construction and explicit owner lifetime.

`ardent_log_add_sink()` is static and only called while the logger is unpublished;
there is no live registration/removal API. Free serializes sink release under the
same mutex used for writes/descriptions. The provider must stop dependent users
before free; no arbitrary concurrent destruction contract is claimed.

### 3. High — Sink description formatting is broken

**Status:** Source fix recorded; runtime validation pending.

`ardent_get_sinks_descs(ctx, buffer)` clears the caller's buffer and uses bounded
`snprintf()` with remaining capacity, ending with a terminator. The caller must
provide `ARDENT_MAX_SINK_DESC_LEN` bytes. The API rewrites descriptions; it does
not return required length or a truncation status.

### 4. Medium — External sink contract is only partially validated

**Status:** Required-callback validation implemented; ABI migration required.

[source/logging/sink_extern.c](../source/logging/sink_extern.c) checks loader and
symbol lookup results and all six required callbacks before invoking `new_fn`.
It copies the table and rejects a NULL instance. This is not version negotiation
or a guarantee that an old binary with a different layout is compatible.

### 5. Medium — External sink shutdown and library lifetime are unsafe

**Status:** Instance-owned cleanup implemented; runtime validation pending.

The external wrapper owns its handle, copied callback table, external instance,
and copied configuration strings. Cleanup calls external `free_fn` before
`dlclose()`, then releases strings and wrapper state. Constructor error paths
use the same cleanup. The legacy static handle/table/filename lifecycle is gone.

### 6. Medium — Binary sink formatting has integer and allocation-size risks

**Status:** Historical length-derived hex allocation removed.

[source/logging/sink_stderr.c](../source/logging/sink_stderr.c) and
[source/logging/sink_syslog.c](../source/logging/sink_syslog.c) use a 68-byte hex
buffer: up to 32 bytes in full, otherwise the first and last 16 bytes separated
by an ellipsis. The final module/label prefix is allocated by `asprintf()` with
failure checked. The old `bytes_len * 2` allocation estimate is no longer used.
This records the source change, not tested boundary behavior.

### 7. Medium — Unchecked `sprintf()` can corrupt sink formatting

**Status:** Historical variable-size allocation/offset evidence superseded.

The sinks still use `sprintf()` for fixed-size hex fragments, but their loop
bounds limit output to 32 bytes plus optional ellipsis within the 68-byte buffer.
Prefix/label formatting uses `asprintf()` instead of estimated offsets into an
allocation. No blanket claim that all `sprintf()` calls were removed, or runtime
formatting validation occurred, is made.

### 8. Medium — Sink configuration globals are mutable and unsynchronized

**Status:** Replaced by immutable per-instance configuration.

Levels and external filepath/symbol data belong to sink instances. Core file
parameters are read during construction; external strings are copied into owned
storage. Logging has no environment override or live configuration reload path.
Independent logger construction does not mutate another logger's sink settings.

### 9. Low — Activation flags remain stale across repeated initialization

**Status:** Superseded by fresh constructor-local activation state.

Each `ardent_logging_new()` starts all activation flags at zero and loads core
parameters for that construction. Omitted options cannot inherit another
logger's activation flags. There is no repeated global init/reload operation.

### 10. Low — Partial logging initialization leaves sinks active

**Status:** Explicit partial-success policy replaces historical ambiguity.

Every requested sink is attempted. The final check fails only when some were
requested and none started; a successful sink is retained when another fails.
No requested sinks produces a valid sinkless context. Any constructor failure
frees the unpublished context. Startup failures still produce diagnostics and
OpenSSL error-queue entries even when partial success is accepted.

## Contextless error and indicator paths

- [source/ardent_error.c](../source/ardent_error.c):
  `ardent_get_reason_string()` has no logging side effect, including for
  out-of-range reasons.
- **Implemented by source inspection; runtime unvalidated:** The parent updated
  contextless SHA2/SHA3 `get_params` callbacks to report parameter-setting errors
  through `ERR_raise_data(ERR_LIB_PROV, PROV_R_FAILED_TO_SET_PARAMETER, ...)`
  on the OpenSSL error queue, not a logger.
  [source/crypto/sha2.c](../source/crypto/sha2.c) and
  [source/crypto/sha3_jent_wrapper.c](../source/crypto/sha3_jent_wrapper.c)
  contain no legacy logger calls in their parameter getters. No C source was
  changed in this documentation-only task.

## Inspection and approval pending

**Existing shutdown prerequisite to inspect:** `async_seed_free()` still ignores
the native thread-join return value. The normal joined-worker path stops users
before logger destruction, but join-failure handling remains a separate seeding
lifecycle issue. This refactor does not change that shutdown contract.

1. User inspection/approval of provider ownership, borrowed-pointer shutdown
   ordering, immutable configuration, and partial sink-startup policy.
2. User inspection of external logger ABI migration and shared-library cleanup.
3. Retain the dummy sink and pointer-preaccess workaround. No builds, tests,
   diagnostic scans, or workaround testing were performed for this update.
4. Cross-subsystem interaction analysis remains deferred; lifecycle references
   only were updated in
  [Static_Report_for_Cross_Subsystem.md](Static_Report_for_Cross_Subsystem.md).
