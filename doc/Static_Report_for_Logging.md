# Static Analysis Report — Logging

**Review date:** 2026-12-04.
**Status:** Current context refactor verified by source inspection; historical singleton findings superseded where stated. No source fixes assigned or runtime closure claimed.
**Scope:** Logger, dummy/stderr/syslog/external sinks, public ABI, provider/self-test/seeding/DRBG borrowing, examples, build selection and current logging tests. Cross-subsystem analysis is now authorized and completed in the companion report.
**Verification:** Static inspection only; no configure, build, application or test execution. Earlier snapshot diagnostics are not current build evidence.

## Current Lifecycle and Source Contracts

- [Provider shell and logger creation](../source/ardent_provider.c#L445-L460) follows core-function loading and precedes BIO, child library-context setup and self-tests. Self-test parameters borrow the logger. [Seeding creation](../source/ardent_provider.c#L488-L501) passes it onward. [Normal teardown](../source/ardent_provider.c#L351-L378) stops seeding, finalizes debug, frees provider BIO/self-test/library-context resources, emits the last provider message, then frees the logger.
- [Logger construction](../source/logging/ardent_logging.c#L229-L301) allocates an eager context mutex; [registration](../source/logging/ardent_logging.c#L78-L116) is private to unpublished construction. There is no live sink registration/removal or logging reload API. [Activation configuration](../source/logging/ardent_logging.c#L341-L376) is constructor-local core configuration, not logging environment overrides. Sink levels/strings are per-instance.
- All requested sinks are attempted before `any_requested && !any_started`. No requested sinks yields a valid sinkless logger; some failed sinks are tolerated if another starts. Allocation, mutex, configuration and preaccess failure can independently fail construction. Failure cleans the unpublished context. Partial success can leave startup errors on the OpenSSL queue; this is the explicit policy, not silent rollback.
- [Text writes](../source/logging/ardent_logging.c#L407-L426) restart `va_list` for each sink. [Binary writes](../source/logging/ardent_logging.c#L429-L445) reject NULL data with nonzero length. NULL/sinkless logging is a no-op. [Descriptions](../source/logging/ardent_logging.c#L384-L405) clear/rewrite the caller buffer, use bounded remaining capacity and force termination. The API requires 1024 bytes; it offers no length parameter or truncation result.
- [The public ABI](../include/ardent/ardent.h#L114-L133) has instance-returning `new_fn(prov_ctx)`, `free_fn(sink_ctx)`, and context-taking metadata/text/data callbacks. This breaks the older singleton logger callback ABI; plugins must be migrated/rebuilt. It does not add a logger argument to the external entropy ABI.
- [External loading](../source/logging/sink_extern.c#L136-L180) checks loader/symbol results and all six slots, copies the table and requires a non-NULL instance. [Cleanup](../source/logging/sink_extern.c#L117-L134) frees the external instance before unloading, then releases owned filepath/symbol strings and wrapper. The reported sink name is the owned filepath basename; external `name_fn` is required but is not used as the wrapper name. [Level filtering](../source/logging/sink_extern.c#L189-L215) uses the stricter host/plugin threshold.

## Historical Findings — Current Resolution

Original numbering below preserves traceability, not the earlier severity assertions.

1. **Lazy singleton mutex:** Replaced by [eager per-context mutex construction](../source/logging/ardent_logging.c#L244-L254). No lazy logging-global lock remains.
2. **Concurrent global registration/shutdown:** Replaced by private unpublished registration and [owner-controlled free](../source/logging/ardent_logging.c#L305-L334). The replacement does not support arbitrary concurrent free/use.
3. **Broken sink description offsets:** [Bounded formatter](../source/logging/ardent_logging.c#L384-L405) replaces old offset arithmetic. Truncation is safe for the documented buffer size, but not reported.
4. **Incomplete external callback validation:** [Six-slot validation](../source/logging/sink_extern.c#L163-L176) is implemented; ABI version/size negotiation is not.
5. **Static external handle/table lifetime:** [Per-instance cleanup](../source/logging/sink_extern.c#L117-L180) releases callbacks before `dlclose()`, including constructor errors.
6. **Length-derived binary allocation overflow:** [Stderr binary formatting](../source/logging/sink_stderr.c#L131-L161) and [syslog formatting](../source/logging/sink_syslog.c#L123-L153) now use a 68-byte hex buffer and checked `asprintf()` prefix allocation.
7. **Unsafe variable-size `sprintf()` offsets:** Fixed-size fragment calls remain; at most 32 bytes produce 64 hex characters, or first/last 16 produce 64 plus a three-character ellipsis and terminator, fitting 68 bytes. Do not report that every `sprintf()` was removed.
8. **Mutable global levels/pathnames:** Replaced by sink instance state and copied external strings. Existing published configuration is immutable.
9. **Stale activation flags on repeated init:** Fresh [constructor-local activation variables](../source/logging/ardent_logging.c#L231-L252) prevent inheritance between loggers.
10. **Ambiguous partial initialization:** [All-sinks-attempted/final-success policy](../source/logging/ardent_logging.c#L265-L301) is now explicit. Remaining sinks are intentionally retained on partial success.

## Conditional Risks and API Preconditions

### L1. High if owner lifetime is violated — A mutex is not a borrowed-pointer lifetime guard

The [free contract](../source/logging/ardent_logging.c#L315-L334) requires stopping all users first. Writes/descriptions inspect context state before locking; destruction frees both mutex and context. Concurrent free/write, or callbacks retaining a logger past provider teardown, violate this contract and can access reclaimed memory. Normal provider ordering is correct for conforming users; this is not an unresolved lazy-singleton defect.

External `free_fn` must stop plugin-owned threads. The host cannot establish that property by checking function slots. Debug global reload can still race with [tracing under the logger mutex](../source/logging/ardent_logging.c#L416-L418); its lifetime risk belongs to the [debug report](Static_Report_for_Debug.md), not an independent logger registration race.

### L2. Medium — Same-logger callback recursion can deadlock on POSIX

[Writes](../source/logging/ardent_logging.c#L415-L425), descriptions and [sink free callbacks](../source/logging/ardent_logging.c#L317-L327) run under the logger mutex. A plugin callback that recursively logs through the same context re-enters the default [POSIX mutex](../source/thread/arch/thread_posix.c#L100-L110), which is not recursive. Windows critical sections have different recursion semantics. No current built-in callback directly recurses into `ardent_log()`; arbitrary callback recursion/cross-logger lock cycles remain API-precondition risks.

**Direction:** State non-reentrancy/lifetime requirements for callbacks or design callbacks outside the lock with explicit snapshot lifetime protection.

### L3. Medium — Callback presence is not binary compatibility or isolation

The [six-pointer table](../include/ardent/ardent.h#L119-L133) has no size/version tag. An old/incompatible in-process library can pass non-NULL checks yet have wrong signatures/layout. Callback levels, readable data lengths and callback behavior remain trusted. Required `name_fn` validation does not validate the returned name's contents. Define ABI negotiation separately from this completed refactor; do not treat the loader as a sandbox.

### L4. Low/Medium — Output delivery and level validity are not reported

[Stderr text/data](../source/logging/sink_stderr.c#L114-L161) discard final `fprintf()` status. Binary allocation failure drops the record. [Syslog](../source/logging/sink_syslog.c#L107-L153) has no delivery acknowledgement. Public write functions return void. These are observability limits, not proof of memory corruption. [Level parser](../source/logging/ardent_logging.c#L119-L143) maps invalid strings to FATAL; callers must supply a valid `LogLevel`, since write paths do not validate the enum range. Numeric 0–7 levels match the syslog priorities; no `openlog()`/`closelog()` ownership claim is made.

## Essential Startup Workaround — Preserved

The [developer note](../source/logging/ardent_logging.c#L17-L32), [dummy-first sink ordering](../source/logging/CMakeLists.txt#L21-L26), [complete dummy callback table](../source/logging/sink_dummy.c), and [pointer-preaccess function](../source/logging/ardent_logging.c#L165-L225) are retained. Construction calls preaccess even with no requested sinks, and fails if null-device opening/output/close fails. The dummy is deliberately not registered as a caller-visible sink.

The note records historical ASLR-correlated startup behavior and a required workaround. Static inspection neither establishes its root cause nor validates removal. The CMake source-list ordering and observed pointer-output operations are recorded as current invariants, not a guarantee of linker section placement or every optimization's behavior. Do not remove or simplify this workaround without dedicated regression evidence.

## Public Imports and Contextless Paths

[Reason lookup](../source/ardent_error.c#L134-L140) and [level parsing](../source/logging/ardent_logging.c#L119-L143) are explicitly default-visible again. [The utility](../app/ardent_utility.c#L502-L509) directly imports reason lookup while [its build](../app/CMakeLists.txt#L24-L36) compiles allocator/integrity/SHA2/HMAC sources locally. [The external logger example](../example/external_logging/external_logging.c#L67-L72) imports core parameter access and level parsing and [links the provider](../example/CMakeLists.txt#L40-L55). Hiding those public helpers would break these direct consumers; current restored exports avoid that specific mismatch.

The [external entropy example](../example/external_entropy/external_entropy.c#L64-L79) still imports a now-hidden trace-enabled global. Its NULL logger calls are no-ops, but still require a linkable `ardent_log()` symbol. This is distinct from preserving the external entropy callback ABI; see [cross-subsystem exposure findings](Static_Report_for_Cross_Subsystem.md).

[SHA2 metadata](../source/crypto/sha2.c#L277-L293) and [SHA3 metadata](../source/crypto/sha3_jent_wrapper.c#L116-L143) correctly use the OpenSSL error queue without a logger. Reason lookup has no logging side effect.

## Coverage Gaps — Tests Inspected, Not Run

- [Syslog test](../test/logging/test_logging.c#L64-L95) inspects new bytes in the configured system log; it depends on readable system logging setup. [Stderr/no-sink/isolation/level tests](../test/logging/test_logging.c#L97-L185) largely assert load/unload success, not captured filtering/output or cross-context message routing.
- [External-invalid test](../test/logging/test_logging.c#L187-L201) expects partial startup, not failure when the only requested sink fails. [External-valid](../test/logging/test_logging.c#L203-L221) skips with external loading disabled.
- **Confirmed coverage defect:** [buffer-formatting test](../test/logging/test_logging.c#L223-L238) only creates arrays/checks their sizes; it calls no sink or binary logger. [Liveness test](../test/logging/test_logging.c#L240-L257) prints its own expected message rather than asserting captured sink output.
- [ASLR-repeat test](../test/logging/test_logging.c#L259-L274) loads/unloads eight times in one process. It is useful startup exercise, not randomized multi-process/optimizer/platform regression coverage or proof of the workaround's cause.

Needed validation: captured text/binary boundary output (0/1/16/32/33/large), description capacity, multi-sink `va_list` consumption, all-requested-failed versus partial success, callback migration/invalid slots, constructor allocation failures, callback shutdown, controlled recursion and debug reload while logging. Provider/global-state interaction and native join-failure handling are addressed in the [cross-subsystem](Static_Report_for_Cross_Subsystem.md) and [thread](Static_Report_for_Thread.md) reports.
