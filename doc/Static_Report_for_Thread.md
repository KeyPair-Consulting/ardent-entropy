# Static Analysis Report — Thread

**Review date:** 2026-12-04.
**Status:** Current-code and actual-caller review complete; no copied source modified.
**Scope:** Common native thread wrapper, POSIX/Windows/legacy/no-thread backends, bundled thread/time headers, debug listeners, seed worker/ring ownership, build selection and thread tests.
**Verification:** Static inspection only; no configure, build or test execution. Earlier diagnostic results apply only to their earlier snapshots.

## Copied OpenSSL Provenance and Interpretation

[Common implementation](../source/thread/arch.c#L1-L12), [POSIX](../source/thread/arch/thread_posix.c#L1-L13), [Windows](../source/thread/arch/thread_win.c#L1-L14) and [no-thread](../source/thread/arch/thread_none.c#L1-L14) retain OpenSSL copyright/Apache headers (2019–2023); the [bundled header](../include/openssl/internal/thread_arch.h#L1-L14) records 2019–2024. This establishes copied/adapted provenance, not byte-for-byte correspondence with a particular installed OpenSSL revision. Local visibility annotations and backend details must not be assumed identical to upstream. Any source change should preserve licensing and be justified by the local contract plus cross-platform regression evidence.

## Historical Mask Finding — Reclassified, Not a Blanket Defect

[`CRYPTO_THREAD_GET_STATE`](../include/openssl/internal/thread_arch.h#L63-L69) returns bitwise AND. A combined mask therefore means **any selected bit is present**, not all bits.

- [Join wait](../source/thread/arch.c#L49-L104) intentionally waits for FINISHED **or** JOINED. FINISHED permits the first native join; JOINED permits repeated/concurrent join completion. Requiring both before performing the first native join would deadlock. The old report's implication that this join mask necessarily needs an all-bits comparison is withdrawn.
- [Cleanup guard](../source/thread/arch.c#L108-L134) likewise permits FINISHED **or** JOINED. This can support cleaning a finished detached POSIX thread, but does not prove native resources of a joinable thread were reclaimed. For joinable local callers, successful join before clean and no remaining joiners/users are required lifecycle discipline. Cleanup releases the state mutex before destroying locks/handle and is not safe against concurrent join/clean/use.
- Both [seed worker creation](../source/seeding/async_seed.c#L467-L481) and [Unix debug listener](../source/debug/debug_core.c#L764-L777), as well as [Windows listener](../source/debug/debug_core.c#L919-L933), pass `joinable = 1`. Their [seed destructor](../source/seeding/async_seed.c#L91-L108) and [debug stop paths](../source/debug/debug_core.c#L642-L664) attempt join then clean but ignore returns. Thus local joinable cleanup after native-join failure is a concrete resource-ownership weakness, not evidence that the combined join wait is wrong.

## Confirmed Static Defects and Implementation Weaknesses

### T1. ARDENT_ISSUE — Medium — Native join/clean failure is discarded by consumers

[POSIX native join](../source/thread/arch/thread_posix.c#L65-L87) can fail; [Windows join](../source/thread/arch/thread_win.c#L59-L86) can fail before `CloseHandle()`. Consumers discard results and ownership. FINISHED-only cleanup can free the wrapper while leaving an unjoined pthread resource or an unclosed Windows handle; if clean refuses, the caller still loses the pointer.

The common join waits for completion first. A native-join failure by itself is **not proof of a still-running routine** and does not establish use-after-free of source/logger state. A blocked routine instead prevents teardown reaching cleanup. Preserve the pointer on failure and define resource retry/error policy; distinguish routine completion from OS-resource reclamation. Dormant worker stop/wakeup defects are linked from the [seeding report](Static_Report_for_Seeding.md#conditional-risks-and-dormant-path-findings).

### T2. OPENSSL_ISSUE — Medium, Windows legacy only — Generation counter is read uninitialized

[Legacy condition-variable allocation](../source/thread/arch/thread_win.c#L310-L342) uses `OPENSSL_malloc()` and initializes wait/wake/prewait/closed fields, but not `gen`. [First admission](../source/thread/arch/thread_win.c#L389-L396) reads it into `orig_gen`; [wake reopening](../source/thread/arch/thread_win.c#L456-L464) increments it. This is a confirmed uninitialized state defect in the legacy branch, not an observed modern-Windows failure.

**Direction:** Initialize the generation counter, compare with the matching upstream revision and test prewait/broadcast/timeout transitions before supporting the legacy branch. [Platform selection](../include/openssl/internal/thread_arch.h#L20-L35) enables this branch for the older Windows target range.

### T3. OPENSSL_ISSUE — Low — POSIX try-lock misreports errors other than EBUSY

[Try-lock](../source/thread/arch/thread_posix.c#L114-L124) returns success for every pthread result except EBUSY. Ownership should only be reported on zero. For a valid default mutex, ordinary outcomes are zero/EBUSY; other errors depend on platform/mutex misuse, so a normal provider lock failure is not demonstrated. [The current test](../test/thread/test_thread.c#L29-L45) checks only busy behavior. No production source caller of try-lock was found in the reviewed debug/logging/seeding code.

### T4. OPENSSL_ISSUE — Low — POSIX spawn attributes are not fully checked

[Spawn](../source/thread/arch/thread_posix.c#L37-L62) ignores attribute initialization/set-detach/destroy results. A failed attribute initialization can leave invalid attributes passed to create; detached setup failure can change ownership expectations. Current consumers request joinable threads, so the detach failure branch is not their normal path. Check allocation/attribute failures without broad unjustified divergence from copied code.

## Conditional API Preconditions and Resolved Misclassifications

### T5. OPENSSL_ISSUE — Medium — Abnormal routine exit bypasses completion publication

[POSIX thunk](../source/thread/arch/thread_posix.c#L19-L34) publishes FINISHED only after the routine returns normally. Cancellation or calling [native exit](../source/thread/arch/thread_posix.c#L90-L94) inside the routine bypasses publication, so common join can wait forever. Windows [thunk](../source/thread/arch/thread_win.c#L17-L34) and [explicit exit](../source/thread/arch/thread_win.c#L89-L94) have the same contract issue.

The POSIX native join regards non-NULL pthread return as failure (including the actual POSIX `PTHREAD_CANCELED` result), but common join may never reach it for cancellation before FINISHED. This is not a demonstrated cancellation path in current seed/debug callers: their routines normally return and no reviewed production caller invokes native exit/cancellation. Specify normal-return-only routines or add completion cleanup handlers and cancellation tests.

### T6. OPENSSL_ISSUE — Low/Medium — Timeout bounds and clock domain, not malformed nanoseconds

[POSIX conversion](../source/thread/arch/thread_posix.c#L190-L211) explicitly computes a modulo-second nanosecond remainder; the historical claim that it lacks normalization is incorrect. Extreme seconds can still narrow to platform `time_t`. Default pthread condition variables use the realtime clock, so callers must supply matching absolute deadlines. The [bundled time units/helpers](../include/openssl/internal/time.h#L30-L73) describe nanosecond ticks; a declaration of `ossl_time_now()` does not independently establish the linked implementation's clock domain.

[Windows timeout conversion](../source/thread/arch/thread_win.c#L153-L181) computes a relative delta and caps at `INFINITE - 1`; [modern waits](../source/thread/arch/thread_win.c#L573-L584) use at least 1 ms for already-expired deadlines. No reviewed production debug/seed caller uses timed waits, so overflow/domain concerns are direct-API/platform boundary risks, not active seed timeout failures. Wait wrappers discard OS errors; callers must recheck predicates after every wake/timeout.

### T7. OPENSSL_ISSUE — Low — `is_self()` needs a valid live handle

[POSIX](../source/thread/arch/thread_posix.c#L97-L100) dereferences `thread->handle`; [Windows](../source/thread/arch/thread_win.c#L97-L100) dereferences `thread` and uses the asynchronously published `thread_id`. NULL/cleaned/concurrently starting handles are outside a safe contract unless separately synchronized. The old suggestion that Windows accepts a missing thread without dereferencing it is withdrawn. No production use was found in the reviewed consumers.

### T8. OPENSSL_ISSUE — Source/build contract — No-thread is rejected, not silently usable

The [no-thread backend](../source/thread/arch/thread_none.c#L14-L98) returns NULL from mutex/condition construction, zero from spawning/try-lock, and otherwise no-ops. [Seeding compilation](../source/ardent_seeding.c#L30-L32) explicitly rejects no-thread OpenSSL. This is an intentional unsupported configuration, not a successful provider initialization lacking synchronization. [Backend source selection](../source/thread/CMakeLists.txt#L21-L34) includes all backend translation units and relies on preprocessor selection.

## Synchronization and Visibility Integration

Default POSIX mutexes are non-recursive; [Windows critical sections](../source/thread/arch/thread_win.c#L103-L150) differ. Same-logger external callback recursion is therefore not portable; see the [logging report](Static_Report_for_Logging.md#conditional-risks-and-api-preconditions).

The [ring implementation](../source/seeding/ringbuffer.c#L30-L62) has count-based full/empty distinction and no internal locks/atomics; it is not a lock-free SPSC queue. [Enqueue/dequeue](../source/seeding/ringbuffer.c#L196-L249), flush and lifetime require the same external serialization. Service locking protects ordinary synchronous provider gathers; configured async mode [falls back to sync](../source/seeding/seed_control.c#L503-L508). Worker predicate bugs should be fixed in consumers rather than inferred to be condition-variable backend bugs.

Common/POSIX and many Windows/no-thread helpers are explicitly hidden. Do not describe this as universal Windows hiding: [modern Windows signal/free/barrier](../source/thread/arch/thread_win.c#L596-L617) still lack local hidden annotations. [Linux archive exclusion](../source/CMakeLists.txt#L45-L50) applies to static-archive symbols, not all unannotated object-library functions. Dynamic export verification was not executed; see the [cross-subsystem report](Static_Report_for_Cross_Subsystem.md#visibility-direct-consumers-and-acvp-exposure).

## Tests and Required Validation

[Thread tests](../test/thread/test_thread.c#L29-L147) exercise basic mutex locking/busy try-lock, shared counters, and producer/consumer counters. They start/join **raw pthreads**, not the native wrapper, and do not exercise native state transitions, result propagation, repeated/concurrent joins, detached cleanup, cancellation, condition waits/signals/broadcasts or timeout conversions. [CMake](../test/CMakeLists.txt#L516-L540) compiles common plus POSIX sources and links pthread, not a Windows backend test.

**Confirmed test-harness lifetime gap:** [Shared-counter failure cleanup](../test/thread/test_thread.c#L57-L76) and [producer/consumer failure cleanup](../test/thread/test_thread.c#L128-L146) can free the mutex and leave stack state while already created threads remain active after a later create/join failure. This is test error-path behavior, not proof the production wrapper does so.

Priorities: consumer ownership on join/clean failure; legacy generation initialization; native wrapper tests including concurrent joiners with a designated single cleanup owner; immediate listener/worker stop; OS-error/attribute injection; POSIX versus modern/legacy Windows timeout and recursion contracts. No thread or platform tests were run.
