# Static Analysis Report — Debug

**Review date:** 2026-12-04.
**Status:** Current-code review complete; findings remain unassigned for source fixes.
**Scope:** Debug core, trace, profile, utilities, headers and build selection; provider, logging, seeding and thread callers; current test sources and registrations.
**Verification:** Static inspection only. No configure, build, application or test execution was performed. Earlier diagnostic/build statements do not apply to this snapshot. Documentation diagnostics and citation checks are separate from runtime validation.

## Confirmed Static Defects

### D1. High — Connected clients can block listener shutdown indefinitely

**Evidence:** The [Unix client handler](../source/debug/debug_core.c#L569-L598) reads until peer EOF, with no deadline. The [stop path](../source/debug/debug_core.c#L642-L670) closes only the listening descriptor before joining; the accepted descriptor is local to the listener and is not cancelled. An authorized client that connects and never finishes its request therefore holds up provider teardown. Peer mode changes admission, not this blocking behavior.

The [Windows handler and listener](../source/debug/debug_core.c#L829-L891) use blocking pipe reads/connects. [Windows stop](../source/debug/debug_core.c#L894-L916) attempts one dummy connection, without cancelling an already connected client or retrying a pipe-not-yet-created/busy race. Joining can wait indefinitely. These are reachable protocol/lifecycle defects, not evidence that a hang was reproduced.

**Direction:** Track/cancel the active endpoint; bound request time, implement reliable stop predicates, and test incomplete clients plus immediate start/stop on both backends.

### D2. Medium/High — Unix acknowledgement can deliver process-wide SIGPIPE

**Evidence:** Both [acknowledgement sends](../source/debug/debug_core.c#L594-L607) use `send(..., 0)` and ignore the result. A peer that disconnects before the reply can produce EPIPE/SIGPIPE. With the default signal disposition, the hosting process can terminate; applications that suppress SIGPIPE have a different manifestation.

**Direction:** Use the platform's no-SIGPIPE socket mechanism and handle reply failure. Do not require a provider to change the host's process-wide signal disposition.

### D3. Medium — IPC success means parse/apply attempted, not output activation succeeded

**Evidence:** [Configuration parsing/application](../source/debug/debug_core.c#L424-L466) calls void trace/profile initializers and then sets `result = 1`. [Trace startup](../source/debug/ardent_trace.c#L98-L127) and [profile startup](../source/debug/ardent_profile.c#L74-L101) can fail to open output without propagating failure to that acknowledgement. Valid syntax referencing an unusable path can disable previous output yet receive success. Replacement is not transactional; old sinks are released before new sinks are opened.

**Direction:** Define acknowledgement semantics explicitly or return activation status and retain old configuration on failed replacement. An empty request intentionally disables both subsystems; omitted sections also disable the omitted subsystem.

### D4. Medium — Profile output failures are ignored

**Evidence:** The [header write](../source/debug/ardent_profile.c#L94-L101) and [record write](../source/debug/ardent_profile.c#L115-L136) discard the sink's success result. Profiling remains enabled after a failed header/record. By contrast, [trace write failure](../source/debug/ardent_trace.c#L170-L173) disables the internal trace writer and emits a diagnostic.

**Direction:** Report failed writes and define disable/retry policy; avoid claiming active profiling implies complete output.

### D5. Low/Medium — Formatting and profile arithmetic lose information

**Evidence:** [Trace formatting](../source/debug/ardent_trace.c#L137-L168) does not report positive `vsnprintf()`/`snprintf()` truncation; [profile lines](../source/debug/ardent_profile.c#L115-L136) have the same limitation. [Profile update](../source/debug/ardent_profile.c#L140-L185) uses a 32-bit count and 32-bit weighted-average intermediate. A count wrapping to zero reaches `prof_total / prof_count`; `(prof_avg_w * 3U) + last_us` can wrap much earlier. Summary byte totals are narrowed to 32 bits when formatted. The [32-bit timestamp helper](../source/debug/ardent_profile.c#L109-L112) intentionally wraps approximately every 71.6 minutes; subtraction is useful only for shorter intervals and cannot measure multiple wraps.

**Direction:** Check formatting results, widen intermediate arithmetic, bound/reset counts, and specify timestamp/sample limits. Profile CSV does not escape comma/newline-bearing source names.

## Conditional Concurrency and Ownership Risks

### D6. High if lifecycle operations overlap — Lazy mutexes and sink lifetime

**Evidence:** [Core/reload mutex helpers](../source/debug/debug_core.c#L99-L125) and the [Windows listener helper](../source/debug/debug_core.c#L782-L794) allocate through unsynchronized NULL checks. Allocation failure also allows core/reload operations to proceed unlocked. [Last-reference release](../source/debug/debug_core.c#L233-L275), [unused-core cleanup](../source/debug/debug_core.c#L309-L325), and [finalization](../source/debug/debug_core.c#L329-L377) detach/free mutexes without an entrant-lifetime protocol.

Sink refcounting **already exists**: [acquire](../source/debug/debug_core.c#L168-L229) shares output by exact name and [release](../source/debug/debug_core.c#L233-L275) decrements owner references. The missing protection is an active-writer lifetime reference. [Writes](../source/debug/debug_core.c#L279-L297) lock the sink but do not prevent the [destroy path](../source/debug/debug_core.c#L148-L166) from closing/freeing it after a writer obtains a pointer. A stream mutex is not a reclamation barrier.

**Reachability:** Runtime IPC reload is present and ordinary source/logging calls can trace/profile concurrently with it. [Trace state](../source/debug/ardent_trace.c#L68-L127) and [profile state](../source/debug/ardent_profile.c#L41-L101) are plain globals; reload's mutex is not acquired by writers. Concurrent reload/write or independent provider lifecycle operations can race. Sequential use does not establish a race.

**Direction:** Stable eagerly/once-created lifecycle locks, failure propagation, and read-side lifetime protection spanning flag/pointer access through write completion. Hidden ELF symbols do not make the state thread-safe.

### D7. Medium — Error suppression cache and profile records require serialization

The [error cache](../source/debug/debug_utility.c#L233-L260) compares and updates shared strings without a lock. Concurrent error reporters can race. It suppresses only the last matching message, not every occurrence of an error forever.

[Profile records](../source/debug/ardent_profile.c#L140-L185) have no record lock. Normal [provider generation](../source/ardent_seeding.c#L337-L355) serializes that service's source gathers, so lost profile increments are not proven on a normal same-service gather/gather path. Direct concurrent source/controller use, and global enable changes during a gather, remain risks. In particular, [Jitter timing](../source/seeding/seed_stub_jitter.c#L233-L270) tests the global enabled flag separately before and after work; a concurrent enable can cause use of an uninitialized start time.

### D8. Medium — Unix endpoint setup changes host-wide state and trusts pathname ownership

[Socket bind](../source/debug/debug_core.c#L738-L748) temporarily changes process-wide `umask`; unrelated file creation can inherit it. [Existing-path preparation](../source/debug/debug_core.c#L680-L715) unlinks a path after any failed connect, without establishing that it is an owned stale socket; inaccessible live endpoints and non-socket files are not distinguished. [Cleanup](../source/debug/debug_core.c#L666-L678) unlinks by pathname, without recording inode/ownership. Manifestation depends on path permissions and concurrent filesystem use.

Peer mode admits [UID 0 on supported Unix systems](../source/debug/debug_core.c#L531-L566), and [administrator membership on Windows](../source/debug/debug_core.c#L798-L826); it is not same-user authentication. Security `none` skips peer checks and Unix bind uses `umask(0000)`. File-output validation rejects obvious malformed paths/directories but [append opening](../source/debug/debug_utility.c#L341-L365) is not a symlink/device sandbox. These are deployment/source contracts, not claims of a demonstrated exploit.

## Resolved Historical Concerns and Current Contracts

- **Windows QPC multiplication overflow: implemented fix, not deferred.** [Current conversion](../source/debug/debug_utility.c#L263-L297) guards nonpositive frequency/negative count, splits ticks into quotient/remainder, checks whole-second overflow, computes fractional microseconds using `long double`, and saturates before conversion. It no longer multiplies the complete integer tick count by one million. Floating rounding/platform precision remains untested; no exact-microsecond guarantee is inferred.
- **The clock's fallback is not monotonic.** [Windows FILETIME and Unix gettimeofday fallbacks](../source/debug/debug_utility.c#L299-L324) use wall time. Trace clamps against its start time, but profile unsigned interval subtraction can misinterpret a backward jump. This is a fallback-only timing limitation, separate from the fixed QPC expression.
- Configuration input is bounded by [the parser limit](../source/debug/debug_core.c#L413-L415) and Unix receives at most limit-plus-one before rejecting excess. Boolean values are strict `0`/`1`; [interval parsing](../source/debug/debug_utility.c#L197-L229) rejects invalid/overflowed values. Syntactic validation occurs before replacing live configuration.
- [Shared output streams](../source/debug/debug_core.c#L168-L229) use exact-name sharing and per-stream write locks; stdout/stderr are borrowed and not closed. These mechanisms resolve neither alias paths nor concurrent destruction.
- [Join/clean results](../source/debug/debug_core.c#L661-L664) are ignored, as on Windows. The thread wrapper waits for routine completion before native join; native-join failure alone is not proof of an active listener using freed state. Resource-reclamation failures remain possible; see the [thread report](Static_Report_for_Thread.md).

## Coverage and Resume Priorities

The current [test registrations](../test/CMakeLists.txt) contain no dedicated debug IPC/reload/profile suite. [Logging startup repetitions](../test/logging/test_logging.c#L259-L274) indirectly exercise debug init/fini, not overlapping reload/write, IPC authentication, broken replies, sink failure acknowledgements, or clock boundaries. [Runtime tests](../test/runtime/test_runtime.c#L27-L90) cover config rejection and a generic BIO roundtrip, not the debug protocol.

Prioritize active-client cancellation, no-SIGPIPE replies, and reload/writer lifetime protection. Add fault injection for mutex/output creation, profile overflow and enabled-flag transitions, pathname ownership, concurrent independent-provider teardown, and Windows pipe startup/stop. No tests were run. Cross-owner/global-state analysis is recorded in the [cross-subsystem report](Static_Report_for_Cross_Subsystem.md).
