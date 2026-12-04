# ARDent Entropy Provider Change Log

This file contains an overview of all changes contained in each release version.

## Current Status

The current status is "In development".

## Revision History

### Pre-Release Candidate 1

Work is ongoing toward the initial project version.

As major TODO items are addressed, they are noted here:

#### Version 0.8.9:  Initial "Pre-RC1" for public review

Project renamed to "ARDent" (from KeyPair Entropy Provider [KPEP]) and posted to public github repo.

#### Version 0.8.10: Updates from 'main'

* Replaced the global logger lifecycle with provider-owned `ARDENT_LOGGING_CTX` instances. Logger contexts are created and released with each provider context, while seeding, DRBG, external-source, and other subsystems retain a borrowed logging handle for provider-context isolation.
* Added provider-context-aware logging APIs and propagated the provider logging context through seeding, seed-control, seed sources, asynchronous seeding, and DRBG operations. Sink allocation, formatting, filtering, and teardown now operate on the provider-owned logging context.
* Reworked seeding and seed-source behavior, including provider-context propagation, asynchronous seed gathering, ring-buffer integration, external-source callbacks, and source-specific OPTEST error handling.
* Corrected DRBG/HMAC implementation behavior and added the ACVP test mechanisms behind `FIPS_ACVP`, while operational-test hooks remain available behind `FIPS_OPTEST`.
* Added public CMake test support with `BUILD_TESTING=ON`, `include(CTest)`, build-generated provider/config staging, CTest group and individual registration, and the `BUILD-TESTING.md` build/run guide.
* Added a unified test suite (ATS; ARDent Test Suite) covering provider lifecycle, logging, EVP crypto interoperability, seeding and seed sources, POSIX thread mutexes, runtime configuration, module integrity, direct DRBG mechanisms, and external seed-source fixtures.
* Added 97 registered CTest tests and standalone `--help`, `--list`, `--group`, `--test`, and `--all` execution modes for test applications. Additional tests will be added as ARDent subsystems mature and acceptance coverage expands.
* Added KPEP test-suite coverage analysis in `test/KPEP_COVERAGE_MATRIX.md`. The matrix records integrated, deferred, and dismissed coverage decisions; deferred items remain tracked separately in the matrix and project TODOs.
* Archived legacy standalone stress/configuration applications under `test/ARCHIVE/` instead of registering them as the primary acceptance suite.  These will be re-introduced after completion of TODO list.
