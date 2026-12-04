include(CTest)

set(ARDENT_TEST_ROOT "${CMAKE_CURRENT_SOURCE_DIR}")
set(ARDENT_TEST_CONFIG_BUILD "${CMAKE_CURRENT_BINARY_DIR}/config")
set(ARDENT_TEST_WORK_ROOT "${CMAKE_CURRENT_BINARY_DIR}/work")
set(ARDENT_TEST_BIN_DIR "${CMAKE_CURRENT_BINARY_DIR}/bin")
set(ARDENT_TEST_MODULE_DIR "${CMAKE_CURRENT_BINARY_DIR}/modules")
set(ARDENT_TEST_MODULE "${ARDENT_TEST_MODULE_DIR}/ardent.so")
set(ARDENT_TEST_MODULE_DIRECTORY "${ARDENT_TEST_MODULE_DIR}")
set(ARDENT_MODULE_MAC "${ARDENT_TEST_MODULE}.mac")

file(MAKE_DIRECTORY "${ARDENT_TEST_CONFIG_BUILD}" "${ARDENT_TEST_BIN_DIR}" "${ARDENT_TEST_WORK_ROOT}" "${ARDENT_TEST_MODULE_DIR}")

set(ARDENT_TEST_CONFIG_DIR "${ARDENT_TEST_CONFIG_BUILD}")
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_default.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_default.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_secondary.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_secondary.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_default.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_default.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_secondary.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_secondary.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_logging_syslog.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_logging_syslog.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_logging_stderr.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_logging_stderr.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_logging_none.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_logging_none.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_logging_syslog.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_logging_syslog.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_logging_stderr.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_logging_stderr.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_logging_none.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_logging_none.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_seeding_rbg2.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_rbg2.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_seeding_rbg3.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_rbg3.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_seeding_no_validated.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_no_validated.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_seeding_rbg2.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_seeding_rbg2.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_seeding_rbg3.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_seeding_rbg3.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_seeding_no_validated.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_seeding_no_validated.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_logging_level_info.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_logging_level_info.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_logging_invalid_level.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_logging_invalid_level.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_logging_external_invalid.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_logging_external_invalid.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_logging_level_info.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_logging_level_info.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_logging_invalid_level.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_logging_invalid_level.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_logging_external_invalid.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_logging_external_invalid.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_logging_external_valid.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_logging_external_valid.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_logging_external_valid.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_logging_external_valid.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_seeding_rdseed.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_rdseed.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_seeding_osrand.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_osrand.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_seeding_rdseed.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_seeding_rdseed.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_seeding_osrand.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_seeding_osrand.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_seeding_invalid.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_invalid.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_seeding_invalid.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_seeding_invalid.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_integrity_mismatch.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_integrity_mismatch.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/module_mismatch.mac"
    "${ARDENT_TEST_CONFIG_BUILD}/module_mismatch.mac"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_seeding_unknown.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_unknown.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_seeding_unknown.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_seeding_unknown.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_seeding_missing.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_missing.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_seeding_missing.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_seeding_missing.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_seeding_external_counter.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_external_counter.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_seeding_external_counter.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_seeding_external_counter.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_seeding_rdrand.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_rdrand.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_seeding_rdrand.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_seeding_rdrand.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_seeding_all_sources_partial.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_all_sources_partial.cnf"
    @ONLY)
if(external)
    configure_file(
        "${ARDENT_TEST_ROOT}/config/ardent_seeding_all_sources_partial.cnf"
        "${ARDENT_TEST_CONFIG_BUILD}/ardent_seeding_all_sources_partial.cnf"
        @ONLY)
else()
    configure_file(
        "${ARDENT_TEST_ROOT}/config/ardent_seeding_all_sources_partial_noexternal.cnf"
        "${ARDENT_TEST_CONFIG_BUILD}/ardent_seeding_all_sources_partial.cnf"
        @ONLY)
endif()
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_seeding_mixed_external_rdseed.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_mixed_external_rdseed.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_seeding_mixed_external_rdseed.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_seeding_mixed_external_rdseed.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_seeding_mixed_external_osrand.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_mixed_external_osrand.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_seeding_mixed_external_osrand.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_seeding_mixed_external_osrand.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_seeding_fixture_fail_new.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_fixture_fail_new.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_seeding_fixture_fail_new.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_seeding_fixture_fail_new.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_seeding_fixture_fail_gather.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_fixture_fail_gather.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_seeding_fixture_fail_gather.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_seeding_fixture_fail_gather.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_seeding_fixture_fatal.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_fixture_fatal.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_seeding_fixture_fatal.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_seeding_fixture_fatal.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_seeding_fixture_short_read.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_fixture_short_read.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_seeding_fixture_short_read.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_seeding_fixture_short_read.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/openssl_seeding_fixture_stuck.cnf.in"
    "${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_fixture_stuck.cnf"
    @ONLY)
configure_file(
    "${ARDENT_TEST_ROOT}/config/ardent_seeding_fixture_stuck.cnf"
    "${ARDENT_TEST_CONFIG_BUILD}/ardent_seeding_fixture_stuck.cnf"
    @ONLY)

add_library(ardent_test_support STATIC
    support/src/test_support.c)
target_include_directories(ardent_test_support PUBLIC
    "${ARDENT_TEST_ROOT}/support/include"
    "${ARDent_SOURCE_DIR}/include"
    "${ARDent_SOURCE_DIR}/include/openssl"
    "${OPENSSL_INCLUDEDIR}")
target_link_libraries(ardent_test_support PUBLIC "${OPENSSL_LIB}")
target_compile_definitions(ardent_test_support PRIVATE
    "ARDENT_TEST_OPENSSL_DEFAULT=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_default.cnf\""
    "ARDENT_TEST_OPENSSL_SECONDARY=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_secondary.cnf\""
    "ARDENT_TEST_MODULE_DIRECTORY=\"${ARDENT_TEST_MODULE_DIRECTORY}\""
    "ARDENT_TEST_LOGGING_SYSLOG=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_logging_syslog.cnf\""
    "ARDENT_TEST_LOGGING_STDERR=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_logging_stderr.cnf\""
    "ARDENT_TEST_LOGGING_NONE=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_logging_none.cnf\""
    "ARDENT_TEST_LOGGING_LEVEL_INFO=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_logging_level_info.cnf\""
    "ARDENT_TEST_LOGGING_INVALID_LEVEL=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_logging_invalid_level.cnf\""
    "ARDENT_TEST_LOGGING_EXTERNAL_INVALID=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_logging_external_invalid.cnf\""
    "ARDENT_TEST_LOGGING_EXTERNAL_VALID=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_logging_external_valid.cnf\""
    "ARDENT_TEST_SEEDING_RBG2=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_rbg2.cnf\""
    "ARDENT_TEST_SEEDING_RBG3=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_rbg3.cnf\""
    "ARDENT_TEST_SEEDING_NO_VALIDATED=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_no_validated.cnf\""
    "ARDENT_TEST_SEEDING_RDSEED=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_rdseed.cnf\""
    "ARDENT_TEST_SEEDING_OSRAND=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_osrand.cnf\""
    "ARDENT_TEST_SEEDING_INVALID=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_invalid.cnf\""
    "ARDENT_TEST_INTEGRITY_MISMATCH=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_integrity_mismatch.cnf\""
    "ARDENT_TEST_SEEDING_UNKNOWN=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_unknown.cnf\""
    "ARDENT_TEST_SEEDING_MISSING=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_missing.cnf\""
    "ARDENT_TEST_SEEDING_EXTERNAL_COUNTER=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_external_counter.cnf\""
    "ARDENT_TEST_SEEDING_RDRAND=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_rdrand.cnf\""
    "ARDENT_TEST_SEEDING_ALL_SOURCES_PARTIAL=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_all_sources_partial.cnf\""
    "ARDENT_TEST_SEEDING_MIXED_EXTERNAL_RDSEED=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_mixed_external_rdseed.cnf\""
    "ARDENT_TEST_SEEDING_MIXED_EXTERNAL_OSRAND=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_mixed_external_osrand.cnf\""
    "ARDENT_TEST_SEEDING_FIXTURE_FAIL_NEW=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_fixture_fail_new.cnf\""
    "ARDENT_TEST_SEEDING_FIXTURE_FAIL_GATHER=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_fixture_fail_gather.cnf\""
    "ARDENT_TEST_SEEDING_FIXTURE_FATAL=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_fixture_fatal.cnf\""
    "ARDENT_TEST_SEEDING_FIXTURE_SHORT_READ=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_fixture_short_read.cnf\""
    "ARDENT_TEST_SEEDING_FIXTURE_STUCK=\"${ARDENT_TEST_CONFIG_BUILD}/openssl_seeding_fixture_stuck.cnf\"")

add_executable(test_provider
    provider/test_provider.c)
set_target_properties(test_provider PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${ARDENT_TEST_BIN_DIR}")
target_include_directories(test_provider PRIVATE
    "${ARDent_SOURCE_DIR}/include"
    "${ARDent_SOURCE_DIR}/include/openssl"
    "${OPENSSL_INCLUDEDIR}")
target_link_libraries(test_provider PRIVATE ardent_test_support "${OPENSSL_LIB}")
add_dependencies(test_provider test_provider_prepare)


set(TEST_PROVIDER_GROUP_WORK "${ARDENT_TEST_WORK_ROOT}/provider/lifecycle")
file(MAKE_DIRECTORY "${TEST_PROVIDER_GROUP_WORK}")

add_test(NAME provider.group.lifecycle
    COMMAND test_provider --group lifecycle)
set_tests_properties(provider.group.lifecycle PROPERTIES
    WORKING_DIRECTORY "${TEST_PROVIDER_GROUP_WORK}"
    LABELS "provider;group;lifecycle"
    TIMEOUT 60)

foreach(test_name IN ITEMS
    load-default-context
    load-secondary-context
    provider-parameters
    generate-rand-default
    generate-rand-secondary
    repeat-load-unload
    independent-library-contexts
    provider-sanity-status)
    add_test(NAME "provider.test.${test_name}"
        COMMAND test_provider --test "${test_name}")
    set_tests_properties("provider.test.${test_name}" PROPERTIES
        WORKING_DIRECTORY "${TEST_PROVIDER_GROUP_WORK}"
        LABELS "provider;individual"
        TIMEOUT 60)
endforeach()

add_custom_target(test_provider_prepare ALL
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different
            "${ARDent_BINARY_DIR}/source/ardent.so" "${ARDENT_TEST_MODULE}"
    COMMAND "${CMAKE_COMMAND}" -E env "LD_LIBRARY_PATH=${OPENSSL_LIBDIR}:${OPENSSL_MODULE_PATH}"
            "$<TARGET_FILE:APP_utility>" --hmac "${ARDENT_TEST_MODULE}"
    DEPENDS ARDent_provider APP_utility
    COMMENT "Preparing provider test module and integrity MAC")

add_executable(test_logging
    logging/test_logging.c)
set_target_properties(test_logging PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${ARDENT_TEST_BIN_DIR}")
target_include_directories(test_logging PRIVATE
    "${ARDent_SOURCE_DIR}/include"
    "${ARDent_SOURCE_DIR}/include/openssl"
    "${OPENSSL_INCLUDEDIR}")
target_link_libraries(test_logging PRIVATE ardent_test_support "${OPENSSL_LIB}")
add_dependencies(test_logging test_provider_prepare)

set(TEST_LOGGING_GROUP_WORK "${ARDENT_TEST_WORK_ROOT}/logging")
file(MAKE_DIRECTORY "${TEST_LOGGING_GROUP_WORK}/sinks" "${TEST_LOGGING_GROUP_WORK}/isolation")

add_test(NAME logging.group.isolation
    COMMAND test_logging --group isolation)
set_tests_properties(logging.group.isolation PROPERTIES
    WORKING_DIRECTORY "${TEST_LOGGING_GROUP_WORK}/isolation"
    LABELS "logging;group;isolation"
    TIMEOUT 60)

add_test(NAME logging.group.sinks
    COMMAND test_logging --group sinks)
set_tests_properties(logging.group.sinks PROPERTIES
    WORKING_DIRECTORY "${TEST_LOGGING_GROUP_WORK}/sinks"
    LABELS "logging;group;sinks"
    TIMEOUT 60)

foreach(test_name IN ITEMS
    syslog-output
    stderr-output
    no-sink-startup
    sink-context-isolation
    level-info-filtering
    invalid-level-default
    external-sink-invalid
    external-sink-valid
    buffer-formatting
    log-liveness-message
    aslr-preaccess-repeat)
    add_test(NAME "logging.test.${test_name}"
        COMMAND test_logging --test "${test_name}")
    set_tests_properties("logging.test.${test_name}" PROPERTIES
        WORKING_DIRECTORY "${TEST_LOGGING_GROUP_WORK}/isolation"
        LABELS "logging;individual"
        SKIP_RETURN_CODE 77
        TIMEOUT 60)
endforeach()

add_executable(test_crypto
    crypto/test_crypto.c)
set_target_properties(test_crypto PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${ARDENT_TEST_BIN_DIR}")
target_include_directories(test_crypto PRIVATE
    "${ARDent_SOURCE_DIR}/include"
    "${ARDent_SOURCE_DIR}/include/openssl"
    "${OPENSSL_INCLUDEDIR}")
target_link_libraries(test_crypto PRIVATE ardent_test_support "${OPENSSL_LIB}")
add_dependencies(test_crypto test_provider_prepare)

set(TEST_CRYPTO_GROUP_WORK "${ARDENT_TEST_WORK_ROOT}/crypto")
file(MAKE_DIRECTORY "${TEST_CRYPTO_GROUP_WORK}/rand" "${TEST_CRYPTO_GROUP_WORK}/algorithms")

add_test(NAME crypto.group.rand
    COMMAND test_crypto --group rand)
set_tests_properties(crypto.group.rand PROPERTIES
    WORKING_DIRECTORY "${TEST_CRYPTO_GROUP_WORK}/rand"
    LABELS "crypto;group;rand"
    TIMEOUT 60)

add_test(NAME crypto.group.algorithms
    COMMAND test_crypto --group algorithms)
set_tests_properties(crypto.group.algorithms PROPERTIES
    WORKING_DIRECTORY "${TEST_CRYPTO_GROUP_WORK}/algorithms"
    LABELS "crypto;group;algorithms"
    TIMEOUT 60)

foreach(test_name IN ITEMS
    seed-src-fetch
    sha2-256-fetch
    sha3-256-fetch
    hmac-fetch
    digest-empty-input
    sha2-256-split-update
    sha3-256-split-update
    sha2-256-duplicate-context
    sha2-256-provider-parameters
    hmac-short-key-message
    hmac-long-key-message
    hmac-split-update
    seed-src-context-parameters
    provider-name-fetch-boundary
    seed-src-reinitialize
    sha2-256-streaming-equals-one-shot
    sha3-256-streaming-equals-one-shot
    hmac-streaming-equals-one-shot)
    add_test(NAME "crypto.test.${test_name}"
        COMMAND test_crypto --test "${test_name}")
    set_tests_properties("crypto.test.${test_name}" PROPERTIES
        WORKING_DIRECTORY "${TEST_CRYPTO_GROUP_WORK}/algorithms"
        LABELS "crypto;individual"
        SKIP_RETURN_CODE 77
        TIMEOUT 60)
endforeach()

add_executable(test_seeding
    seeding/test_seeding.c
    ${ARDent_SOURCE_DIR}/source/ardent_internal.c
    ${ARDent_SOURCE_DIR}/source/ardent_cpuinfo.c
    ${ARDent_SOURCE_DIR}/source/seeding/ringbuffer.c)
set_target_properties(test_seeding PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${ARDENT_TEST_BIN_DIR}")
target_include_directories(test_seeding PRIVATE
    "${ARDent_SOURCE_DIR}/include"
    "${ARDent_SOURCE_DIR}/include/openssl"
    "${ARDent_SOURCE_DIR}/source"
    "${OPENSSL_INCLUDEDIR}")
target_link_libraries(test_seeding PRIVATE ardent_test_support "${OPENSSL_LIB}")
add_dependencies(test_seeding test_provider_prepare)

set(TEST_SEEDING_GROUP_WORK "${ARDENT_TEST_WORK_ROOT}/seeding")
file(MAKE_DIRECTORY
    "${TEST_SEEDING_GROUP_WORK}/modes"
    "${TEST_SEEDING_GROUP_WORK}/failures"
    "${TEST_SEEDING_GROUP_WORK}/ringbuffer"
    "${TEST_SEEDING_GROUP_WORK}/optest"
    "${TEST_SEEDING_GROUP_WORK}/sources")

add_test(NAME seeding.group.modes COMMAND test_seeding --group modes)
set_tests_properties(seeding.group.modes PROPERTIES
    WORKING_DIRECTORY "${TEST_SEEDING_GROUP_WORK}/modes"
    LABELS "seeding;group;modes;rbg"
    TIMEOUT 60)

add_test(NAME seeding.group.failures COMMAND test_seeding --group failures)
set_tests_properties(seeding.group.failures PROPERTIES
    WORKING_DIRECTORY "${TEST_SEEDING_GROUP_WORK}/failures"
    LABELS "seeding;group;failures"
    TIMEOUT 60)

add_test(NAME seeding.group.ringbuffer COMMAND test_seeding --group ringbuffer)
set_tests_properties(seeding.group.ringbuffer PROPERTIES
    WORKING_DIRECTORY "${TEST_SEEDING_GROUP_WORK}/ringbuffer"
    LABELS "seeding;group;ringbuffer"
    TIMEOUT 60)

add_test(NAME seeding.group.optest COMMAND test_seeding --group optest)
set_tests_properties(seeding.group.optest PROPERTIES
    WORKING_DIRECTORY "${TEST_SEEDING_GROUP_WORK}/optest"
    LABELS "seeding;group;optest"
    SKIP_RETURN_CODE 77
    TIMEOUT 60)

add_test(NAME seeding.group.sources COMMAND test_seeding --group sources)
set_tests_properties(seeding.group.sources PROPERTIES
    WORKING_DIRECTORY "${TEST_SEEDING_GROUP_WORK}/sources"
    LABELS "seeding;group;sources"
    TIMEOUT 60)

foreach(test_name IN ITEMS
    rbg2-seed-generate
    rbg3-seed-generate
    no-validated-source
    rdseed-only
    osrand-only
    external-counter-source
    mixed-external-rdseed
    mixed-external-osrand
    req-all-sources-partial-failure
    req-hardware-source
    fixture-fail-new
    fixture-recoverable-gather-failure
    fixture-fatal-gather-failure
    fixture-short-read
    fixture-stuck-source)
    add_test(NAME "seeding.test.${test_name}" COMMAND test_seeding --test "${test_name}")
    set_tests_properties("seeding.test.${test_name}" PROPERTIES
        WORKING_DIRECTORY "${TEST_SEEDING_GROUP_WORK}/modes"
        LABELS "seeding;individual"
        SKIP_RETURN_CODE 77
        TIMEOUT 60)
endforeach()

add_executable(test_thread
    thread/test_thread.c
    ${ARDent_SOURCE_DIR}/source/thread/arch.c
    ${ARDent_SOURCE_DIR}/source/thread/arch/thread_posix.c)
set_target_properties(test_thread PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${ARDENT_TEST_BIN_DIR}")
target_include_directories(test_thread PRIVATE
    "${ARDent_SOURCE_DIR}/include"
    "${ARDent_SOURCE_DIR}/include/openssl"
    "${OPENSSL_INCLUDEDIR}")
target_link_libraries(test_thread PRIVATE "${OPENSSL_LIB}" pthread)

set(TEST_THREAD_GROUP_WORK "${ARDENT_TEST_WORK_ROOT}/thread")
file(MAKE_DIRECTORY "${TEST_THREAD_GROUP_WORK}")

add_test(NAME thread.group.mutex COMMAND test_thread --group mutex)
set_tests_properties(thread.group.mutex PROPERTIES
    WORKING_DIRECTORY "${TEST_THREAD_GROUP_WORK}"
    LABELS "thread;group;mutex"
    TIMEOUT 60)

foreach(test_name IN ITEMS
    mutex-basic-locking
    shared-counter-mutex
    producer-consumer-mutex)
    add_test(NAME "thread.test.${test_name}" COMMAND test_thread --test "${test_name}")
    set_tests_properties("thread.test.${test_name}" PROPERTIES
        WORKING_DIRECTORY "${TEST_THREAD_GROUP_WORK}"
        LABELS "thread;individual;mutex"
        TIMEOUT 60)
endforeach()

add_executable(test_runtime
    runtime/test_runtime.c
    ${ARDent_SOURCE_DIR}/source/ardent_cpuinfo.c)
set_target_properties(test_runtime PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${ARDENT_TEST_BIN_DIR}")
target_include_directories(test_runtime PRIVATE
    "${ARDent_SOURCE_DIR}/include"
    "${ARDent_SOURCE_DIR}/include/openssl"
    "${OPENSSL_INCLUDEDIR}")
target_link_libraries(test_runtime PRIVATE ardent_test_support "${OPENSSL_LIB}")
add_dependencies(test_runtime test_provider_prepare)

set(TEST_RUNTIME_GROUP_WORK "${ARDENT_TEST_WORK_ROOT}/runtime")
file(MAKE_DIRECTORY "${TEST_RUNTIME_GROUP_WORK}")

add_test(NAME runtime.group.runtime COMMAND test_runtime --group runtime)
set_tests_properties(runtime.group.runtime PROPERTIES
    WORKING_DIRECTORY "${TEST_RUNTIME_GROUP_WORK}"
    LABELS "runtime;group;runtime"
    TIMEOUT 60)

foreach(test_name IN ITEMS
    cpu-feature-consistency
    missing-config-rejection
    invalid-config-rejection
    memory-bio-roundtrip
    unknown-config-rejection
    missing-source-config-rejection)
    add_test(NAME "runtime.test.${test_name}" COMMAND test_runtime --test "${test_name}")
    set_tests_properties("runtime.test.${test_name}" PROPERTIES
        WORKING_DIRECTORY "${TEST_RUNTIME_GROUP_WORK}"
        LABELS "runtime;individual"
        TIMEOUT 60)
endforeach()

add_executable(test_integrity
    integrity/test_integrity.c
    "${ARDent_SOURCE_DIR}/source/ardent_internal.c"
    "${ARDent_SOURCE_DIR}/source/ardent_integrity.c"
    "${ARDent_SOURCE_DIR}/source/crypto/sha2.c"
    "${ARDent_SOURCE_DIR}/source/crypto/hmac.c")
set_target_properties(test_integrity PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${ARDENT_TEST_BIN_DIR}")
target_include_directories(test_integrity PRIVATE
    "${ARDent_SOURCE_DIR}/include"
    "${ARDent_SOURCE_DIR}/include/openssl"
    "${ARDent_SOURCE_DIR}/source"
    "${OPENSSL_INCLUDEDIR}")
target_link_libraries(test_integrity PRIVATE ardent_test_support "${OPENSSL_LIB}")
add_dependencies(test_integrity test_provider_prepare)

set(TEST_INTEGRITY_GROUP_WORK "${ARDENT_TEST_WORK_ROOT}/integrity")
file(MAKE_DIRECTORY "${TEST_INTEGRITY_GROUP_WORK}")

add_test(NAME integrity.group.integrity COMMAND test_integrity --group integrity)
set_tests_properties(integrity.group.integrity PROPERTIES
    WORKING_DIRECTORY "${TEST_INTEGRITY_GROUP_WORK}"
    LABELS "integrity;group;integrity"
    TIMEOUT 60)

foreach(test_name IN ITEMS
    valid-module-mac
    missing-module
    invalid-integrity-arguments
    mismatched-provider-mac)
    add_test(NAME "integrity.test.${test_name}" COMMAND test_integrity --test "${test_name}")
    set_tests_properties("integrity.test.${test_name}" PROPERTIES
        WORKING_DIRECTORY "${TEST_INTEGRITY_GROUP_WORK}"
        LABELS "integrity;individual"
        TIMEOUT 60)
endforeach()

add_executable(test_drbg
    drbg/test_drbg.c
    "${ARDent_SOURCE_DIR}/source/crypto/drbg.c"
    "${ARDent_SOURCE_DIR}/source/crypto/sha2.c"
    "${ARDent_SOURCE_DIR}/source/ardent_internal.c"
    "${ARDent_SOURCE_DIR}/source/ardent_error.c")
set_target_properties(test_drbg PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${ARDENT_TEST_BIN_DIR}")
target_include_directories(test_drbg PRIVATE
    "${ARDent_SOURCE_DIR}/include"
    "${ARDent_SOURCE_DIR}/include/openssl"
    "${ARDent_SOURCE_DIR}/source"
    "${OPENSSL_INCLUDEDIR}")
target_link_libraries(test_drbg PRIVATE "${OPENSSL_LIB}")

set(TEST_DRBG_GROUP_WORK "${ARDENT_TEST_WORK_ROOT}/drbg")
set(TEST_DRBG_VECTOR_DIR "${ARDENT_TEST_ROOT}/regression/vectors")
file(MAKE_DIRECTORY "${TEST_DRBG_GROUP_WORK}")

add_test(NAME drbg.group.drbg
    COMMAND test_drbg --vectors "${TEST_DRBG_VECTOR_DIR}" --group drbg)
set_tests_properties(drbg.group.drbg PROPERTIES
    WORKING_DIRECTORY "${TEST_DRBG_GROUP_WORK}"
    LABELS "drbg;group"
    SKIP_RETURN_CODE 77
    TIMEOUT 60)

foreach(test_name IN ITEMS
    rbg2-deterministic-reproduction
    rbg3-deterministic-reproduction
    personalization-sensitivity
    entropy-stream-sensitivity
    non-degenerate-output
    instantiate-gather-failure
    generate-before-instantiate
    uninstantiate-zeroization
    maximum-request-deterministic
    request-too-large
    golden-vector)
    add_test(NAME "drbg.test.${test_name}"
        COMMAND test_drbg --vectors "${TEST_DRBG_VECTOR_DIR}" --test "${test_name}")
    set_tests_properties("drbg.test.${test_name}" PROPERTIES
        WORKING_DIRECTORY "${TEST_DRBG_GROUP_WORK}"
        LABELS "drbg;individual"
        SKIP_RETURN_CODE 77
        TIMEOUT 60)
endforeach()

if(external)
    add_library(test_ardent_seed_source MODULE
        seed_source/ardent_test_seed_source.c)
    set_target_properties(test_ardent_seed_source PROPERTIES
        OUTPUT_NAME "ardent_test_seed_source"
        PREFIX ""
        LIBRARY_OUTPUT_DIRECTORY "${ARDENT_TEST_MODULE_DIR}")
    target_include_directories(test_ardent_seed_source PRIVATE
        "${ARDent_SOURCE_DIR}/include"
        "${ARDent_SOURCE_DIR}/include/openssl"
        "${OPENSSL_INCLUDEDIR}")
    target_link_libraries(test_ardent_seed_source PRIVATE "${OPENSSL_LIB}")

    add_executable(test_seed_source
        seed_source/test_seed_source.c)
    target_include_directories(test_seed_source PRIVATE
        "${ARDent_SOURCE_DIR}/include"
        "${ARDent_SOURCE_DIR}/include/openssl"
        "${OPENSSL_INCLUDEDIR}")
    target_link_libraries(test_seed_source PRIVATE "${OPENSSL_LIB}" ${CMAKE_DL_LIBS})
    add_dependencies(test_seed_source test_ardent_seed_source)
else()
    add_executable(test_seed_source
        seed_source/test_seed_source_disabled.c)
endif()

set_target_properties(test_seed_source PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${ARDENT_TEST_BIN_DIR}")

set(TEST_SEED_SOURCE_GROUP_WORK "${ARDENT_TEST_WORK_ROOT}/seed-source")
file(MAKE_DIRECTORY "${TEST_SEED_SOURCE_GROUP_WORK}")

set(TEST_SEED_SOURCE_LIBRARY "${ARDENT_TEST_MODULE_DIR}/ardent_test_seed_source.so")
if(CMAKE_SYSTEM_NAME MATCHES "Darwin")
    set(TEST_SEED_SOURCE_LIBRARY "${ARDENT_TEST_MODULE_DIR}/ardent_test_seed_source.dylib")
elseif(WIN32)
    set(TEST_SEED_SOURCE_LIBRARY "${ARDENT_TEST_MODULE_DIR}/ardent_test_seed_source.dll")
endif()

add_test(NAME seed-source.group.source-contract
    COMMAND test_seed_source --library "${TEST_SEED_SOURCE_LIBRARY}" --group source-contract)
set_tests_properties(seed-source.group.source-contract PROPERTIES
    WORKING_DIRECTORY "${TEST_SEED_SOURCE_GROUP_WORK}"
    LABELS "seeding;group;source-contract"
    SKIP_RETURN_CODE 77
    TIMEOUT 60)

foreach(test_name IN ITEMS
    function-slots
    counter-source
    stuck-source
    fail-new
    recoverable-gather-failure
    fatal-gather-failure
    short-read)
    add_test(NAME "seed-source.test.${test_name}"
        COMMAND test_seed_source --library "${TEST_SEED_SOURCE_LIBRARY}" --test "${test_name}")
    set_tests_properties("seed-source.test.${test_name}" PROPERTIES
        WORKING_DIRECTORY "${TEST_SEED_SOURCE_GROUP_WORK}"
        LABELS "seeding;individual;source-contract"
        SKIP_RETURN_CODE 77
        TIMEOUT 60)
endforeach()
