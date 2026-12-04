
# The ARDent Runtime Services

This file list all of the services ARDent provides outside of the OpenSSL provider interface.

## Status

This file is currently out-of-date and will be refreshed before release.  Many functions
currently remain marked with "default" visibility, making them available to external callers.
One of the cleanup steps before release will be to mark nearly every function as "hidden" so
they cannot be called.  The list below (from KPMP, with edits) is the retained to serve as
a list of expected functions that will be exposed in the RC1 release.

## Command to generate list

    objdump -T ardent.so

## Module Services (by accessible function calls)

 Provider interaction

    000000000000939e g    DF .text  0000000000000648  Base        OSSL_provider_init
    0000000000008c8c g    DF .text  0000000000000042  Base        ardent_get_core_param_bool
    0000000000008c54 g    DF .text  0000000000000038  Base        ardent_get_core_params

Logging subsystem

    00000000000148eb g    DF .text  00000000000001d8  Base        ardent_log
    0000000000014ac3 g    DF .text  000000000000011e  Base        ardent_log_data
    00000000000134c2 g    DF .text  000000000000004d  Base        ardent_trace
    00000000000132c0 g    DF .text  00000000000000d8  Base        ardent_trace_fmt
    000000000000b03e g    DF .text  000000000000003f  Base        ardent_get_reason_string
    0000000000013e0d g    DF .text  0000000000000032  Base        get_log_level_string
    0000000000013c55 g    DF .text  00000000000001b8  Base        read_log_level_string

Memory and String utilities

    000000000000a98a g    DF .text  0000000000000036  Base        ardent_cleanse
    000000000000a92d g    DF .text  0000000000000028  Base        ardent_free
    000000000000aa11 g    DF .text  000000000000011d  Base        ardent_trimwhitespace
    000000000000a9c0 g    DF .text  0000000000000051  Base        ardent_zalloc
    000000000000a955 g    DF .text  0000000000000035  Base        ardent_zeroize

CPU Info utilities

    000000000000c5ed g    DF .text  000000000000002d  Base        get_cpuid
    000000000000c6d6 g    DF .text  00000000000000bc  Base        check_is_amd
    000000000000c792 g    DF .text  000000000000000f  Base        check_is_arm
    000000000000c61a g    DF .text  00000000000000bc  Base        check_is_intel
    000000000000c7a1 g    DF .text  0000000000000072  Base        check_rdrand_support
    000000000000c813 g    DF .text  0000000000000072  Base        check_rdseed_support
