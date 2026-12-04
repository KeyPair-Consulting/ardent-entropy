#include <stdio.h>
#include <string.h>

#define TEST_SUPPORT_EXIT_SKIPPED 77

static void print_usage(const char *program)
{
    printf("ARDent External Seed-Source Contract Test Application\n");
    printf("Usage: %s [OPTION]\n\n", program);
    printf("Options:\n");
    printf("  --list                 List groups and individual tests\n");
    printf("  --group <name>         Run the source-contract group\n");
    printf("  --test <name>          Run one individual source test\n");
    printf("  --all                  Run every test and print a master summary\n");
    printf("  -h, --help             Show this help\n\n");
    printf("Groups:\n");
    printf("  source-contract        Scripted external seed-source callback contracts\n\n");
}

static void print_list(void)
{
    printf("Seed-source test groups:\n");
    printf("  source-contract\n");
    printf("\nSeed-source tests:\n");
    printf("  function-slots\n");
    printf("  counter-source\n");
    printf("  stuck-source\n");
    printf("  fail-new\n");
    printf("  recoverable-gather-failure\n");
    printf("  fatal-gather-failure\n");
    printf("  short-read\n");
}

int main(int argc, char **argv)
{
    int i;

    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        }
        if (strcmp(argv[i], "--list") == 0) {
            print_list();
            return 0;
        }
    }

    printf("SKIPPED: external seed-source contract tests require runtime external loading\n");
    return TEST_SUPPORT_EXIT_SKIPPED;
}
