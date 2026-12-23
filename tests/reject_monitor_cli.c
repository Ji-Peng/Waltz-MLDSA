/*
 * Test-only command-line driver for tpc_test_reject_rate_exceeded().
 *
 * Reads "<level> <attempts> <rejected>" triples from stdin (unsigned
 * decimal integers) and prints "0\n" or "1\n" per line to stdout.
 */

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

#include "params.h"
#include "testing.h"

int main(void)
{
    char line[128];

    while (fgets(line, sizeof(line), stdin) != NULL) {
        char *p = line;
        char *end = NULL;
        unsigned long lv_ul;
        unsigned long long attempts_ull;
        unsigned long long rejected_ull;
        const tpc_params_t *params;
        int res;

        errno = 0;
        lv_ul = strtoul(p, &end, 10);
        if (errno != 0 || end == p) {
            fprintf(stderr, "invalid level in line: %s", line);
            return 2;
        }
        p = end;
        attempts_ull = strtoull(p, &end, 10);
        if (errno != 0 || end == p) {
            fprintf(stderr, "invalid attempts in line: %s", line);
            return 2;
        }
        p = end;
        rejected_ull = strtoull(p, &end, 10);
        if (errno != 0 || end == p) {
            fprintf(stderr, "invalid rejected in line: %s", line);
            return 2;
        }

        params = tpc_params_get((tpc_level_t)lv_ul);
        if (params == NULL) {
            fprintf(stderr, "unknown level: %lu\n", lv_ul);
            return 2;
        }

        res = tpc_test_reject_rate_exceeded(params, (uint64_t)attempts_ull,
                                            (uint64_t)rejected_ull);
        putchar(res ? '1' : '0');
        putchar('\n');
    }

    if (ferror(stdin)) {
        fprintf(stderr, "stdin read error\n");
        return 1;
    }
    return 0;
}
