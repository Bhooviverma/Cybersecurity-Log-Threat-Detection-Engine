#include <stdio.h>
#include <string.h>
#include <time.h>
#include "sqli_detector.h"
#include "string_match.h"

/* Lowercase attack signatures (payloads are lowercased before matching) */
static const char *SIGNATURES[] = {
    "' or '1'='1", "' or 1=1", "union select", "drop table",
    "--", "xp_cmdshell", "sleep("
};
#define SIGNATURE_COUNT ((int)(sizeof(SIGNATURES) / sizeof(SIGNATURES[0])))

typedef int (*SearchFunction)(const char *, const char *, long *);

static SearchFunction pick_function(MatchAlgorithm algo) {
    if (algo == ALGO_NAIVE) return naive_search;
    if (algo == ALGO_KMP)   return kmp_search;
    return rabin_karp_search;
}

int payload_has_sqli(const char *payload, MatchAlgorithm algo, long *comparisons) {
    char lowered[PAYLOAD_LEN];
    SearchFunction search = pick_function(algo);
    to_lowercase(payload, lowered, PAYLOAD_LEN);

    for (int s = 0; s < SIGNATURE_COUNT; s++) {
        if (search(lowered, SIGNATURES[s], comparisons) >= 0) return 1;
    }
    return 0;
}

static const char *algorithm_name(MatchAlgorithm algo) {
    if (algo == ALGO_NAIVE) return "Naive";
    if (algo == ALGO_KMP)   return "KMP";
    return "Rabin-Karp";
}

int scan_sql_injection(const LogDatabase *db, MatchAlgorithm algo,
                       int verbose, long *total_comparisons) {
    SearchFunction search = pick_function(algo);
    char lowered[PAYLOAD_LEN];
    int flagged = 0;
    *total_comparisons = 0;

    for (int i = 0; i < db->count; i++) {
        const LogEntry *e = &db->entries[i];
        if (strcmp(e->event_type, "HTTP_REQUEST") != 0) continue;

        to_lowercase(e->payload, lowered, PAYLOAD_LEN);

        for (int s = 0; s < SIGNATURE_COUNT; s++) {
            if (search(lowered, SIGNATURES[s], total_comparisons) >= 0) {
                flagged++;
                if (verbose) {
                    printf("[ALERT] Log #%d  %s -> %s  matched \"%s\"\n        payload: %s\n",
                           i + 1, e->source_ip, e->dest_ip, SIGNATURES[s], e->payload);
                }
                break;   /* one signature is enough to flag this log */
            }
        }
    }
    return flagged;
}

/* Time repeated scans (one scan is too fast for clock() to measure) */
static double time_scan(const LogDatabase *db, MatchAlgorithm algo, int repetitions) {
    long ignored;
    clock_t start = clock();
    for (int r = 0; r < repetitions; r++) scan_sql_injection(db, algo, 0, &ignored);
    return ((double)(clock() - start) * 1000.0 / CLOCKS_PER_SEC) / repetitions;
}

void compare_string_algorithms(const LogDatabase *db) {
    if (db->count == 0) {
        printf("No logs loaded. Choose option 1 first.\n");
        return;
    }

    MatchAlgorithm algos[] = { ALGO_NAIVE, ALGO_KMP, ALGO_RABIN_KARP };
    int repetitions = 400000 / db->count;
    if (repetitions < 1) repetitions = 1;

    printf("\n===== String Matching on your logs =====\n");
    printf("%-12s %-10s %-14s %s\n", "Algorithm", "Flagged", "Comparisons", "Time per scan (ms)");
    printf("--------------------------------------------------------------\n");
    for (int a = 0; a < 3; a++) {
        long comparisons;
        int flagged = scan_sql_injection(db, algos[a], 0, &comparisons);
        printf("%-12s %-10d %-14ld %.5f\n", algorithm_name(algos[a]), flagged,
               comparisons, time_scan(db, algos[a], repetitions));
    }

    /* Worst case for Naive: text = aaaa...a, pattern = aaaaaaaaab */
    static char text[20001];
    memset(text, 'a', 20000);
    text[20000] = '\0';
    const char *pattern = "aaaaaaaaab";

    printf("\n===== Worst-case demo (20000 x 'a', pattern \"%s\") =====\n", pattern);
    printf("%-12s %s\n", "Algorithm", "Comparisons");
    printf("-------------------------\n");
    for (int a = 0; a < 3; a++) {
        long comparisons = 0;
        pick_function(algos[a])(text, pattern, &comparisons);
        printf("%-12s %ld\n", algorithm_name(algos[a]), comparisons);
    }
    printf("\nNaive is O(n*m); KMP and Rabin-Karp stay near O(n).\n");
}