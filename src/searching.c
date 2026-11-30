#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "searching.h"
#include "sorting.h"

int binary_search_first(const LogEntry *sorted, int count, const char *ip, int *steps) {
    int low = 0, high = count - 1, found = -1;
    *steps = 0;

    while (low <= high) {
        int mid = low + (high - low) / 2;
        int cmp = strcmp(sorted[mid].source_ip, ip);
        (*steps)++;

        if (cmp == 0) {
            found = mid;        /* remember it, but keep looking LEFT */
            high = mid - 1;     /* so we land on the first occurrence */
        } else if (cmp < 0) {
            low = mid + 1;
        } else {
            high = mid - 1;
        }
    }
    return found;
}

void search_ip_report(const LogDatabase *db, const char *ip) {
    if (db->count == 0) {
        printf("No logs loaded. Choose option 1 first.\n");
        return;
    }

    LogEntry *sorted = clone_entries(db->entries, db->count);
    if (sorted == NULL || !merge_sort(sorted, db->count, SORT_BY_SOURCE_IP)) {
        printf("Error: out of memory\n");
        free(sorted);
        return;
    }

    int steps = 0;
    int first = binary_search_first(sorted, db->count, ip, &steps);

    if (first == -1) {
        printf("IP %s not found (binary search used %d steps).\n", ip, steps);
    } else {
        int matches = 0;
        printf("\nLogs from %s:\n", ip);
        for (int i = first; i < db->count && strcmp(sorted[i].source_ip, ip) == 0; i++) {
            printf("  %s  %-12s %-8s %s\n", sorted[i].timestamp, sorted[i].event_type,
                   sorted[i].status, sorted[i].payload);
            matches++;
        }
        printf("Found %d log(s). Binary search: %d steps (linear search would need up to %d).\n",
               matches, steps, db->count);
    }
    free(sorted);
}