#ifndef SORTING_H
#define SORTING_H

#include "log_parser.h"

/* Which field the logs are sorted by */
typedef enum {
    SORT_BY_TIMESTAMP,   /* ISO timestamps sort correctly as text */
    SORT_BY_SOURCE_IP,   /* text order: groups identical IPs together */
    SORT_BY_BYTES        /* numeric order */
} SortKey;

/* Returns <0, 0, >0 like strcmp, based on the chosen key */
int compare_logs(const LogEntry *a, const LogEntry *b, SortKey key);

/* Merge Sort: O(n log n) always, stable, needs O(n) extra memory.
   Returns 1 on success, 0 if memory allocation fails. */
int merge_sort(LogEntry *entries, int count, SortKey key);

/* Quick Sort: O(n log n) average, O(n^2) worst case, in-place. */
void quick_sort(LogEntry *entries, int count, SortKey key);

/* Returns 1 if the array is in order for the given key */
int is_sorted(const LogEntry *entries, int count, SortKey key);

/* Make a copy so the original log order is never disturbed (caller frees) */
LogEntry *clone_entries(const LogEntry *source, int count);

#endif