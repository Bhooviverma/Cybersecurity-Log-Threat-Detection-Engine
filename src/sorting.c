#include <stdlib.h>
#include <string.h>
#include "sorting.h"

int compare_logs(const LogEntry *a, const LogEntry *b, SortKey key) {
    switch (key) {
        case SORT_BY_TIMESTAMP: return strcmp(a->timestamp, b->timestamp);
        case SORT_BY_SOURCE_IP: return strcmp(a->source_ip, b->source_ip);
        case SORT_BY_BYTES:     return (a->bytes > b->bytes) - (a->bytes < b->bytes);
    }
    return 0;
}

/* ---------------- Merge Sort ---------------- */

/* Merge two sorted halves [low..mid] and [mid+1..high] using temp[] */
static void merge_halves(LogEntry *a, LogEntry *temp, int low, int mid, int high, SortKey key) {
    int left = low, right = mid + 1, k = low;

    while (left <= mid && right <= high) {
        /* <= keeps equal items in original order (stable sort) */
        if (compare_logs(&a[left], &a[right], key) <= 0) temp[k++] = a[left++];
        else                                             temp[k++] = a[right++];
    }
    while (left <= mid)   temp[k++] = a[left++];
    while (right <= high) temp[k++] = a[right++];

    for (k = low; k <= high; k++) a[k] = temp[k];
}

/* Divide: split in half, sort each half, then merge them */
static void merge_sort_recursive(LogEntry *a, LogEntry *temp, int low, int high, SortKey key) {
    if (low >= high) return;
    int mid = low + (high - low) / 2;
    merge_sort_recursive(a, temp, low, mid, key);
    merge_sort_recursive(a, temp, mid + 1, high, key);
    merge_halves(a, temp, low, mid, high, key);
}

int merge_sort(LogEntry *entries, int count, SortKey key) {
    if (count <= 1) return 1;
    LogEntry *temp = malloc((size_t)count * sizeof(LogEntry));
    if (temp == NULL) return 0;
    merge_sort_recursive(entries, temp, 0, count - 1, key);
    free(temp);
    return 1;
}

/* ---------------- Quick Sort ---------------- */

static void swap_entries(LogEntry *x, LogEntry *y) {
    LogEntry tmp = *x;
    *x = *y;
    *y = tmp;
}

/* Hoare-style partition around the MIDDLE element (avoids the worst case on
   already-sorted data and handles many equal keys, like repeated IPs).
   Recurses on the smaller part only, so stack depth stays O(log n). */
static void quick_sort_recursive(LogEntry *a, int low, int high, SortKey key) {
    while (low < high) {
        LogEntry pivot = a[low + (high - low) / 2];
        int i = low, j = high;

        while (i <= j) {
            while (compare_logs(&a[i], &pivot, key) < 0) i++;
            while (compare_logs(&a[j], &pivot, key) > 0) j--;
            if (i <= j) {
                swap_entries(&a[i], &a[j]);
                i++;
                j--;
            }
        }
        if (j - low < high - i) {            /* left part is smaller */
            quick_sort_recursive(a, low, j, key);
            low = i;
        } else {                             /* right part is smaller */
            quick_sort_recursive(a, i, high, key);
            high = j;
        }
    }
}

void quick_sort(LogEntry *entries, int count, SortKey key) {
    if (count > 1) quick_sort_recursive(entries, 0, count - 1, key);
}

/* ---------------- Helpers ---------------- */

int is_sorted(const LogEntry *entries, int count, SortKey key) {
    for (int i = 1; i < count; i++) {
        if (compare_logs(&entries[i - 1], &entries[i], key) > 0) return 0;
    }
    return 1;
}

LogEntry *clone_entries(const LogEntry *source, int count) {
    if (count <= 0) return NULL;
    LogEntry *copy = malloc((size_t)count * sizeof(LogEntry));
    if (copy != NULL) memcpy(copy, source, (size_t)count * sizeof(LogEntry));
    return copy;
}