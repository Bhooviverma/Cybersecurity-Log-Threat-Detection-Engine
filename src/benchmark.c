#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "benchmark.h"
#include "sorting.h"

/* Build a bigger dataset by repeating the loaded logs, giving each a
   pseudo-random 'bytes' value so the sort has real work to do. */
static LogEntry *build_dataset(const LogEntry *source, int source_count, int size) {
    LogEntry *data = malloc((size_t)size * sizeof(LogEntry));
    if (data == NULL) return NULL;

    unsigned int seed = 12345;
    for (int i = 0; i < size; i++) {
        data[i] = source[i % source_count];
        seed = seed * 1103515245u + 12345u;          /* simple random generator */
        data[i].bytes = (int)((seed >> 16) % 100000);
    }
    return data;
}

/* Average time (ms) of one sort. Repeats small sorts so clock() can measure them.
   Includes the memcpy that resets the data, which is the same for both algorithms. */
static double time_sort(const LogEntry *original, int size, int use_merge) {
    int repetitions = 400000 / size;
    if (repetitions < 1) repetitions = 1;

    LogEntry *work = malloc((size_t)size * sizeof(LogEntry));
    if (work == NULL) return -1.0;

    clock_t start = clock();
    for (int r = 0; r < repetitions; r++) {
        memcpy(work, original, (size_t)size * sizeof(LogEntry));
        if (use_merge) merge_sort(work, size, SORT_BY_BYTES);
        else           quick_sort(work, size, SORT_BY_BYTES);
    }
    clock_t end = clock();

    if (!is_sorted(work, size, SORT_BY_BYTES)) printf("WARNING: result not sorted!\n");
    free(work);
    return ((double)(end - start) * 1000.0 / CLOCKS_PER_SEC) / repetitions;
}

void run_sort_benchmark(const LogDatabase *db) {
    if (db->count == 0) {
        printf("No logs loaded. Choose option 1 first.\n");
        return;
    }

    int sizes[] = {100, 1000, 5000, 20000};
    int number_of_sizes = (int)(sizeof(sizes) / sizeof(sizes[0]));

    printf("\n===== Sorting Benchmark (sort by bytes) =====\n");
    printf("%-10s %-18s %-18s\n", "Records", "Merge Sort (ms)", "Quick Sort (ms)");
    printf("-------------------------------------------------\n");

    for (int i = 0; i < number_of_sizes; i++) {
        LogEntry *data = build_dataset(db->entries, db->count, sizes[i]);
        if (data == NULL) { printf("Error: out of memory\n"); return; }
        printf("%-10d %-18.4f %-18.4f\n", sizes[i],
               time_sort(data, sizes[i], 1), time_sort(data, sizes[i], 0));
        free(data);
    }
}

void print_complexity_table(void) {
    printf("\n===== Time Complexity =====\n");
    printf("%-18s %-14s %-14s %-14s %s\n", "Algorithm", "Best", "Average", "Worst", "Extra space");
    printf("---------------------------------------------------------------------------\n");
    printf("%-18s %-14s %-14s %-14s %s\n", "Merge Sort",    "O(n log n)", "O(n log n)", "O(n log n)", "O(n)");
    printf("%-18s %-14s %-14s %-14s %s\n", "Quick Sort",    "O(n log n)", "O(n log n)", "O(n^2)",     "O(log n)");
    printf("%-18s %-14s %-14s %-14s %s\n", "Binary Search", "O(1)",        "O(log n)",   "O(log n)",   "O(1)");
    printf("%-18s %-14s %-14s %-14s %s\n", "Naive matching", "O(n)", "O(n*m)", "O(n*m)", "O(1)");
    printf("%-18s %-14s %-14s %-14s %s\n", "KMP", "O(n + m)", "O(n + m)", "O(n + m)", "O(m)");
    printf("%-18s %-14s %-14s %-14s %s\n", "Rabin-Karp", "O(n + m)", "O(n + m)", "O(n*m)", "O(1)");
    printf("%-18s %-14s %-14s %-14s %s\n", "Greedy select", "O(n log n)", "O(n log n)", "O(n log n)", "O(n)");
    printf("%-18s %-14s %-14s %-14s %s\n", "0/1 Knapsack DP", "O(n*W)", "O(n*W)", "O(n*W)", "O(n*W)");
    printf("%-18s %-14s %-14s %-14s %s\n", "LCS", "O(n*m)", "O(n*m)", "O(n*m)", "O(n*m)");
    printf("%-18s %-14s %-14s %-14s %s\n", "Matrix chain", "O(n^3)", "O(n^3)", "O(n^3)", "O(n^2)");
    printf("%-18s %-14s %-14s %-14s %s\n", "Optimal BST", "O(n^3)", "O(n^3)", "O(n^3)", "O(n^2)");
    printf("%-18s %-14s %-14s %-14s %s\n", "Bellman-Ford", "O(E)", "O(V*E)", "O(V*E)", "O(V)");
    printf("%-18s %-14s %-14s %-14s %s\n", "Floyd-Warshall", "O(V^3)", "O(V^3)", "O(V^3)", "O(V^2)");
    printf("%-18s %-14s %-14s %-14s %s\n", "TSP Held-Karp", "O(2^k*k^2)", "O(2^k*k^2)", "O(2^k*k^2)", "O(2^k*k)");
    printf("%-18s %-14s %-14s %-14s %s\n", "Dijkstra (heap)", "O(E log V)", "O(E log V)", "O(E log V)", "O(V + E)");
    printf("%-18s %-14s %-14s %-14s %s\n", "Dijkstra (array)", "O(V^2)", "O(V^2)", "O(V^2)", "O(V)");
    printf("%-18s %-14s %-14s %-14s %s\n", "Huffman coding", "O(n + k log k)", "O(n + k log k)", "O(n + k log k)", "O(k)");
}
