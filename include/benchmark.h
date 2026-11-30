#ifndef BENCHMARK_H
#define BENCHMARK_H

#include "log_parser.h"

/* Time Merge Sort vs Quick Sort on growing dataset sizes (sorted by bytes) */
void run_sort_benchmark(const LogDatabase *db);

/* Print the theoretical complexity of the algorithms implemented so far */
void print_complexity_table(void);

#endif