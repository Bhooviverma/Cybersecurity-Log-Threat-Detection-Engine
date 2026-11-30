#ifndef SEARCHING_H
#define SEARCHING_H

#include "log_parser.h"

/* Binary Search on logs sorted by source_ip: O(log n).
   Returns index of the FIRST log with that IP, or -1 if absent.
   *steps receives the number of comparisons made. */
int binary_search_first(const LogEntry *sorted, int count, const char *ip, int *steps);

/* Demo helper: sorts a copy by IP (Merge Sort), binary-searches it,
   and prints every log from that IP. */
void search_ip_report(const LogDatabase *db, const char *ip);

#endif