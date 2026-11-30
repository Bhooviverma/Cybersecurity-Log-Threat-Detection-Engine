#ifndef SQLI_DETECTOR_H
#define SQLI_DETECTOR_H

#include "log_parser.h"

typedef enum { ALGO_NAIVE, ALGO_KMP, ALGO_RABIN_KARP } MatchAlgorithm;

/* Scan every HTTP_REQUEST payload for SQL injection signatures.
   verbose = 1 prints alerts. Returns the number of suspicious logs.
   *total_comparisons receives the work done by the matching algorithm. */
int scan_sql_injection(const LogDatabase *db, MatchAlgorithm algo,
                       int verbose, long *total_comparisons);

/* Run all three algorithms: timing, comparisons and a worst-case demo */
void compare_string_algorithms(const LogDatabase *db);

/* Returns 1 if one payload contains any SQL injection signature */
int payload_has_sqli(const char *payload, MatchAlgorithm algo, long *comparisons);

#endif