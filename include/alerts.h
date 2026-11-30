#ifndef ALERTS_H
#define ALERTS_H

#include "log_parser.h"
#include "threat_detector.h"

typedef enum { SEV_LOW, SEV_MEDIUM, SEV_HIGH, SEV_CRITICAL } Severity;

typedef struct {
    int      id;
    char     ip[IP_LEN];
    char     type[20];        /* BRUTE_FORCE, SQL_INJECTION, DDOS */
    int      score;           /* 0-100 risk score                 */
    Severity severity;        /* derived from score               */
    int      cost_minutes;    /* analyst time needed to respond   */
    char     action[96];      /* recommended response             */
} Alert;

typedef struct {
    Alert *items;
    int    count;
} AlertList;

/* Build one alert per detected threat (an IP can raise several) */
int generate_alerts(const ThreatReport *report, AlertList *list);

/* Greedy #1: order alerts by score, highest first (Merge Sort). O(n log n) */
int prioritize_alerts(AlertList *list);

/* Greedy #2: with a time budget, take alerts in order of score/minute
   while they fit. O(n log n). Prints what was selected. */
void greedy_select(const AlertList *list, int budget_minutes);

/* Same rule as greedy_select but silent. Returns the total score handled (-1 on
   out-of-memory), *minutes_used the time spent, and chosen[i] = 1 for every
   list->items[i] taken (chosen may be NULL, otherwise it needs list->count bytes). */
int greedy_value(const AlertList *list, int budget_minutes, int *minutes_used,
                 unsigned char *chosen);

/* Fractional-knapsack upper bound: the best any selection could do if alerts could
   be handled partially. Greedy 0/1  <=  optimal 0/1  <=  this bound. */
double fractional_bound(const AlertList *list, int budget_minutes);

const char *severity_name(Severity severity);
void print_alerts(const AlertList *list);
void free_alerts(AlertList *list);

#endif