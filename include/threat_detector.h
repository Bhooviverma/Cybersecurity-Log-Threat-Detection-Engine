#ifndef THREAT_DETECTOR_H
#define THREAT_DETECTOR_H

#include "log_parser.h"

/* Tunable thresholds: change these during a live demo */
#define BRUTE_FORCE_THRESHOLD 5    /* failed logins from one IP        */
#define DDOS_THRESHOLD        8    /* connections inside one window    */
#define DDOS_WINDOW_SECONDS   5    /* length of the sliding window     */

/* Behaviour summary of one source IP */
typedef struct {
    char ip[IP_LEN];
    int  total_events;
    int  failed_logins;
    int  connections;
    int  sqli_attempts;
    int  is_brute_force;
    int  is_sqli;
    int  is_ddos;
} IpStats;

/* Everything the analysis finds (later steps and the dashboard reuse this) */
typedef struct {
    IpStats *items;               /* sorted by IP, one entry per distinct IP */
    int count;
    int ddos_found;
    int ddos_peak;                /* most connections seen inside one window */
    char ddos_target[IP_LEN];
    char ddos_start[TIMESTAMP_LEN];
    char ddos_end[TIMESTAMP_LEN];
} ThreatReport;

/* Run all detectors. Returns 1 on success, 0 if no logs or out of memory. */
int analyze_threats(const LogDatabase *db, ThreatReport *report);

/* Binary Search over report->items by IP. Returns index or -1. O(log n) */
int find_ip_stats(const ThreatReport *report, const char *ip);

void print_threat_report(const ThreatReport *report);
void free_report(ThreatReport *report);

#endif