#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "threat_detector.h"
#include "sorting.h"
#include "sqli_detector.h"

/* "YYYY-MM-DD HH:MM:SS" -> seconds. Months are approximated as 31 days,
   which is fine for measuring short gaps between events. */
static long long timestamp_to_seconds(const char *ts) {
    int y = 0, mo = 0, d = 0, h = 0, mi = 0, s = 0;
    if (sscanf(ts, "%d-%d-%d %d:%d:%d", &y, &mo, &d, &h, &mi, &s) != 6) return 0;
    long long days = (long long)y * 372 + mo * 31 + d;
    return days * 86400LL + h * 3600 + mi * 60 + s;
}

/* Binary Search on the IP-sorted statistics array */
int find_ip_stats(const ThreatReport *report, const char *ip) {
    int low = 0, high = report->count - 1;
    while (low <= high) {
        int mid = low + (high - low) / 2;
        int cmp = strcmp(report->items[mid].ip, ip);
        if (cmp == 0) return mid;
        if (cmp < 0) low = mid + 1;
        else         high = mid - 1;
    }
    return -1;
}

/* Logs sorted by IP => all events of one IP are neighbours,
   so one linear pass builds the per-IP statistics. */
static int build_ip_stats(const LogEntry *sorted, int count, ThreatReport *report) {
    report->items = malloc((size_t)count * sizeof(IpStats));
    if (report->items == NULL) return 0;
    report->count = 0;
    long ignored = 0;

    for (int i = 0; i < count; i++) {
        const LogEntry *e = &sorted[i];
        IpStats *current;

        if (report->count == 0 ||
            strcmp(report->items[report->count - 1].ip, e->source_ip) != 0) {
            current = &report->items[report->count++];
            memset(current, 0, sizeof(IpStats));
            strcpy(current->ip, e->source_ip);
        } else {
            current = &report->items[report->count - 1];
        }

        current->total_events++;
        if (strcmp(e->event_type, "LOGIN") == 0 && strcmp(e->status, "FAILED") == 0)
            current->failed_logins++;
        if (strcmp(e->event_type, "CONNECTION") == 0)
            current->connections++;
        if (strcmp(e->event_type, "HTTP_REQUEST") == 0 &&
            payload_has_sqli(e->payload, ALGO_KMP, &ignored))
            current->sqli_attempts++;
    }

    for (int i = 0; i < report->count; i++) {
        report->items[i].is_brute_force = report->items[i].failed_logins >= BRUTE_FORCE_THRESHOLD;
        report->items[i].is_sqli        = report->items[i].sqli_attempts >= 1;
    }
    return 1;
}

/* DDoS: sort by time, then slide a window over CONNECTION events.
   Each event enters and leaves the window once => O(n). */
static int detect_ddos(const LogDatabase *db, ThreatReport *report) {
    LogEntry *by_time = clone_entries(db->entries, db->count);
    int *conn = malloc((size_t)db->count * sizeof(int));
    if (by_time == NULL || conn == NULL || !merge_sort(by_time, db->count, SORT_BY_TIMESTAMP)) {
        free(by_time);
        free(conn);
        return 0;
    }

    int n = 0;
    for (int i = 0; i < db->count; i++)
        if (strcmp(by_time[i].event_type, "CONNECTION") == 0) conn[n++] = i;

    int left = 0, best = 0, best_left = 0, best_right = -1;
    for (int right = 0; right < n; right++) {
        while (timestamp_to_seconds(by_time[conn[right]].timestamp) -
               timestamp_to_seconds(by_time[conn[left]].timestamp) > DDOS_WINDOW_SECONDS)
            left++;                                   /* shrink window from the left */
        if (right - left + 1 > best) {
            best = right - left + 1;
            best_left = left;
            best_right = right;
        }
    }

    report->ddos_peak = best;
    report->ddos_found = best >= DDOS_THRESHOLD;
    if (report->ddos_found) {
        strcpy(report->ddos_target, by_time[conn[best_right]].dest_ip);
        strcpy(report->ddos_start,  by_time[conn[best_left]].timestamp);
        strcpy(report->ddos_end,    by_time[conn[best_right]].timestamp);
        for (int k = best_left; k <= best_right; k++) {        /* mark every participant */
            int idx = find_ip_stats(report, by_time[conn[k]].source_ip);
            if (idx >= 0) report->items[idx].is_ddos = 1;
        }
    }
    free(by_time);
    free(conn);
    return 1;
}

int analyze_threats(const LogDatabase *db, ThreatReport *report) {
    memset(report, 0, sizeof(ThreatReport));
    if (db->count == 0) {
        printf("No logs loaded. Choose option 1 first.\n");
        return 0;
    }

    LogEntry *by_ip = clone_entries(db->entries, db->count);
    if (by_ip == NULL || !merge_sort(by_ip, db->count, SORT_BY_SOURCE_IP)) {
        free(by_ip);
        printf("Error: out of memory\n");
        return 0;
    }
    int ok = build_ip_stats(by_ip, db->count, report) && detect_ddos(db, report);
    free(by_ip);
    if (!ok) {
        free_report(report);
        printf("Error: out of memory\n");
    }
    return ok;
}

void print_threat_report(const ThreatReport *report) {
    printf("\n===== Threat Analysis =====\n");

    printf("\n[1] Brute-force (>= %d failed logins from one IP)\n", BRUTE_FORCE_THRESHOLD);
    for (int i = 0; i < report->count; i++)
        if (report->items[i].is_brute_force)
            printf("    %-16s %d failed logins\n", report->items[i].ip, report->items[i].failed_logins);

    printf("\n[2] SQL injection (signature match in HTTP requests)\n");
    for (int i = 0; i < report->count; i++)
        if (report->items[i].is_sqli)
            printf("    %-16s %d malicious requests\n", report->items[i].ip, report->items[i].sqli_attempts);

    printf("\n[3] DDoS (>= %d connections within %d seconds)\n", DDOS_THRESHOLD, DDOS_WINDOW_SECONDS);
    printf("    Peak: %d connections in one window\n", report->ddos_peak);
    if (report->ddos_found) {
        printf("    ATTACK on %s from %s to %s\n", report->ddos_target,
               report->ddos_start, report->ddos_end);
        for (int i = 0; i < report->count; i++)
            if (report->items[i].is_ddos)
                printf("    %-16s %d connections\n", report->items[i].ip, report->items[i].connections);
    } else {
        printf("    No DDoS pattern detected.\n");
    }

    printf("\n===== Suspicious IP List =====\n");
    printf("%-16s %-7s %-7s %-6s %-6s %s\n", "IP", "Events", "Failed", "Conn", "SQLi", "Reasons");
    printf("--------------------------------------------------------------------\n");
    int suspicious = 0;
    for (int i = 0; i < report->count; i++) {
        const IpStats *s = &report->items[i];
        if (!s->is_brute_force && !s->is_sqli && !s->is_ddos) continue;
        suspicious++;
        printf("%-16s %-7d %-7d %-6d %-6d %s%s%s\n", s->ip, s->total_events, s->failed_logins,
               s->connections, s->sqli_attempts,
               s->is_brute_force ? "BRUTE_FORCE " : "",
               s->is_sqli ? "SQL_INJECTION " : "",
               s->is_ddos ? "DDOS" : "");
    }
    printf("\n%d suspicious IP(s) out of %d distinct IP(s).\n", suspicious, report->count);
}

void free_report(ThreatReport *report) {
    free(report->items);
    report->items = NULL;
    report->count = 0;
}