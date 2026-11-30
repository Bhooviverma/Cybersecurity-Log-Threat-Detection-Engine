#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "alerts.h"

/* ---------- Scoring and severity (change thresholds live) ---------- */

static Severity classify_severity(int score) {
    if (score >= 80) return SEV_CRITICAL;
    if (score >= 50) return SEV_HIGH;
    if (score >= 25) return SEV_MEDIUM;
    return SEV_LOW;
}

const char *severity_name(Severity severity) {
    static const char *names[] = { "LOW", "MEDIUM", "HIGH", "CRITICAL" };
    return names[severity];
}

static int cap_score(int score) {
    return score > 100 ? 100 : score;
}

static void add_alert(AlertList *list, const char *ip, const char *type,
                      int score, int cost, const char *action) {
    Alert *a = &list->items[list->count];
    a->id = list->count + 1;
    snprintf(a->ip, sizeof(a->ip), "%s", ip);
    snprintf(a->type, sizeof(a->type), "%s", type);
    a->score = cap_score(score);
    a->severity = classify_severity(a->score);
    a->cost_minutes = cost;
    snprintf(a->action, sizeof(a->action), "%s", action);
    list->count++;
}

int generate_alerts(const ThreatReport *report, AlertList *list) {
    list->count = 0;
    list->items = malloc((size_t)(report->count * 3 + 1) * sizeof(Alert));
    if (list->items == NULL) return 0;

    for (int i = 0; i < report->count; i++) {
        const IpStats *s = &report->items[i];

        if (s->is_sqli)
            add_alert(list, s->ip, "SQL_INJECTION", 45 + 12 * s->sqli_attempts, 25,
                      "Block IP at WAF, use parameterised queries, review DB logs");
        if (s->is_brute_force)
            add_alert(list, s->ip, "BRUTE_FORCE", 30 + 6 * s->failed_logins, 10,
                      "Lock targeted accounts, block IP, enforce MFA");
        if (s->is_ddos)
            add_alert(list, s->ip, "DDOS", 20 + 8 * s->connections, 15,
                      "Rate-limit or blackhole IP, enable SYN cookies");
    }
    return 1;
}

/* ---------- Merge Sort for alerts (comparator decides the Greedy rule) ---------- */

/* Returns <0 if a must come BEFORE b */
typedef int (*AlertCompare)(const Alert *a, const Alert *b);

static int by_score_desc(const Alert *a, const Alert *b) {
    return b->score - a->score;
}

/* score/cost compared by cross-multiplication (no floating point needed):
   a.score/a.cost > b.score/b.cost  <=>  a.score*b.cost > b.score*a.cost */
static int by_ratio_desc(const Alert *a, const Alert *b) {
    return b->score * a->cost_minutes - a->score * b->cost_minutes;
}

static void merge_alert_halves(Alert *a, Alert *temp, int low, int mid, int high,
                               AlertCompare before) {
    int left = low, right = mid + 1, k = low;
    while (left <= mid && right <= high) {
        if (before(&a[left], &a[right]) <= 0) temp[k++] = a[left++];   /* stable */
        else                                  temp[k++] = a[right++];
    }
    while (left <= mid)   temp[k++] = a[left++];
    while (right <= high) temp[k++] = a[right++];
    for (k = low; k <= high; k++) a[k] = temp[k];
}

static void merge_sort_alerts(Alert *a, Alert *temp, int low, int high, AlertCompare before) {
    if (low >= high) return;
    int mid = low + (high - low) / 2;
    merge_sort_alerts(a, temp, low, mid, before);
    merge_sort_alerts(a, temp, mid + 1, high, before);
    merge_alert_halves(a, temp, low, mid, high, before);
}

static int sort_alerts(Alert *items, int count, AlertCompare before) {
    if (count <= 1) return 1;
    Alert *temp = malloc((size_t)count * sizeof(Alert));
    if (temp == NULL) return 0;
    merge_sort_alerts(items, temp, 0, count - 1, before);
    free(temp);
    return 1;
}

/* ---------- Greedy strategies ---------- */

int prioritize_alerts(AlertList *list) {
    return sort_alerts(list->items, list->count, by_score_desc);
}

void greedy_select(const AlertList *list, int budget_minutes) {
    Alert *ordered = malloc((size_t)(list->count + 1) * sizeof(Alert));
    if (ordered == NULL) { printf("Error: out of memory\n"); return; }
    memcpy(ordered, list->items, (size_t)list->count * sizeof(Alert));

    if (!sort_alerts(ordered, list->count, by_ratio_desc)) {
        printf("Error: out of memory\n");
        free(ordered);
        return;
    }

    printf("\n===== Greedy selection (budget: %d minutes) =====\n", budget_minutes);
    printf("%-14s %-16s %-6s %-6s %-9s %s\n", "Type", "IP", "Score", "Mins", "Score/min", "Decision");
    printf("-----------------------------------------------------------------------\n");

    int remaining = budget_minutes, total_score = 0, used = 0;
    for (int i = 0; i < list->count; i++) {
        const Alert *a = &ordered[i];
        int fits = a->cost_minutes <= remaining;
        if (fits) {
            remaining -= a->cost_minutes;
            used += a->cost_minutes;
            total_score += a->score;
        }
        printf("%-14s %-16s %-6d %-6d %-9.2f %s\n", a->type, a->ip, a->score,
               a->cost_minutes, (double)a->score / a->cost_minutes,
               fits ? "HANDLE" : "skipped (no time)");
    }
    printf("\nRisk handled: %d  |  Time used: %d of %d minutes\n", total_score, used, budget_minutes);
    printf("Greedy is fast but not always optimal for 0/1 choices (Step 6 adds the exact DP answer: menu option 12).\n");
    free(ordered);
}

/* ---------- Silent greedy helpers (used by the DP comparison and the GUI) ---------- */

int greedy_value(const AlertList *list, int budget_minutes, int *minutes_used,
                 unsigned char *chosen) {
    int n = list->count, remaining = budget_minutes, total = 0, used = 0;
    if (chosen != NULL && n > 0) memset(chosen, 0, (size_t)n);
    if (minutes_used != NULL) *minutes_used = 0;
    if (n == 0) return 0;

    Alert *ordered = malloc((size_t)n * sizeof(Alert));
    if (ordered == NULL) return -1;
    memcpy(ordered, list->items, (size_t)n * sizeof(Alert));
    if (!sort_alerts(ordered, n, by_ratio_desc)) { free(ordered); return -1; }

    for (int i = 0; i < n; i++) {
        if (ordered[i].cost_minutes > remaining) continue;
        remaining -= ordered[i].cost_minutes;
        used += ordered[i].cost_minutes;
        total += ordered[i].score;
        if (chosen != NULL)
            for (int j = 0; j < n; j++)
                if (list->items[j].id == ordered[i].id) { chosen[j] = 1; break; }
    }
    if (minutes_used != NULL) *minutes_used = used;
    free(ordered);
    return total;
}

double fractional_bound(const AlertList *list, int budget_minutes) {
    int n = list->count;
    if (n == 0) return 0.0;
    Alert *ordered = malloc((size_t)n * sizeof(Alert));
    if (ordered == NULL) return -1.0;
    memcpy(ordered, list->items, (size_t)n * sizeof(Alert));
    if (!sort_alerts(ordered, n, by_ratio_desc)) { free(ordered); return -1.0; }

    double total = 0.0;
    int remaining = budget_minutes;
    for (int i = 0; i < n && remaining > 0; i++) {
        if (ordered[i].cost_minutes <= remaining) {
            total += ordered[i].score;
            remaining -= ordered[i].cost_minutes;
        } else {
            total += (double)ordered[i].score * remaining / ordered[i].cost_minutes;
            remaining = 0;
        }
    }
    free(ordered);
    return total;
}

/* ---------- Display ---------- */

void print_alerts(const AlertList *list) {
    if (list->count == 0) {
        printf("\nNo alerts: no threats detected.\n");
        return;
    }
    printf("\n===== Security Alerts (highest priority first) =====\n");
    printf("%-5s %-9s %-6s %-16s %-14s %-5s %s\n",
           "Rank", "Severity", "Score", "IP", "Type", "Mins", "Recommended action");
    printf("----------------------------------------------------------------------------------------------\n");
    for (int i = 0; i < list->count; i++) {
        const Alert *a = &list->items[i];
        printf("%-5d %-9s %-6d %-16s %-14s %-5d %s\n", i + 1, severity_name(a->severity),
               a->score, a->ip, a->type, a->cost_minutes, a->action);
    }
}

void free_alerts(AlertList *list) {
    free(list->items);
    list->items = NULL;
    list->count = 0;
}