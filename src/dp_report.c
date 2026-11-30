#define __USE_MINGW_ANSI_STDIO 1   /* makes %lld work with older MinGW */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "dp.h"
#include "dp_report.h"
#include "threat_detector.h"
#include "alerts.h"

/* ---------- small helpers ---------- */

static int ask_number(const char *prompt) {
    char buffer[128];
    printf("%s", prompt);
    if (fgets(buffer, sizeof(buffer), stdin) == NULL) return 0;
    return atoi(buffer);
}

static void ask_text(const char *prompt, char *dest, size_t size) {
    printf("%s", prompt);
    if (fgets(dest, (int)size, stdin) == NULL) dest[0] = '\0';
    dest[strcspn(dest, "\r\n")] = '\0';
}

static double elapsed_ms(clock_t start) {
    return (double)(clock() - start) * 1000.0 / CLOCKS_PER_SEC;
}

/* Detect threats, turn them into alerts, sort by score. Returns 1 on success. */
static int load_alerts(const LogDatabase *db, AlertList *alerts) {
    ThreatReport report;
    if (!analyze_threats(db, &report)) return 0;
    int ok = generate_alerts(&report, alerts) && prioritize_alerts(alerts);
    free_report(&report);
    if (!ok) free_alerts(alerts);
    return ok;
}

/* ---------- 1. 0/1 knapsack vs greedy ---------- */

static void report_knapsack(const LogDatabase *db) {
    AlertList alerts;
    if (!load_alerts(db, &alerts)) return;
    if (alerts.count == 0) { printf("\nNo alerts to schedule.\n"); free_alerts(&alerts); return; }

    int budget = ask_number("Analyst time budget in minutes (e.g. 40): ");
    if (budget <= 0 || budget > DP_MAX_BUDGET) {
        printf("Enter a budget between 1 and %d.\n", DP_MAX_BUDGET);
        free_alerts(&alerts);
        return;
    }

    unsigned char *greedy_pick = calloc((size_t)alerts.count, 1);
    KnapsackResult dp;
    int greedy_used = 0;
    clock_t t0 = clock();
    int greedy_score = greedy_pick ? greedy_value(&alerts, budget, &greedy_used, greedy_pick) : -1;
    double greedy_ms = elapsed_ms(t0);
    t0 = clock();
    int ok = knapsack_dp(&alerts, budget, &dp);
    double dp_ms = elapsed_ms(t0);
    if (!ok || greedy_score < 0) {
        printf("Error: out of memory\n");
        free(greedy_pick); free_alerts(&alerts);
        return;
    }

    printf("\n===== 0/1 Knapsack (Dynamic Programming), budget %d minutes =====\n", budget);
    printf("%-14s %-16s %-6s %-6s %-8s %s\n", "Type", "IP", "Score", "Mins", "Greedy", "Optimal (DP)");
    printf("-------------------------------------------------------------------\n");
    for (int i = 0; i < alerts.count; i++) {
        const Alert *a = &alerts.items[i];
        printf("%-14s %-16s %-6d %-6d %-8s %s\n", a->type, a->ip, a->score, a->cost_minutes,
               greedy_pick[i] ? "HANDLE" : "-", dp.chosen[i] ? "HANDLE" : "-");
    }
    printf("\nGreedy (score per minute): risk %d, %d min used   (%.4f ms)\n", greedy_score, greedy_used, greedy_ms);
    printf("DP (exact optimum)       : risk %d, %d min used   (%.4f ms, %ld table cells)\n",
           dp.total_score, dp.total_cost, dp_ms, dp.cells);
    printf("Fractional upper bound   : %.1f\n", fractional_bound(&alerts, budget));
    if (dp.total_score > greedy_score)
        printf("=> Greedy missed %d risk points. DP found a better combination.\n", dp.total_score - greedy_score);
    else
        printf("=> Greedy happened to be optimal on this input.\n");

    free(greedy_pick);
    free_knapsack(&dp);
    free_alerts(&alerts);
}

/* ---------- 2. Greedy vs DP over many budgets + counter-example ---------- */

static void compare_row(const AlertList *alerts, int budget) {
    int used = 0;
    int greedy = greedy_value(alerts, budget, &used, NULL);
    KnapsackResult dp;
    clock_t t0 = clock();
    int ok = knapsack_dp(alerts, budget, &dp);
    double ms = elapsed_ms(t0);
    if (!ok || greedy < 0) return;
    printf("%-8d %-14.1f %-8d %-8d %-8d %.4f\n", budget, fractional_bound(alerts, budget),
           greedy, dp.total_score, dp.total_score - greedy, ms);
    free_knapsack(&dp);
}

static void report_compare(const LogDatabase *db) {
    AlertList alerts;
    if (!load_alerts(db, &alerts)) return;

    printf("\n===== Greedy vs Dynamic Programming across budgets =====\n");
    printf("%-8s %-14s %-8s %-8s %-8s %s\n", "Budget", "Fractional", "Greedy", "DP", "Gap", "DP time (ms)");
    printf("-----------------------------------------------------------------\n");
    int budgets[] = { 10, 15, 20, 25, 30, 40, 50, 60, 80, 100 };
    for (int i = 0; i < (int)(sizeof(budgets) / sizeof(budgets[0])); i++)
        compare_row(&alerts, budgets[i]);
    printf("Gap = DP - Greedy. Fractional is an upper bound (alerts split into parts).\n");
    free_alerts(&alerts);

    /* the textbook case where the greedy rule fails */
    Alert demo_items[3];
    int scores[3] = { 60, 100, 120 }, costs[3] = { 10, 20, 30 };
    memset(demo_items, 0, sizeof(demo_items));
    for (int i = 0; i < 3; i++) {
        demo_items[i].id = i + 1;
        demo_items[i].score = scores[i];
        demo_items[i].cost_minutes = costs[i];
        snprintf(demo_items[i].type, sizeof(demo_items[i].type), "DEMO");
        snprintf(demo_items[i].ip, sizeof(demo_items[i].ip), "demo-%d", i + 1);
    }
    AlertList demo = { demo_items, 3 };
    printf("\nCounter-example where greedy fails (scores 60/100/120, minutes 10/20/30):\n");
    printf("%-8s %-14s %-8s %-8s %-8s %s\n", "Budget", "Fractional", "Greedy", "DP", "Gap", "DP time (ms)");
    compare_row(&demo, 50);
    printf("Greedy takes the two best ratios (6.0 and 5.0) and wastes 20 minutes;\n"
           "DP sees that alerts 2 + 3 fill the budget exactly.\n");
}

/* ---------- 3. LCS attack chains ---------- */

static void report_lcs(const LogDatabase *db) {
    ChainMatch *matches = NULL;
    int n = match_attack_chains(db, &matches);
    if (n == 0) { printf("No logs loaded or out of memory.\n"); return; }

    printf("\n===== Attack-chain matching (Longest Common Subsequence) =====\n");
    printf("Tokens: F failed login, L successful login, Q SQL-injection request, H normal HTTP, C connection\n");
    printf("Playbooks:");
    for (int p = 0; p < DP_PLAYBOOK_COUNT; p++)
        printf("  %s = %s;", DP_PLAYBOOKS[p].name, DP_PLAYBOOKS[p].pattern);
    printf("\n\n%-16s %-22s %-20s %-5s %-5s %s\n", "Source IP", "Event sequence", "Best playbook", "LCS", "Sim", "Verdict");
    printf("--------------------------------------------------------------------------------------\n");
    for (int i = 0; i < n; i++) {
        char shown[24];
        snprintf(shown, sizeof(shown), "%.19s%s", matches[i].tokens, strlen(matches[i].tokens) > 19 ? "..." : "");
        char sim[8];
        snprintf(sim, sizeof(sim), "%d%%", matches[i].similarity);
        printf("%-16s %-22s %-20s %-5d %-5s %s\n", matches[i].ip, shown,
               DP_PLAYBOOKS[matches[i].playbook].name, matches[i].lcs, sim,
               matches[i].similarity >= 60 ? "FOLLOWS CHAIN" : "-");
    }
    printf("\nSimilarity = LCS length / playbook length. The subsequence need not be contiguous,\n"
           "so noise between attack steps does not hide the pattern.\n");
    free(matches);
}

/* ---------- 4. Matrix chain ---------- */

static void print_chain(const char *title, const int *dims, int n, const char **names) {
    char paren[128];
    long long naive;
    long long best = matrix_chain_order(dims, n, paren, sizeof(paren), &naive);
    printf("\n%s\n", title);
    for (int i = 0; i < n; i++)
        printf("  A%d : %d x %d  (%s)\n", i + 1, dims[i], dims[i + 1], names ? names[i] : "");
    printf("  Optimal order : %s  = %lld multiplications\n", paren, best);
    printf("  Left to right : %lld multiplications", naive);
    if (naive > best) printf("   (optimal is %.2fx cheaper)", (double)naive / (double)best);
    printf("\n");
}

static void report_matrix_chain(const LogDatabase *db) {
    printf("\n===== Correlation join order (Matrix-chain multiplication) =====\n");
    printf("Each relation is a 0/1 matrix; multiplying them links source IP -> status.\n");

    int dims[5] = { count_distinct_field(db, 0), count_distinct_field(db, 1), count_distinct_field(db, 2),
                    count_distinct_field(db, 3), count_distinct_field(db, 4) };
    const char *names[4] = { "source IP -> dest IP", "dest IP -> port", "port -> event type", "event type -> status" };
    print_chain("Your dataset:", dims, 4, names);

    int big[5] = { 40, 20, 30, 10, 30 };
    const char *scaled[4] = { "src -> dst", "dst -> port", "port -> event", "event -> status" };
    print_chain("Large enterprise log (40 sources, 20 targets, 30 ports, 10 event types, 30 statuses):", big, 4, scaled);
    printf("\nOn small data the order barely matters; on large data it can halve the work.\n");
}

/* ---------- 5. Optimal BST ---------- */

static void report_obst(const LogDatabase *db) {
    ThreatReport report;
    if (!analyze_threats(db, &report)) return;
    int n = report.count > DP_MAX_OBST ? DP_MAX_OBST : report.count;
    int *freq = malloc((size_t)n * sizeof(int));
    if (freq == NULL) { free_report(&report); return; }
    for (int i = 0; i < n; i++) freq[i] = report.items[i].total_events;

    ObstResult r;
    if (optimal_bst(freq, n, &r)) {
        printf("\n===== Optimal IP lookup tree (Optimal BST) =====\n");
        printf("%d distinct IPs, %lld events in total (frequency = events per IP)\n\n", n, r.total_freq);
        printf("%-22s %-16s %s\n", "Tree shape", "Weighted cost", "Avg comparisons per event");
        printf("--------------------------------------------------------------\n");
        printf("%-22s %-16lld %.3f\n", "Optimal BST (DP)", r.optimal_cost, (double)r.optimal_cost / (double)r.total_freq);
        printf("%-22s %-16lld %.3f\n", "Balanced BST", r.balanced_cost, (double)r.balanced_cost / (double)r.total_freq);
        printf("%-22s %-16lld %.3f\n", "Sorted list", r.sequential_cost, (double)r.sequential_cost / (double)r.total_freq);
        printf("\nOptimal root: %s (%d events). Busy IPs sit near the top of the tree.\n",
               report.items[r.root].ip, freq[r.root]);
    }
    free(freq);
    free_report(&report);
}

/* ---------- 6. Bellman-Ford and Floyd-Warshall ---------- */

static void print_path(const HostGraph *g, const int *prev, int target) {
    if (prev[target] >= 0) {
        print_path(g, prev, prev[target]);
        printf(" -> ");
    }
    printf("%s", g->ip[target]);
}

static void report_graph(const LogDatabase *db) {
    static HostGraph g;
    static DistMatrix fw;
    build_host_graph(db, &g);
    if (g.n == 0) { printf("No logs loaded.\n"); return; }

    int edges = 0;
    for (int i = 0; i < g.n; i++)
        for (int j = 0; j < g.n; j++) if (g.w[i][j] != DP_INF) edges++;
    printf("\n===== Attack paths (Bellman-Ford and Floyd-Warshall) =====\n");
    printf("%d hosts, %d edges%s. Edge effort: SUCCESS 1, FAILED 3, BLOCKED 5 (lowest seen on that hop).\n",
           g.n, edges, g.truncated ? " (graph truncated: more IPs than DP_MAX_NODES)" : "");

    char text[64];
    ask_text("Start IP for Bellman-Ford (Enter = first host with outgoing edges): ", text, sizeof(text));
    int src = text[0] ? graph_find(&g, text) : -1;
    if (text[0] && src < 0) { printf("IP %s is not in the graph.\n", text); return; }
    if (src < 0)
        for (int i = 0; i < g.n && src < 0; i++)
            for (int j = 0; j < g.n; j++) if (g.w[i][j] != DP_INF) { src = i; break; }
    if (src < 0) { printf("The graph has no edges.\n"); return; }

    int dist[DP_MAX_NODES], prev[DP_MAX_NODES];
    long relax = 0, ops = 0;
    int ok = bellman_ford(&g, src, dist, prev, &relax);
    floyd_warshall(&g, &fw, &ops);

    printf("\nBellman-Ford from %s (%ld relaxations tried, negative cycle: %s)\n",
           g.ip[src], relax, ok ? "none" : "YES");
    printf("%-16s %-8s %s\n", "Host", "Effort", "Cheapest path");
    printf("---------------------------------------------------------------\n");
    int agree = 1;
    for (int i = 0; i < g.n; i++) {
        if (i == src) continue;
        if (dist[i] != fw.d[src][i]) agree = 0;
        if (dist[i] == DP_INF) continue;
        printf("%-16s %-8d ", g.ip[i], dist[i]);
        print_path(&g, prev, i);
        printf("\n");
    }

    int reachable = 0;
    for (int i = 0; i < g.n; i++)
        for (int j = 0; j < g.n; j++) if (i != j && fw.d[i][j] != DP_INF) reachable++;
    printf("\nFloyd-Warshall: %d reachable host pairs out of %d (%ld inner steps).\n",
           reachable, g.n * (g.n - 1), ops);
    printf("Both algorithms agree on the row for %s: %s\n", g.ip[src], agree ? "YES" : "NO");
    printf("Bellman-Ford = one source, O(V*E), tolerates negative edges. Floyd-Warshall = every pair, O(V^3).\n");
}

/* ---------- 7. TSP ---------- */

static void print_tour(const char *name, const TspResult *t, const Alert *a) {
    printf("%-18s cost %-4d  states %-8lld ", name, t->cost, t->states);
    for (int i = 0; i < t->count; i++) printf("%s%s", i ? " > " : "", a[t->order[i]].ip);
    printf("\n");
}

static void report_tsp(const LogDatabase *db) {
    AlertList alerts;
    if (!load_alerts(db, &alerts)) return;
    if (alerts.count < 2) { printf("\nNeed at least 2 alerts for a tour.\n"); free_alerts(&alerts); return; }

    int k = alerts.count > DP_MAX_TSP ? DP_MAX_TSP : alerts.count;
    int cost[DP_MAX_TSP * DP_MAX_TSP];
    alert_cost_matrix(alerts.items, k, cost);

    printf("\n===== Analyst investigation tour (Travelling Salesperson, Held-Karp) =====\n");
    printf("Visit the top %d alerts once each and come back, minimising context-switch time\n", k);
    printf("(same IP 1 min, same alert type 3 min, different 6 min).\n\n");

    TspResult hk, nn, bf;
    clock_t t0 = clock();
    tsp_held_karp(cost, k, &hk);
    double hk_ms = elapsed_ms(t0);
    tsp_nearest_neighbour(cost, k, &nn);
    print_tour("Held-Karp (exact)", &hk, alerts.items);
    print_tour("Nearest neighbour", &nn, alerts.items);
    if (k <= 9) {
        tsp_brute_force(cost, k, &bf);
        print_tour("Brute force", &bf, alerts.items);
        printf("\nHeld-Karp matches brute force: %s\n", hk.cost == bf.cost ? "YES" : "NO");
    }
    printf("Held-Karp time: %.4f ms. States grow as 2^k * k, versus (k-1)! tours for brute force.\n", hk_ms);
    if (nn.cost > hk.cost)
        printf("The nearest-neighbour heuristic wasted %d minutes on this input.\n", nn.cost - hk.cost);
    free_alerts(&alerts);
}

/* ---------- menu ---------- */

void dp_menu(const LogDatabase *db) {
    if (db->count == 0) {
        printf("No logs loaded. Choose option 1 first.\n");
        return;
    }
    printf("\n------ Step 6: Dynamic Programming ------\n");
    printf("1. Optimal alert selection (0/1 Knapsack) vs Greedy\n");
    printf("2. Greedy vs DP across budgets + counter-example\n");
    printf("3. Attack-chain matching (Longest Common Subsequence)\n");
    printf("4. Correlation join order (Matrix-chain multiplication)\n");
    printf("5. Optimal IP lookup tree (Optimal BST)\n");
    printf("6. Attack paths (Bellman-Ford and Floyd-Warshall)\n");
    printf("7. Analyst tour (Travelling Salesperson, Held-Karp)\n");
    printf("0. Back\n");
    switch (ask_number("Enter choice: ")) {
    case 1: report_knapsack(db); break;
    case 2: report_compare(db); break;
    case 3: report_lcs(db); break;
    case 4: report_matrix_chain(db); break;
    case 5: report_obst(db); break;
    case 6: report_graph(db); break;
    case 7: report_tsp(db); break;
    case 0: break;
    default: printf("Invalid choice.\n");
    }
}
