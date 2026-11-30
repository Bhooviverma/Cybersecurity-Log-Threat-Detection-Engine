#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "dijkstra.h"
#include "dijkstra_report.h"
#include "dp.h"
#include "threat_detector.h"

static double elapsed_ms(clock_t start) {
    return (double)(clock() - start) * 1000.0 / CLOCKS_PER_SEC;
}

static int edge_count(const HostGraph *g) {
    int edges = 0;
    for (int i = 0; i < g->n; i++)
        for (int j = 0; j < g->n; j++) if (g->w[i][j] != DP_INF) edges++;
    return edges;
}

/* ---------- part 1: shortest attack paths from one host ---------- */

static void paths_from(const HostGraph *g, int src) {
    int dh[DP_MAX_NODES], ph[DP_MAX_NODES], da[DP_MAX_NODES], pa[DP_MAX_NODES], db_[DP_MAX_NODES], pb[DP_MAX_NODES];
    DijkstraStats sh, sa;
    long bf_relax = 0;

    if (!dijkstra_heap(g, src, dh, ph, &sh) || !dijkstra_array(g, src, da, pa, &sa) ||
        !bellman_ford(g, src, db_, pb, &bf_relax)) {
        printf("Could not run the algorithms (invalid graph or out of memory).\n");
        return;
    }

    printf("\nShortest attack paths from %s (Dijkstra, binary heap)\n", g->ip[src]);
    printf("%-16s %-8s %s\n", "Host", "Effort", "Path");
    printf("------------------------------------------------------------------\n");
    int agree = 1, reachable = 0;
    for (int v = 0; v < g->n; v++) {
        if (dh[v] != da[v] || dh[v] != db_[v]) agree = 0;
        if (v == src || dh[v] == DP_INF) continue;
        char path[256];
        path_to_string(g, ph, src, v, path, sizeof(path));
        printf("%-16s %-8d %s\n", g->ip[v], dh[v], path);
        reachable++;
    }
    if (reachable == 0) printf("(no other host is reachable from %s)\n", g->ip[src]);

    printf("\n%-22s %-14s %s\n", "Strategy", "Relaxations", "Queue ops / scans");
    printf("---------------------------------------------------------\n");
    printf("%-22s %-14ld %ld\n", "Dijkstra (heap)", sh.relaxations, sh.queue_ops);
    printf("%-22s %-14ld %ld\n", "Dijkstra (array)", sa.relaxations, sa.queue_ops);
    printf("%-22s %-14ld %s\n", "Bellman-Ford", bf_relax, "-");
    printf("All three give identical distances: %s\n", agree ? "YES" : "NO");
}

/* ---------- part 2: which hosts are most exposed ---------- */

static void exposure(const HostGraph *g, const LogDatabase *db) {
    ThreatReport report;
    if (!analyze_threats(db, &report)) return;
    HostExposure ranking[DP_MAX_NODES];
    int n = exposure_ranking(g, &report, ranking);

    printf("\nHost exposure (Dijkstra from every flagged attacker)\n");
    if (n == 0) {
        printf("No unflagged host can be reached from a flagged attacker.\n");
    } else {
        printf("%-16s %-10s %-12s %s\n", "Host", "Attackers", "Best effort", "Easiest from");
        printf("----------------------------------------------------------------\n");
        for (int i = 0; i < n; i++)
            printf("%-16s %-10d %-12d %s\n", ranking[i].ip, ranking[i].attackers,
                   ranking[i].best_effort, ranking[i].best_attacker);
        printf("Harden the top host first: it is reachable by the most attackers, with the least effort.\n");
    }
    free_report(&report);
}

/* ---------- part 3: heap vs array vs Bellman-Ford on generated graphs ---------- */

static void make_random_graph(HostGraph *g, int nodes, int percent_edges, unsigned seed) {
    srand(seed);
    memset(g, 0, sizeof(*g));
    g->n = nodes;
    for (int i = 0; i < nodes; i++) {
        char name[40];
        snprintf(name, sizeof(name), "10.0.0.%d", i + 1);
        snprintf(g->ip[i], IP_LEN, "%.15s", name);
    }
    for (int i = 0; i < DP_MAX_NODES; i++)
        for (int j = 0; j < DP_MAX_NODES; j++) g->w[i][j] = DP_INF;
    for (int i = 0; i < nodes; i++)
        for (int j = 0; j < nodes; j++)
            if (i != j && rand() % 100 < percent_edges) g->w[i][j] = 1 + rand() % 9;
}

static void stress_row(const char *name, int percent) {
    static HostGraph g;
    make_random_graph(&g, DP_MAX_NODES, percent, 42);
    int dist[DP_MAX_NODES], prev[DP_MAX_NODES];
    long sink = 0;
    const int reps = 3000;
    double ms[3];

    clock_t t = clock();
    for (int r = 0; r < reps; r++) { dijkstra_heap(&g, r % g.n, dist, prev, NULL); sink += dist[1]; }
    ms[0] = elapsed_ms(t) / reps;
    t = clock();
    for (int r = 0; r < reps; r++) { dijkstra_array(&g, r % g.n, dist, prev, NULL); sink += dist[1]; }
    ms[1] = elapsed_ms(t) / reps;
    t = clock();
    for (int r = 0; r < reps; r++) { bellman_ford(&g, r % g.n, dist, prev, NULL); sink += dist[1]; }
    ms[2] = elapsed_ms(t) / reps;

    printf("%-26s %-8d %-14.5f %-14.5f %-14.5f\n", name, edge_count(&g), ms[0], ms[1], ms[2]);
    if (sink == -1) printf(" ");                    /* keeps the compiler from dropping the loops */
}

static void stress_test(void) {
    printf("\nStrategy comparison on generated graphs (%d hosts, average time per run in ms)\n", DP_MAX_NODES);
    printf("%-26s %-8s %-14s %-14s %-14s\n", "Graph", "Edges", "Dijkstra heap", "Dijkstra array", "Bellman-Ford");
    printf("-------------------------------------------------------------------------------\n");
    stress_row("Sparse (about 5% edges)", 5);
    stress_row("Medium (about 25% edges)", 25);
    stress_row("Dense (about 80% edges)", 80);
    printf("Heap is O((V+E) log V), array is O(V^2), Bellman-Ford is O(V*E).\n"
           "Dijkstra requires non-negative weights; Bellman-Ford also handles negative ones.\n");
}

/* ---------- menu ---------- */

void dijkstra_menu(const LogDatabase *db) {
    if (db->count == 0) {
        printf("No logs loaded. Choose option 1 first.\n");
        return;
    }
    static HostGraph g;
    build_host_graph(db, &g);
    if (g.n == 0) { printf("The logs produced an empty graph.\n"); return; }

    printf("\n===== Step 7: Dijkstra shortest attack paths =====\n");
    printf("%d hosts, %d edges%s. Edge effort: SUCCESS 1, FAILED 3, BLOCKED 5.\n",
           g.n, edge_count(&g), g.truncated ? " (graph truncated: more IPs than DP_MAX_NODES)" : "");

    char text[64] = "";
    printf("Start IP (Enter = first flagged attacker): ");
    if (fgets(text, sizeof(text), stdin) == NULL) text[0] = '\0';
    text[strcspn(text, "\r\n")] = '\0';

    int src = -1;
    if (text[0]) {
        src = graph_find(&g, text);
        if (src < 0) { printf("IP %s is not in the graph.\n", text); return; }
    } else {
        ThreatReport report;
        if (analyze_threats(db, &report)) {
            for (int i = 0; i < report.count && src < 0; i++) {
                const IpStats *s = &report.items[i];
                if (s->is_brute_force || s->is_sqli || s->is_ddos) src = graph_find(&g, s->ip);
            }
            free_report(&report);
        }
        if (src < 0) src = 0;
    }

    paths_from(&g, src);
    exposure(&g, db);
    stress_test();
}