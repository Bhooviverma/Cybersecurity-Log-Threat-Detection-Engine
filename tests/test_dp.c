/* Tests for Step 6 (dynamic programming). Run from the project root:
   build_tests.bat   (Windows)   or   make -f Makefile.gui test   */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dp.h"

static int checks = 0, failures = 0;

#define CHECK(cond, msg) do { checks++; if (!(cond)) { failures++; \
    printf("  FAIL: %s  (line %d)\n", msg, __LINE__); } } while (0)

static Alert make_alert(int id, int score, int cost, const char *ip, const char *type) {
    Alert a;
    memset(&a, 0, sizeof(a));
    a.id = id; a.score = score; a.cost_minutes = cost;
    snprintf(a.ip, sizeof(a.ip), "%s", ip);
    snprintf(a.type, sizeof(a.type), "%s", type);
    return a;
}

/* ---------- oracles ---------- */

static int brute_knapsack(const AlertList *l, int budget) {
    int best = 0;
    for (int mask = 0; mask < (1 << l->count); mask++) {
        int cost = 0, score = 0;
        for (int i = 0; i < l->count; i++)
            if (mask & (1 << i)) { cost += l->items[i].cost_minutes; score += l->items[i].score; }
        if (cost <= budget && score > best) best = score;
    }
    return best;
}

static long long brute_obst(const int *f, int lo, int hi, int depth) {
    if (lo > hi) return 0;
    long long best = -1;
    for (int r = lo; r <= hi; r++) {
        long long c = (long long)f[r] * depth + brute_obst(f, lo, r - 1, depth + 1)
                    + brute_obst(f, r + 1, hi, depth + 1);
        if (best < 0 || c < best) best = c;
    }
    return best;
}

/* ---------- tests ---------- */

static void test_knapsack(void) {
    printf("0/1 knapsack\n");

    /* textbook counter-example: greedy by ratio is NOT optimal */
    Alert items[3] = { make_alert(1, 60, 10, "a", "X"), make_alert(2, 100, 20, "b", "X"),
                       make_alert(3, 120, 30, "c", "X") };
    AlertList l = { items, 3 };
    KnapsackResult r;
    CHECK(knapsack_dp(&l, 50, &r), "knapsack runs");
    CHECK(r.total_score == 220, "optimal is 220 (items 2 + 3)");
    CHECK(r.total_cost == 50, "uses 50 minutes");
    CHECK(!r.chosen[0] && r.chosen[1] && r.chosen[2], "chosen set is {2,3}");
    free_knapsack(&r);
    int used = 0;
    CHECK(greedy_value(&l, 50, &used, NULL) == 160, "greedy only reaches 160");
    CHECK(fractional_bound(&l, 50) >= 220.0, "fractional bound >= optimum");

    /* edge cases */
    CHECK(knapsack_dp(&l, 0, &r) && r.total_score == 0, "budget 0 -> nothing");
    free_knapsack(&r);
    CHECK(knapsack_dp(&l, 9, &r) && r.total_score == 0, "every alert too expensive");
    free_knapsack(&r);
    CHECK(!knapsack_dp(&l, -1, &r), "negative budget rejected");
    CHECK(!knapsack_dp(&l, DP_MAX_BUDGET + 1, &r), "huge budget rejected");
    AlertList empty = { NULL, 0 };
    CHECK(knapsack_dp(&empty, 30, &r) && r.total_score == 0, "empty list works");
    free_knapsack(&r);

    /* random instances against brute force */
    srand(12345);
    int ok = 1, bound_ok = 1;
    for (int round = 0; round < 200; round++) {
        Alert a[12];
        int n = 1 + rand() % 12;
        for (int i = 0; i < n; i++)
            a[i] = make_alert(i + 1, 5 + rand() % 96, 1 + rand() % 30, "ip", "T");
        AlertList list = { a, n };
        int budget = rand() % 120;
        KnapsackResult kr;
        knapsack_dp(&list, budget, &kr);
        int expect = brute_knapsack(&list, budget);
        int cost = 0, score = 0;
        for (int i = 0; i < n; i++) if (kr.chosen[i]) { cost += a[i].cost_minutes; score += a[i].score; }
        if (kr.total_score != expect || score != expect || cost > budget || cost != kr.total_cost) ok = 0;
        int g = greedy_value(&list, budget, NULL, NULL);
        if (g > expect || fractional_bound(&list, budget) + 1e-9 < expect) bound_ok = 0;
        free_knapsack(&kr);
    }
    CHECK(ok, "DP equals brute force on 200 random instances (and the chosen set is consistent)");
    CHECK(bound_ok, "greedy <= optimal <= fractional bound on every instance");
}

static void test_lcs(void) {
    printf("LCS\n");
    char seq[64];
    CHECK(lcs_length("ABCBDAB", "BDCABA", seq, sizeof(seq)) == 4, "textbook LCS length 4");
    CHECK((int)strlen(seq) == 4, "reconstructed sequence has that length");
    CHECK(lcs_length("", "ABC", seq, sizeof(seq)) == 0, "empty input");
    CHECK(lcs_length("AAAA", "AAAA", seq, sizeof(seq)) == 4 && strcmp(seq, "AAAA") == 0, "identical strings");
    CHECK(lcs_length("ABC", "XYZ", seq, sizeof(seq)) == 0, "nothing in common");
    CHECK(lcs_length("FFFFFFF", "FFFFFFL", seq, sizeof(seq)) == 6 && strcmp(seq, "FFFFFF") == 0,
          "failed logins vs account-takeover playbook");
}

static void test_matrix_chain(void) {
    printf("Matrix-chain\n");
    char paren[64];
    long long naive;
    int clrs[7] = { 30, 35, 15, 5, 10, 20, 25 };
    CHECK(matrix_chain_order(clrs, 6, paren, sizeof(paren), &naive) == 15125, "CLRS example = 15125");
    CHECK(strcmp(paren, "((A1 (A2 A3)) ((A4 A5) A6))") == 0, "CLRS parenthesisation");
    int d[5] = { 40, 20, 30, 10, 30 };
    CHECK(matrix_chain_order(d, 4, paren, sizeof(paren), &naive) == 26000, "{40,20,30,10,30} = 26000");
    CHECK(naive == 48000, "left-to-right costs 48000");
    int one[2] = { 5, 7 };
    CHECK(matrix_chain_order(one, 1, paren, sizeof(paren), &naive) == 0 && strcmp(paren, "A1") == 0,
          "single matrix costs nothing");
    CHECK(matrix_chain_order(d, 0, paren, sizeof(paren), &naive) == -1, "n = 0 rejected");
}

static void test_obst(void) {
    printf("Optimal BST\n");
    srand(777);
    int ok = 1;
    for (int round = 0; round < 100; round++) {
        int n = 1 + rand() % 8, f[8];
        for (int i = 0; i < n; i++) f[i] = 1 + rand() % 40;
        ObstResult r;
        optimal_bst(f, n, &r);
        if (r.optimal_cost != brute_obst(f, 0, n - 1, 1)) ok = 0;
        if (r.optimal_cost > r.balanced_cost || r.optimal_cost > r.sequential_cost) ok = 0;
    }
    CHECK(ok, "equals exhaustive search, never worse than balanced or list");
    int skew[3] = { 1, 1, 100 };
    ObstResult r;
    optimal_bst(skew, 3, &r);
    CHECK(r.root == 2, "a hot key becomes the root");
    CHECK(!optimal_bst(skew, 0, &r), "n = 0 rejected");
}

static void test_graph(void) {
    printf("Bellman-Ford / Floyd-Warshall\n");
    srand(99);
    int agree = 1;
    for (int round = 0; round < 50; round++) {
        HostGraph g;
        memset(&g, 0, sizeof(g));
        g.n = 4 + rand() % 8;
        for (int i = 0; i < DP_MAX_NODES; i++)
            for (int j = 0; j < DP_MAX_NODES; j++) g.w[i][j] = DP_INF;
        for (int i = 0; i < g.n; i++)
            for (int j = 0; j < g.n; j++)
                if (i != j && rand() % 3 == 0) g.w[i][j] = 1 + rand() % 9;
        DistMatrix fw;
        floyd_warshall(&g, &fw, NULL);
        for (int s = 0; s < g.n; s++) {
            int dist[DP_MAX_NODES], prev[DP_MAX_NODES];
            if (!bellman_ford(&g, s, dist, prev, NULL)) agree = 0;
            for (int t = 0; t < g.n; t++) if (dist[t] != fw.d[s][t]) agree = 0;
        }
    }
    CHECK(agree, "both algorithms agree on 50 random graphs");

    HostGraph neg;
    memset(&neg, 0, sizeof(neg));
    neg.n = 3;
    for (int i = 0; i < DP_MAX_NODES; i++)
        for (int j = 0; j < DP_MAX_NODES; j++) neg.w[i][j] = DP_INF;
    neg.w[0][1] = 1; neg.w[1][2] = -3; neg.w[2][0] = 1;       /* cycle weight -1 */
    int dist[DP_MAX_NODES], prev[DP_MAX_NODES];
    CHECK(!bellman_ford(&neg, 0, dist, prev, NULL), "negative cycle detected");

    neg.w[1][2] = -1;                                          /* cycle weight +1: fine */
    CHECK(bellman_ford(&neg, 0, dist, prev, NULL) && dist[2] == 0, "negative edge without cycle is fine");
}

static void test_tsp(void) {
    printf("TSP (Held-Karp)\n");
    srand(2024);
    int ok = 1, heuristic_ok = 1;
    for (int round = 0; round < 60; round++) {
        int k = 1 + rand() % 8, cost[8 * 8];
        for (int i = 0; i < k; i++)
            for (int j = 0; j < k; j++) cost[i * k + j] = (i == j) ? 0 : 1 + rand() % 20;
        TspResult hk, bf, nn;
        tsp_held_karp(cost, k, &hk);
        tsp_brute_force(cost, k, &bf);
        tsp_nearest_neighbour(cost, k, &nn);
        if (hk.cost != bf.cost) ok = 0;
        if (nn.cost < hk.cost) heuristic_ok = 0;
        /* the reported order must really cost what is claimed */
        int check = 0;
        for (int i = 0; i + 1 < k; i++) check += cost[hk.order[i] * k + hk.order[i + 1]];
        if (k > 1) check += cost[hk.order[k - 1] * k + hk.order[0]];
        if (check != hk.cost) ok = 0;
    }
    CHECK(ok, "Held-Karp equals brute force; its order is a valid tour of the stated cost");
    CHECK(heuristic_ok, "nearest neighbour never beats the exact tour");
    int c[1] = { 0 };
    TspResult r;
    CHECK(tsp_held_karp(c, 1, &r) && r.cost == 0, "single alert");
    CHECK(!tsp_held_karp(c, DP_MAX_TSP + 1, &r), "too many alerts rejected");
}

static void test_sample_data(void) {
    printf("Integration with data/sample_logs.csv\n");
    LogDatabase db;
    init_database(&db);
    if (load_logs("data/sample_logs.csv", &db) <= 0) {
        printf("  SKIPPED: run from the project root so data/sample_logs.csv is found\n");
        free_database(&db);
        return;
    }
    char tokens[DP_MAX_SEQ];
    build_event_tokens(&db, "203.0.113.45", tokens, sizeof(tokens));
    CHECK(strcmp(tokens, "FFFFFFF") == 0, "brute-force attacker = 7 failed logins");

    ChainMatch *m = NULL;
    int n = match_attack_chains(&db, &m);
    CHECK(n == 9, "9 distinct source IPs");
    CHECK(n > 0 && strcmp(m[0].ip, "203.0.113.45") == 0 && m[0].similarity == 85,
          "brute-forcer is the top match (85% of Account takeover)");
    free(m);

    HostGraph g;
    build_host_graph(&db, &g);
    CHECK(g.n == 11 && !g.truncated, "11 hosts in the graph");
    int src = graph_find(&g, "198.51.100.23"), dst = graph_find(&g, "10.0.0.8");
    int dist[DP_MAX_NODES], prev[DP_MAX_NODES];
    CHECK(src >= 0 && dst >= 0 && bellman_ford(&g, src, dist, prev, NULL) && dist[dst] == 1,
          "198.51.100.23 reaches 10.0.0.8 at effort 1");
    free_database(&db);
}

int main(void) {
    test_knapsack();
    test_lcs();
    test_matrix_chain();
    test_obst();
    test_graph();
    test_tsp();
    test_sample_data();
    printf("\n%d checks, %d failed\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
