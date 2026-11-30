#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dp.h"
#include "sqli_detector.h"

/* =====================================================================
   1. 0/1 KNAPSACK
   best[w] = highest risk score reachable with w minutes.
   For each alert we scan w downwards so every alert is used at most once.
   keep[i][w] remembers where taking alert i improved the answer, which
   lets us walk backwards and recover WHICH alerts were chosen.
   ===================================================================== */

int knapsack_dp(const AlertList *list, int budget, KnapsackResult *out) {
    int n = list->count;
    out->total_score = 0;
    out->total_cost = 0;
    out->chosen = NULL;
    out->cells = 0;
    if (budget < 0 || budget > DP_MAX_BUDGET) return 0;

    out->chosen = calloc((size_t)(n > 0 ? n : 1), 1);
    int *best = calloc((size_t)budget + 1, sizeof(int));
    unsigned char *keep = calloc((size_t)(n > 0 ? n : 1) * ((size_t)budget + 1), 1);
    if (out->chosen == NULL || best == NULL || keep == NULL) {
        free(out->chosen); free(best); free(keep);
        out->chosen = NULL;
        return 0;
    }

    for (int i = 0; i < n; i++) {
        int cost = list->items[i].cost_minutes;
        int score = list->items[i].score;
        for (int w = budget; w >= cost && cost > 0; w--) {
            if (best[w - cost] + score > best[w]) {
                best[w] = best[w - cost] + score;
                keep[(size_t)i * ((size_t)budget + 1) + (size_t)w] = 1;
            }
            out->cells++;
        }
    }

    out->total_score = best[budget];
    int w = budget;
    for (int i = n - 1; i >= 0; i--) {
        if (keep[(size_t)i * ((size_t)budget + 1) + (size_t)w]) {
            out->chosen[i] = 1;
            out->total_cost += list->items[i].cost_minutes;
            w -= list->items[i].cost_minutes;
        }
    }
    free(best);
    free(keep);
    return 1;
}

void free_knapsack(KnapsackResult *result) {
    free(result->chosen);
    result->chosen = NULL;
}

/* =====================================================================
   2. LONGEST COMMON SUBSEQUENCE
   L[i][j] = LCS length of the first i chars of a and first j chars of b.
   An attack does not have to be contiguous (noise events appear between
   the steps), so a subsequence is the right notion of "follows the chain".
   ===================================================================== */

const AttackPlaybook DP_PLAYBOOKS[DP_PLAYBOOK_COUNT] = {
    { "Account takeover",      "FFFFFFL"  },
    { "SQL injection probe",   "HQQ"      },
    { "Connection flood",      "CCCCCCCC" },
    { "Full kill chain",       "FFFFLHQQ" }
};

int lcs_length(const char *a, const char *b, char *seq, int seq_size) {
    int n = (int)strlen(a), m = (int)strlen(b);
    int *table = calloc((size_t)(n + 1) * (size_t)(m + 1), sizeof(int));
    if (table == NULL) { if (seq && seq_size > 0) seq[0] = '\0'; return 0; }
    int cols = m + 1;

    for (int i = 1; i <= n; i++)
        for (int j = 1; j <= m; j++) {
            if (a[i - 1] == b[j - 1]) table[i * cols + j] = table[(i - 1) * cols + (j - 1)] + 1;
            else {
                int up = table[(i - 1) * cols + j], left = table[i * cols + (j - 1)];
                table[i * cols + j] = up > left ? up : left;
            }
        }

    int length = table[n * cols + m];
    if (seq != NULL && seq_size > 0) {
        int k = length < seq_size - 1 ? length : seq_size - 1;
        seq[k] = '\0';
        int i = n, j = m, pos = length;
        while (i > 0 && j > 0 && pos > 0) {
            if (a[i - 1] == b[j - 1]) {
                pos--;
                if (pos < k) seq[pos] = a[i - 1];
                i--; j--;
            } else if (table[(i - 1) * cols + j] >= table[i * cols + (j - 1)]) i--;
            else j--;
        }
    }
    free(table);
    return length;
}

int build_event_tokens(const LogDatabase *db, const char *ip, char *out, int out_size) {
    int len = 0;
    for (int i = 0; i < db->count && len < out_size - 1; i++) {
        const LogEntry *e = &db->entries[i];
        if (strcmp(e->source_ip, ip) != 0) continue;
        char token = '?';
        if (strcmp(e->event_type, "LOGIN") == 0)
            token = strcmp(e->status, "FAILED") == 0 ? 'F' : 'L';
        else if (strcmp(e->event_type, "HTTP_REQUEST") == 0) {
            long cmp = 0;
            token = payload_has_sqli(e->payload, ALGO_KMP, &cmp) ? 'Q' : 'H';
        }
        else if (strcmp(e->event_type, "CONNECTION") == 0) token = 'C';
        out[len++] = token;
    }
    out[len] = '\0';
    return len;
}

int match_attack_chains(const LogDatabase *db, ChainMatch **out) {
    *out = NULL;
    if (db->count == 0) return 0;
    ChainMatch *list = calloc((size_t)db->count, sizeof(ChainMatch));
    if (list == NULL) return 0;

    int count = 0;
    for (int i = 0; i < db->count; i++) {
        const char *ip = db->entries[i].source_ip;
        int seen = 0;
        for (int k = 0; k < count && !seen; k++) seen = strcmp(list[k].ip, ip) == 0;
        if (seen) continue;

        ChainMatch *m = &list[count];
        snprintf(m->ip, sizeof(m->ip), "%s", ip);
        build_event_tokens(db, ip, m->tokens, DP_MAX_SEQ);
        m->playbook = 0; m->lcs = -1;
        for (int p = 0; p < DP_PLAYBOOK_COUNT; p++) {
            char common[DP_MAX_SEQ];
            int len = lcs_length(m->tokens, DP_PLAYBOOKS[p].pattern, common, sizeof(common));
            int sim = len * 100 / (int)strlen(DP_PLAYBOOKS[p].pattern);
            int best_sim = m->lcs < 0 ? -1 : m->lcs * 100 / (int)strlen(DP_PLAYBOOKS[m->playbook].pattern);
            if (sim > best_sim) {
                m->playbook = p; m->lcs = len; m->similarity = sim;
                snprintf(m->common, sizeof(m->common), "%s", common);
            }
        }
        m->similarity = m->lcs * 100 / (int)strlen(DP_PLAYBOOKS[m->playbook].pattern);
        count++;
    }

    /* insertion sort: highest similarity first */
    for (int i = 1; i < count; i++) {
        ChainMatch key = list[i];
        int j = i - 1;
        while (j >= 0 && list[j].similarity < key.similarity) { list[j + 1] = list[j]; j--; }
        list[j + 1] = key;
    }
    *out = list;
    return count;
}

/* =====================================================================
   3. MATRIX-CHAIN MULTIPLICATION
   m[i][j] = cheapest cost of multiplying matrices i..j.
   m[i][j] = min over k of m[i][k] + m[k+1][j] + dims[i]*dims[k+1]*dims[j+1]
   ===================================================================== */

static void build_paren(int s[DP_MAX_CHAIN][DP_MAX_CHAIN], int i, int j,
                        char *buf, int *pos, int size) {
    if (*pos >= size - 8) return;
    if (i == j) {
        *pos += snprintf(buf + *pos, (size_t)(size - *pos), "A%d", i + 1);
        return;
    }
    *pos += snprintf(buf + *pos, (size_t)(size - *pos), "(");
    build_paren(s, i, s[i][j], buf, pos, size);
    *pos += snprintf(buf + *pos, (size_t)(size - *pos), " ");
    build_paren(s, s[i][j] + 1, j, buf, pos, size);
    *pos += snprintf(buf + *pos, (size_t)(size - *pos), ")");
}

long long matrix_chain_order(const int *dims, int n, char *paren, int paren_size,
                             long long *left_to_right_cost) {
    if (n < 1 || n > DP_MAX_CHAIN) return -1;
    static long long m[DP_MAX_CHAIN][DP_MAX_CHAIN];
    static int s[DP_MAX_CHAIN][DP_MAX_CHAIN];

    for (int i = 0; i < n; i++) m[i][i] = 0;
    for (int len = 2; len <= n; len++)
        for (int i = 0; i + len - 1 < n; i++) {
            int j = i + len - 1;
            m[i][j] = -1;
            for (int k = i; k < j; k++) {
                long long cost = m[i][k] + m[k + 1][j]
                               + (long long)dims[i] * dims[k + 1] * dims[j + 1];
                if (m[i][j] < 0 || cost < m[i][j]) { m[i][j] = cost; s[i][j] = k; }
            }
        }

    if (left_to_right_cost != NULL) {
        long long total = 0;
        for (int k = 1; k < n; k++) total += (long long)dims[0] * dims[k] * dims[k + 1];
        *left_to_right_cost = total;
    }
    if (paren != NULL && paren_size > 0) {
        int pos = 0;
        paren[0] = '\0';
        build_paren(s, 0, n - 1, paren, &pos, paren_size);
    }
    return m[0][n - 1];
}

/* Number of distinct values in one column (0 src IP, 1 dest IP, 2 port, 3 event, 4 status).
   Used to size the matrices of the correlation pipeline. */
int count_distinct_field(const LogDatabase *db, int field) {
    char (*seen)[24] = malloc((size_t)db->count * sizeof(*seen));
    if (seen == NULL) return 1;
    int distinct = 0;
    for (int i = 0; i < db->count; i++) {
        char key[24];
        const LogEntry *e = &db->entries[i];
        switch (field) {
        case 0: snprintf(key, sizeof(key), "%s", e->source_ip); break;
        case 1: snprintf(key, sizeof(key), "%s", e->dest_ip); break;
        case 2: snprintf(key, sizeof(key), "%d", e->port); break;
        case 3: snprintf(key, sizeof(key), "%s", e->event_type); break;
        default: snprintf(key, sizeof(key), "%s", e->status); break;
        }
        int found = 0;
        for (int k = 0; k < distinct && !found; k++) found = strcmp(seen[k], key) == 0;
        if (!found) snprintf(seen[distinct++], sizeof(seen[0]), "%s", key);
    }
    free(seen);
    return distinct > 0 ? distinct : 1;
}

/* =====================================================================
   4. OPTIMAL BINARY SEARCH TREE
   cost[i][j] = cheapest weighted search cost of a tree holding keys i..j
   cost[i][j] = weight(i..j) + min over root r of cost[i][r-1] + cost[r+1][j]
   Keys that are looked up often end up close to the root.
   ===================================================================== */

static long long balanced_cost_rec(const int *freq, int lo, int hi, int depth) {
    if (lo > hi) return 0;
    int mid = lo + (hi - lo) / 2;
    return (long long)freq[mid] * depth
         + balanced_cost_rec(freq, lo, mid - 1, depth + 1)
         + balanced_cost_rec(freq, mid + 1, hi, depth + 1);
}

int optimal_bst(const int *freq, int n, ObstResult *out) {
    memset(out, 0, sizeof(*out));
    if (n < 1 || n > DP_MAX_OBST) return 0;

    int dim = n + 2;
    long long *cost = calloc((size_t)dim * dim, sizeof(long long));
    long long *weight = calloc((size_t)dim * dim, sizeof(long long));
    int *root = calloc((size_t)dim * dim, sizeof(int));
    if (cost == NULL || weight == NULL || root == NULL) { free(cost); free(weight); free(root); return 0; }

    /* keys are numbered 1..n here; cost[i][i-1] = 0 is the empty tree */
    for (int i = 1; i <= n; i++) {
        weight[i * dim + i] = freq[i - 1];
        cost[i * dim + i] = freq[i - 1];
        root[i * dim + i] = i;
        for (int j = i + 1; j <= n; j++)
            weight[i * dim + j] = weight[i * dim + (j - 1)] + freq[j - 1];
    }
    for (int len = 2; len <= n; len++)
        for (int i = 1; i + len - 1 <= n; i++) {
            int j = i + len - 1;
            long long best = -1;
            for (int r = i; r <= j; r++) {
                long long left = (r > i) ? cost[i * dim + (r - 1)] : 0;
                long long right = (r < j) ? cost[(r + 1) * dim + j] : 0;
                long long total = left + right + weight[i * dim + j];
                if (best < 0 || total < best) { best = total; root[i * dim + j] = r; }
            }
            cost[i * dim + j] = best;
        }

    out->total_freq = weight[1 * dim + n];
    out->optimal_cost = cost[1 * dim + n];
    out->root = root[1 * dim + n] - 1;
    out->balanced_cost = balanced_cost_rec(freq, 0, n - 1, 1);
    for (int i = 0; i < n; i++) out->sequential_cost += (long long)freq[i] * (i + 1);

    free(cost); free(weight); free(root);
    return 1;
}

/* =====================================================================
   5. HOST GRAPH: Bellman-Ford and Floyd-Warshall
   ===================================================================== */

int graph_find(const HostGraph *g, const char *ip) {
    for (int i = 0; i < g->n; i++)
        if (strcmp(g->ip[i], ip) == 0) return i;
    return -1;
}

static int graph_add(HostGraph *g, const char *ip) {
    int index = graph_find(g, ip);
    if (index >= 0) return index;
    if (g->n >= DP_MAX_NODES) { g->truncated = 1; return -1; }
    snprintf(g->ip[g->n], IP_LEN, "%s", ip);
    return g->n++;
}

static int edge_effort(const char *status) {
    if (strcmp(status, "SUCCESS") == 0) return 1;
    if (strcmp(status, "FAILED") == 0)  return 3;
    if (strcmp(status, "BLOCKED") == 0) return 5;
    return 2;
}

void build_host_graph(const LogDatabase *db, HostGraph *g) {
    g->n = 0;
    g->truncated = 0;
    for (int i = 0; i < DP_MAX_NODES; i++)
        for (int j = 0; j < DP_MAX_NODES; j++) g->w[i][j] = DP_INF;

    for (int i = 0; i < db->count; i++) {
        const LogEntry *e = &db->entries[i];
        int from = graph_add(g, e->source_ip);
        int to = graph_add(g, e->dest_ip);
        if (from < 0 || to < 0 || from == to) continue;
        int effort = edge_effort(e->status);
        if (effort < g->w[from][to]) g->w[from][to] = effort;
    }
}

int bellman_ford(const HostGraph *g, int src, int *dist, int *prev, long *relaxations) {
    long tries = 0;
    for (int i = 0; i < g->n; i++) { dist[i] = DP_INF; prev[i] = -1; }
    dist[src] = 0;

    for (int pass = 1; pass < g->n; pass++) {
        int changed = 0;
        for (int u = 0; u < g->n; u++) {
            if (dist[u] == DP_INF) continue;
            for (int v = 0; v < g->n; v++) {
                if (g->w[u][v] == DP_INF) continue;
                tries++;
                if (dist[u] + g->w[u][v] < dist[v]) {
                    dist[v] = dist[u] + g->w[u][v];
                    prev[v] = u;
                    changed = 1;
                }
            }
        }
        if (!changed) break;                 /* early exit: already settled */
    }
    if (relaxations != NULL) *relaxations = tries;

    /* one more pass: any further improvement means a negative cycle */
    for (int u = 0; u < g->n; u++) {
        if (dist[u] == DP_INF) continue;
        for (int v = 0; v < g->n; v++)
            if (g->w[u][v] != DP_INF && dist[u] + g->w[u][v] < dist[v]) return 0;
    }
    return 1;
}

void floyd_warshall(const HostGraph *g, DistMatrix *dist, long *ops) {
    long steps = 0;
    for (int i = 0; i < g->n; i++)
        for (int j = 0; j < g->n; j++)
            dist->d[i][j] = (i == j) ? 0 : g->w[i][j];

    for (int k = 0; k < g->n; k++)
        for (int i = 0; i < g->n; i++)
            for (int j = 0; j < g->n; j++) {
                steps++;
                if (dist->d[i][k] != DP_INF && dist->d[k][j] != DP_INF &&
                    dist->d[i][k] + dist->d[k][j] < dist->d[i][j])
                    dist->d[i][j] = dist->d[i][k] + dist->d[k][j];
            }
    if (ops != NULL) *ops = steps;
}

/* =====================================================================
   6. TRAVELLING SALESPERSON (Held-Karp) over the top alerts
   best[mask][j] = cheapest way to start at alert 0, visit exactly the
   alerts in mask and finish at alert j.  2^k * k states, k transitions each.
   ===================================================================== */

void alert_cost_matrix(const Alert *alerts, int k, int *cost) {
    for (int i = 0; i < k; i++)
        for (int j = 0; j < k; j++) {
            int c = 0;
            if (i != j) {
                if (strcmp(alerts[i].ip, alerts[j].ip) == 0)        c = 1;
                else if (strcmp(alerts[i].type, alerts[j].type) == 0) c = 3;
                else                                                  c = 6;
            }
            cost[i * k + j] = c;
        }
}

int tsp_held_karp(const int *cost, int k, TspResult *out) {
    memset(out, 0, sizeof(*out));
    if (k < 1 || k > DP_MAX_TSP) return 0;
    out->count = k;
    out->order[0] = 0;
    if (k == 1) return 1;

    int masks = 1 << k;
    int *best = malloc((size_t)masks * k * sizeof(int));
    int *from = malloc((size_t)masks * k * sizeof(int));
    if (best == NULL || from == NULL) { free(best); free(from); return 0; }
    for (int i = 0; i < masks * k; i++) { best[i] = DP_INF; from[i] = -1; }
    best[1 * k + 0] = 0;

    for (int mask = 1; mask < masks; mask += 2)          /* only masks containing alert 0 */
        for (int last = 0; last < k; last++) {
            int here = best[mask * k + last];
            if (!(mask & (1 << last)) || here == DP_INF) continue;
            for (int next = 1; next < k; next++) {
                if (mask & (1 << next)) continue;
                int nm = mask | (1 << next);
                int total = here + cost[last * k + next];
                out->states++;
                if (total < best[nm * k + next]) {
                    best[nm * k + next] = total;
                    from[nm * k + next] = last;
                }
            }
        }

    int full = masks - 1, end = -1, answer = DP_INF;
    for (int j = 1; j < k; j++) {
        int total = best[full * k + j] + cost[j * k + 0];
        if (best[full * k + j] != DP_INF && total < answer) { answer = total; end = j; }
    }
    out->cost = answer;

    int mask = full, j = end;
    for (int pos = k - 1; pos >= 1; pos--) {
        out->order[pos] = j;
        int p = from[mask * k + j];
        mask ^= (1 << j);
        j = p;
    }
    free(best);
    free(from);
    return 1;
}

int tsp_nearest_neighbour(const int *cost, int k, TspResult *out) {
    memset(out, 0, sizeof(*out));
    if (k < 1 || k > DP_MAX_TSP) return 0;
    int used[DP_MAX_TSP] = { 0 };
    out->count = k;
    out->order[0] = 0;
    used[0] = 1;
    int here = 0;
    for (int step = 1; step < k; step++) {
        int pick = -1;
        for (int j = 0; j < k; j++) {
            out->states++;
            if (!used[j] && (pick < 0 || cost[here * k + j] < cost[here * k + pick])) pick = j;
        }
        out->order[step] = pick;
        out->cost += cost[here * k + pick];
        used[pick] = 1;
        here = pick;
    }
    if (k > 1) out->cost += cost[here * k + 0];
    return 1;
}

static void tsp_permute(const int *cost, int k, int pos, int *order, int *used,
                        int so_far, TspResult *best) {
    if (pos == k) {
        int total = so_far + (k > 1 ? cost[order[k - 1] * k + 0] : 0);
        best->states++;
        if (total < best->cost) {
            best->cost = total;
            memcpy(best->order, order, (size_t)k * sizeof(int));
        }
        return;
    }
    for (int j = 1; j < k; j++) {
        if (used[j]) continue;
        used[j] = 1;
        order[pos] = j;
        tsp_permute(cost, k, pos + 1, order, used, so_far + cost[order[pos - 1] * k + j], best);
        used[j] = 0;
    }
}

int tsp_brute_force(const int *cost, int k, TspResult *out) {
    memset(out, 0, sizeof(*out));
    if (k < 1 || k > 9) return 0;
    int order[DP_MAX_TSP] = { 0 }, used[DP_MAX_TSP] = { 0 };
    out->count = k;
    out->cost = DP_INF;
    used[0] = 1;
    tsp_permute(cost, k, 1, order, used, 0, out);
    return 1;
}
