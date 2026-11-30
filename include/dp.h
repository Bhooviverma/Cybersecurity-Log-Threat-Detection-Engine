#ifndef DP_H
#define DP_H

/* Step 6 - Dynamic Programming modules for the threat detection engine.
   Pure algorithms: nothing here prints, so the CLI, the GUI and the tests all reuse it. */

#include "log_parser.h"
#include "alerts.h"

#define DP_MAX_BUDGET 10000   /* largest analyst budget (minutes) accepted by the knapsack */
#define DP_MAX_NODES  64      /* distinct IPs kept in the attack graph                      */
#define DP_MAX_SEQ    256     /* longest event sequence used for LCS                        */
#define DP_MAX_CHAIN  32      /* longest matrix chain                                       */
#define DP_MAX_OBST   256     /* most keys in the optimal BST                               */
#define DP_MAX_TSP    12      /* most alerts in the Held-Karp tour                          */
#define DP_INF        1000000000

/* ---------- 1. 0/1 Knapsack: best set of alerts for a time budget ---------- */

typedef struct {
    int total_score;            /* risk handled                            */
    int total_cost;             /* minutes used                            */
    unsigned char *chosen;      /* chosen[i] = 1 if list->items[i] is taken */
    long cells;                 /* DP table cells filled = n * budget       */
} KnapsackResult;

/* Exact optimum. Time O(n*W), space O(n*W) bits kept for reconstruction.
   Returns 1 on success, 0 on bad input / out of memory. */
int  knapsack_dp(const AlertList *list, int budget, KnapsackResult *out);
void free_knapsack(KnapsackResult *result);

/* ---------- 2. LCS: how closely does an IP follow a known attack chain? ---------- */

/* Token alphabet: F failed login, L successful login, Q SQL-injection request,
   H normal HTTP request, C connection. */
typedef struct { const char *name; const char *pattern; } AttackPlaybook;
#define DP_PLAYBOOK_COUNT 4
extern const AttackPlaybook DP_PLAYBOOKS[DP_PLAYBOOK_COUNT];

typedef struct {
    char ip[IP_LEN];
    char tokens[DP_MAX_SEQ];    /* the IP's event sequence                  */
    int  playbook;              /* index of the best matching playbook      */
    int  lcs;                   /* length of the longest common subsequence */
    int  similarity;            /* lcs * 100 / playbook length              */
    char common[DP_MAX_SEQ];    /* the common subsequence itself            */
} ChainMatch;

/* Classic LCS table, O(n*m). Copies one LCS into seq (may be NULL). Returns its length. */
int lcs_length(const char *a, const char *b, char *seq, int seq_size);

/* Turn the logs of one source IP into a token string (file order). Returns its length. */
int build_event_tokens(const LogDatabase *db, const char *ip, char *out, int out_size);

/* Best playbook for every source IP, highest similarity first. Caller frees *out. */
int match_attack_chains(const LogDatabase *db, ChainMatch **out);

/* ---------- 3. Matrix-chain multiplication: cheapest order for a join pipeline ---------- */

/* dims has n+1 entries (matrix i is dims[i] x dims[i+1]). Returns the minimum number of
   scalar multiplications; paren receives e.g. "((A1 A2) A3)"; *left_to_right_cost the
   cost of the naive order. Returns -1 on bad input. */
long long matrix_chain_order(const int *dims, int n, char *paren, int paren_size,
                             long long *left_to_right_cost);

/* Distinct values in one log column: 0 src IP, 1 dest IP, 2 port, 3 event type, 4 status (min 1). */
int count_distinct_field(const LogDatabase *db, int field);

/* ---------- 4. Optimal BST: fastest lookup tree for IPs seen with given frequencies ---------- */

typedef struct {
    long long total_freq;
    long long optimal_cost;     /* sum of freq * depth (root depth = 1) in the optimal tree */
    long long balanced_cost;    /* same sum for a height-balanced tree                      */
    long long sequential_cost;  /* same sum for a sorted linked list                        */
    int root;                   /* index of the optimal root key                            */
} ObstResult;

/* freq[i] belongs to the i-th key in sorted order. O(n^3) time, O(n^2) space. */
int optimal_bst(const int *freq, int n, ObstResult *out);

/* ---------- 5. Bellman-Ford and Floyd-Warshall on the host graph ---------- */

/* Nodes are IPs. Edge src->dst has the lowest "effort" seen in the logs:
   SUCCESS = 1, FAILED = 3, BLOCKED = 5, anything else = 2 (a small number means an easy hop). */
typedef struct {
    int  n;
    int  truncated;                       /* 1 if more than DP_MAX_NODES IPs existed */
    char ip[DP_MAX_NODES][IP_LEN];
    int  w[DP_MAX_NODES][DP_MAX_NODES];   /* DP_INF = no edge */
} HostGraph;

typedef struct { int d[DP_MAX_NODES][DP_MAX_NODES]; } DistMatrix;

void build_host_graph(const LogDatabase *db, HostGraph *g);
int  graph_find(const HostGraph *g, const char *ip);

/* Single source, O(V*E). dist/prev need g->n entries. Returns 0 if a negative cycle exists.
   *relaxations counts edge relaxations tried. */
int  bellman_ford(const HostGraph *g, int src, int *dist, int *prev, long *relaxations);

/* All pairs, O(V^3). *ops counts inner-loop steps. */
void floyd_warshall(const HostGraph *g, DistMatrix *dist, long *ops);

/* ---------- 6. Travelling salesperson (Held-Karp): analyst tour over the top alerts ---------- */

typedef struct {
    int       cost;
    int       order[DP_MAX_TSP];   /* visiting order, starts at alert 0 */
    int       count;
    long long states;              /* DP states / permutations examined  */
} TspResult;

/* Cost of switching the analyst's attention between two alerts:
   same IP = 1 minute, same alert type = 3, different = 6. */
void alert_cost_matrix(const Alert *alerts, int k, int *cost);

int tsp_held_karp(const int *cost, int k, TspResult *out);        /* exact, O(2^k * k^2)  */
int tsp_nearest_neighbour(const int *cost, int k, TspResult *out); /* greedy heuristic     */
int tsp_brute_force(const int *cost, int k, TspResult *out);      /* oracle, k <= 9       */

#endif
