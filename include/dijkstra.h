#ifndef DIJKSTRA_H
#define DIJKSTRA_H

/* Step 7 - Dijkstra's shortest paths on the host graph (attack paths).
   Pure algorithms: nothing here prints. The graph (HostGraph) is built from the logs
   in dp.h; edge weight = effort of the hop (SUCCESS 1, FAILED 3, BLOCKED 5). */

#include "log_parser.h"
#include "dp.h"
#include "threat_detector.h"

typedef struct {
    long relaxations;   /* edges examined for improvement     */
    long queue_ops;     /* heap pushes + pops, or array scans */
} DijkstraStats;

/* Binary min-heap version, O((V + E) log V). dist/prev need g->n entries.
   Returns 1 on success, 0 if src is invalid, a negative edge exists (Dijkstra needs
   non-negative weights) or memory ran out. stats may be NULL. */
int dijkstra_heap(const HostGraph *g, int src, int *dist, int *prev, DijkstraStats *stats);

/* Plain array version, O(V^2): scan for the closest unvisited node each round. */
int dijkstra_array(const HostGraph *g, int src, int *dist, int *prev, DijkstraStats *stats);

/* Writes "a -> b -> c" into buf. Returns 1 if target is reachable, else 0. */
int path_to_string(const HostGraph *g, const int *prev, int src, int target, char *buf, int size);

/* Which internal hosts are easiest to reach from the flagged attackers? */
typedef struct {
    char ip[IP_LEN];
    int  attackers;        /* how many flagged IPs can reach this host */
    int  best_effort;      /* cheapest effort from any of them         */
    char best_attacker[IP_LEN];
} HostExposure;

/* Runs Dijkstra from every flagged attacker (brute force, SQLi or DDoS) and ranks the
   hosts that are not themselves flagged: most attackers first, then lowest effort.
   out needs DP_MAX_NODES entries. Returns the number of exposed hosts. */
int exposure_ranking(const HostGraph *g, const ThreatReport *report, HostExposure *out);

#endif