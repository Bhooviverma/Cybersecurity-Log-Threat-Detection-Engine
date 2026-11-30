#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dijkstra.h"

/* ---------- binary min-heap of (node, distance) ---------- */

typedef struct { int node; int dist; } HeapItem;

typedef struct {
    HeapItem *items;
    int size;
} MinHeap;

static void heap_push(MinHeap *h, int node, int dist) {
    int i = h->size++;
    while (i > 0) {
        int parent = (i - 1) / 2;
        if (h->items[parent].dist <= dist) break;
        h->items[i] = h->items[parent];
        i = parent;
    }
    h->items[i].node = node;
    h->items[i].dist = dist;
}

static HeapItem heap_pop(MinHeap *h) {
    HeapItem top = h->items[0];
    HeapItem last = h->items[--h->size];
    int i = 0;
    while (1) {
        int child = 2 * i + 1;
        if (child >= h->size) break;
        if (child + 1 < h->size && h->items[child + 1].dist < h->items[child].dist) child++;
        if (last.dist <= h->items[child].dist) break;
        h->items[i] = h->items[child];
        i = child;
    }
    if (h->size > 0) h->items[i] = last;
    return top;
}

static int graph_is_valid(const HostGraph *g, int src) {
    if (src < 0 || src >= g->n) return 0;
    for (int u = 0; u < g->n; u++)
        for (int v = 0; v < g->n; v++)
            if (g->w[u][v] != DP_INF && g->w[u][v] < 0) return 0;
    return 1;
}

/* ---------- Dijkstra with a heap ---------- */

int dijkstra_heap(const HostGraph *g, int src, int *dist, int *prev, DijkstraStats *stats) {
    DijkstraStats local = { 0, 0 };
    if (!graph_is_valid(g, src)) return 0;

    MinHeap heap;
    heap.size = 0;
    heap.items = malloc(((size_t)g->n * g->n + 1) * sizeof(HeapItem));
    if (heap.items == NULL) return 0;

    for (int i = 0; i < g->n; i++) { dist[i] = DP_INF; prev[i] = -1; }
    dist[src] = 0;
    heap_push(&heap, src, 0);
    local.queue_ops++;

    while (heap.size > 0) {
        HeapItem top = heap_pop(&heap);
        local.queue_ops++;
        if (top.dist > dist[top.node]) continue;      /* stale entry: a shorter path was found */

        for (int v = 0; v < g->n; v++) {
            int w = g->w[top.node][v];
            if (w == DP_INF) continue;
            local.relaxations++;
            if (dist[top.node] + w < dist[v]) {
                dist[v] = dist[top.node] + w;
                prev[v] = top.node;
                heap_push(&heap, v, dist[v]);
                local.queue_ops++;
            }
        }
    }
    free(heap.items);
    if (stats != NULL) *stats = local;
    return 1;
}

/* ---------- Dijkstra with a plain array ---------- */

int dijkstra_array(const HostGraph *g, int src, int *dist, int *prev, DijkstraStats *stats) {
    DijkstraStats local = { 0, 0 };
    if (!graph_is_valid(g, src)) return 0;

    int done[DP_MAX_NODES] = { 0 };
    for (int i = 0; i < g->n; i++) { dist[i] = DP_INF; prev[i] = -1; }
    dist[src] = 0;

    for (int round = 0; round < g->n; round++) {
        int u = -1;
        for (int i = 0; i < g->n; i++) {              /* find the closest unvisited node */
            local.queue_ops++;
            if (!done[i] && dist[i] != DP_INF && (u < 0 || dist[i] < dist[u])) u = i;
        }
        if (u < 0) break;                              /* the rest is unreachable */
        done[u] = 1;

        for (int v = 0; v < g->n; v++) {
            int w = g->w[u][v];
            if (w == DP_INF || done[v]) continue;
            local.relaxations++;
            if (dist[u] + w < dist[v]) { dist[v] = dist[u] + w; prev[v] = u; }
        }
    }
    if (stats != NULL) *stats = local;
    return 1;
}

/* ---------- paths ---------- */

int path_to_string(const HostGraph *g, const int *prev, int src, int target, char *buf, int size) {
    if (size > 0) buf[0] = '\0';
    int chain[DP_MAX_NODES], len = 0;
    for (int v = target; v >= 0 && len < DP_MAX_NODES; v = prev[v]) {
        chain[len++] = v;
        if (v == src) break;
    }
    if (len == 0 || chain[len - 1] != src) return 0;   /* never reached the source */

    int pos = 0;
    for (int i = len - 1; i >= 0; i--) {
        int written = snprintf(buf + pos, (size_t)(size - pos), "%s%s", i == len - 1 ? "" : " -> ", g->ip[chain[i]]);
        if (written < 0 || written >= size - pos) break;
        pos += written;
    }
    return 1;
}

/* ---------- exposure of internal hosts ---------- */

int exposure_ranking(const HostGraph *g, const ThreatReport *report, HostExposure *out) {
    int flagged[DP_MAX_NODES] = { 0 };
    int attackers[DP_MAX_NODES], attacker_count = 0;

    for (int i = 0; i < report->count; i++) {
        const IpStats *s = &report->items[i];
        if (!(s->is_brute_force || s->is_sqli || s->is_ddos)) continue;
        int node = graph_find(g, s->ip);
        if (node >= 0) { flagged[node] = 1; attackers[attacker_count++] = node; }
    }

    int reach_count[DP_MAX_NODES] = { 0 }, best[DP_MAX_NODES], best_from[DP_MAX_NODES];
    for (int i = 0; i < g->n; i++) { best[i] = DP_INF; best_from[i] = -1; }

    for (int a = 0; a < attacker_count; a++) {
        int dist[DP_MAX_NODES], prev[DP_MAX_NODES];
        if (!dijkstra_heap(g, attackers[a], dist, prev, NULL)) return 0;
        for (int v = 0; v < g->n; v++) {
            if (v == attackers[a] || flagged[v] || dist[v] == DP_INF) continue;
            reach_count[v]++;
            if (dist[v] < best[v]) { best[v] = dist[v]; best_from[v] = attackers[a]; }
        }
    }

    int count = 0;
    for (int v = 0; v < g->n; v++) {
        if (reach_count[v] == 0) continue;
        HostExposure e;
        memset(&e, 0, sizeof(e));
        snprintf(e.ip, sizeof(e.ip), "%s", g->ip[v]);
        e.attackers = reach_count[v];
        e.best_effort = best[v];
        snprintf(e.best_attacker, sizeof(e.best_attacker), "%s", g->ip[best_from[v]]);

        int j = count - 1;                              /* insertion sort: most attackers, then lowest effort */
        while (j >= 0 && (out[j].attackers < e.attackers ||
               (out[j].attackers == e.attackers && out[j].best_effort > e.best_effort))) {
            out[j + 1] = out[j];
            j--;
        }
        out[j + 1] = e;
        count++;
    }
    return count;
}