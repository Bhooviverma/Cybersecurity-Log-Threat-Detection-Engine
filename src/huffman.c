#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "huffman.h"

/* ---------- min-heap of tree nodes ---------- */

static int node_less(const HuffNode *a, const HuffNode *b) {
    if (a->freq != b->freq) return a->freq < b->freq;
    return a->min_symbol < b->min_symbol;
}

static void heap_push(HuffNode **heap, int *size, HuffNode *node) {
    int i = (*size)++;
    while (i > 0) {
        int parent = (i - 1) / 2;
        if (!node_less(node, heap[parent])) break;
        heap[i] = heap[parent];
        i = parent;
    }
    heap[i] = node;
}

static HuffNode *heap_pop(HuffNode **heap, int *size) {
    HuffNode *top = heap[0];
    HuffNode *last = heap[--(*size)];
    int i = 0;
    while (1) {
        int child = 2 * i + 1;
        if (child >= *size) break;
        if (child + 1 < *size && node_less(heap[child + 1], heap[child])) child++;
        if (!node_less(heap[child], last)) break;
        heap[i] = heap[child];
        i = child;
    }
    if (*size > 0) heap[i] = last;
    return top;
}

static HuffNode *new_node(int symbol, int min_symbol, long freq, HuffNode *left, HuffNode *right) {
    HuffNode *n = malloc(sizeof(HuffNode));
    if (n == NULL) return NULL;
    n->symbol = symbol;
    n->min_symbol = min_symbol;
    n->freq = freq;
    n->left = left;
    n->right = right;
    return n;
}

static void free_nodes(HuffNode *node) {
    if (node == NULL) return;
    free_nodes(node->left);
    free_nodes(node->right);
    free(node);
}

/* Left edge = '0', right edge = '1'. */
static void assign_codes(HuffmanTree *tree, const HuffNode *node, char *prefix, int depth) {
    if (node->symbol >= 0) {
        prefix[depth] = '\0';
        memcpy(tree->codes[node->symbol], prefix, (size_t)depth + 1);
        tree->code_len[node->symbol] = depth;
        return;
    }
    prefix[depth] = '0';
    assign_codes(tree, node->left, prefix, depth + 1);
    prefix[depth] = '1';
    assign_codes(tree, node->right, prefix, depth + 1);
}

/* ---------- build ---------- */

int huffman_build(const unsigned char *data, long length, HuffmanTree *tree) {
    memset(tree, 0, sizeof(*tree));
    if (data == NULL || length <= 0) return 0;

    for (long i = 0; i < length; i++) tree->freq[data[i]]++;
    tree->total_symbols = length;

    HuffNode *heap[HUFF_SYMBOLS];
    int size = 0;
    for (int s = 0; s < HUFF_SYMBOLS; s++) {
        if (tree->freq[s] == 0) continue;
        HuffNode *leaf = new_node(s, s, tree->freq[s], NULL, NULL);
        if (leaf == NULL) {
            for (int i = 0; i < size; i++) free_nodes(heap[i]);
            memset(tree, 0, sizeof(*tree));
            return 0;
        }
        heap_push(heap, &size, leaf);
        tree->symbols_used++;
    }

    if (size == 1) {                              /* only one distinct symbol: give it the code "0" */
        tree->root = heap[0];
        strcpy(tree->codes[tree->root->symbol], "0");
        tree->code_len[tree->root->symbol] = 1;
        return 1;
    }

    while (size > 1) {                            /* greedy step: merge the two rarest nodes */
        HuffNode *a = heap_pop(heap, &size);
        HuffNode *b = heap_pop(heap, &size);
        int min_symbol = a->min_symbol < b->min_symbol ? a->min_symbol : b->min_symbol;
        HuffNode *parent = new_node(-1, min_symbol, a->freq + b->freq, a, b);
        if (parent == NULL) {
            free_nodes(a); free_nodes(b);
            for (int i = 0; i < size; i++) free_nodes(heap[i]);
            memset(tree, 0, sizeof(*tree));
            return 0;
        }
        heap_push(heap, &size, parent);
    }
    tree->root = heap[0];

    char prefix[HUFF_MAX_CODE_LEN + 1];
    assign_codes(tree, tree->root, prefix, 0);
    return 1;
}

void huffman_free(HuffmanTree *tree) {
    free_nodes(tree->root);
    memset(tree, 0, sizeof(*tree));
}

/* ---------- measurements ---------- */

long huffman_encoded_bits(const HuffmanTree *tree) {
    long bits = 0;
    for (int s = 0; s < HUFF_SYMBOLS; s++) bits += tree->freq[s] * tree->code_len[s];
    return bits;
}

int huffman_max_code_len(const HuffmanTree *tree) {
    int longest = 0;
    for (int s = 0; s < HUFF_SYMBOLS; s++)
        if (tree->code_len[s] > longest) longest = tree->code_len[s];
    return longest;
}

long huffman_header_bytes(const HuffmanTree *tree) {
    return 1 + 5L * tree->symbols_used;
}

double huffman_entropy(const HuffmanTree *tree) {
    double h = 0.0;
    if (tree->total_symbols <= 0) return 0.0;
    for (int s = 0; s < HUFF_SYMBOLS; s++) {
        if (tree->freq[s] == 0) continue;
        double p = (double)tree->freq[s] / (double)tree->total_symbols;
        h -= p * (log(p) / log(2.0));
    }
    return h;
}

/* ---------- encode / decode ---------- */

long huffman_encode(const HuffmanTree *tree, const unsigned char *data, long length,
                    unsigned char *out, long out_size) {
    long pos = 0;                                  /* bit position */
    if (out_size > 0) memset(out, 0, (size_t)out_size);
    for (long i = 0; i < length; i++) {
        const char *code = tree->codes[data[i]];
        if (code[0] == '\0') return -1;            /* symbol was not in the tree */
        for (const char *c = code; *c; c++, pos++) {
            if (pos / 8 >= out_size) return -1;
            if (*c == '1') out[pos / 8] |= (unsigned char)(0x80 >> (pos % 8));
        }
    }
    return (pos + 7) / 8;
}

long huffman_decode(const HuffmanTree *tree, const unsigned char *packed, long bits,
                    unsigned char *out, long out_size) {
    long produced = 0;
    if (tree->root == NULL) return -1;

    if (tree->root->symbol >= 0) {                 /* single-symbol tree: every bit is that symbol */
        for (long b = 0; b < bits; b++) {
            if (produced >= out_size) return -1;
            out[produced++] = (unsigned char)tree->root->symbol;
        }
        return produced;
    }

    const HuffNode *node = tree->root;
    for (long b = 0; b < bits; b++) {
        int bit = (packed[b / 8] >> (7 - (b % 8))) & 1;
        node = bit ? node->right : node->left;
        if (node->symbol >= 0) {
            if (produced >= out_size) return -1;
            out[produced++] = (unsigned char)node->symbol;
            node = tree->root;
        }
    }
    if (node != tree->root) return -1;             /* the bits stopped inside a code */
    return produced;
}

/* ---------- logs as text ---------- */

static int append_text(char **buf, long *len, long *cap, const char *s) {
    long add = (long)strlen(s);
    if (*len + add + 1 > *cap) {
        long new_cap = *cap * 2;
        while (new_cap < *len + add + 1) new_cap *= 2;
        char *bigger = realloc(*buf, (size_t)new_cap);
        if (bigger == NULL) return 0;
        *buf = bigger;
        *cap = new_cap;
    }
    memcpy(*buf + *len, s, (size_t)add + 1);
    *len += add;
    return 1;
}

char *logs_to_text(const LogDatabase *db, long *length) {
    long len = 0, cap = 4096;
    char *buf = malloc((size_t)cap);
    if (buf == NULL) return NULL;
    buf[0] = '\0';
    for (int i = 0; i < db->count; i++) {
        const LogEntry *e = &db->entries[i];
        char line[512];
        snprintf(line, sizeof(line), "%s,%s,%s,%s,%s,%d,%d,%s\n", e->timestamp, e->source_ip, e->dest_ip,
                 e->event_type, e->status, e->port, e->bytes, e->payload);
        if (!append_text(&buf, &len, &cap, line)) { free(buf); return NULL; }
    }
    *length = len;
    return buf;
}

char *log_field_text(const LogDatabase *db, int field, long *length) {
    long len = 0, cap = 4096;
    char *buf = malloc((size_t)cap);
    if (buf == NULL) return NULL;
    buf[0] = '\0';
    for (int i = 0; i < db->count; i++) {
        const LogEntry *e = &db->entries[i];
        char line[300];
        switch (field) {
        case HUFF_FIELD_TIMESTAMP: snprintf(line, sizeof(line), "%s\n", e->timestamp); break;
        case HUFF_FIELD_SOURCE_IP: snprintf(line, sizeof(line), "%s\n", e->source_ip); break;
        case HUFF_FIELD_DEST_IP:   snprintf(line, sizeof(line), "%s\n", e->dest_ip); break;
        case HUFF_FIELD_EVENT:     snprintf(line, sizeof(line), "%s\n", e->event_type); break;
        case HUFF_FIELD_STATUS:    snprintf(line, sizeof(line), "%s\n", e->status); break;
        default:                   snprintf(line, sizeof(line), "%s\n", e->payload); break;
        }
        if (!append_text(&buf, &len, &cap, line)) { free(buf); return NULL; }
    }
    *length = len;
    return buf;
}