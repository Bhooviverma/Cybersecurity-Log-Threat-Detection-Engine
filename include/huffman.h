#ifndef HUFFMAN_H
#define HUFFMAN_H

/* Step 8 - Huffman coding (greedy) for log compression.
   Pure algorithms: nothing here prints. Works on any bytes, so the same code
   compresses whole logs, one column of the logs, or test data. */

#include "log_parser.h"

#define HUFF_SYMBOLS      256
#define HUFF_MAX_CODE_LEN 256            /* a tree over 256 symbols is at most 255 deep */

typedef struct HuffNode {
    int symbol;                          /* 0..255 for a leaf, -1 for an inner node */
    int min_symbol;                      /* smallest symbol below: makes ties deterministic */
    long freq;
    struct HuffNode *left, *right;
} HuffNode;

typedef struct {
    HuffNode *root;
    long freq[HUFF_SYMBOLS];
    char codes[HUFF_SYMBOLS][HUFF_MAX_CODE_LEN + 1];   /* "0101..." or "" if the symbol never occurs */
    int  code_len[HUFF_SYMBOLS];
    int  symbols_used;                   /* distinct symbols            */
    long total_symbols;                  /* length of the input         */
} HuffmanTree;

/* Count frequencies, build the tree with a min-heap (always merge the two rarest
   nodes) and assign codes. O(n + k log k) for n bytes and k distinct symbols.
   Returns 1 on success, 0 on empty input or out of memory. */
int  huffman_build(const unsigned char *data, long length, HuffmanTree *tree);
void huffman_free(HuffmanTree *tree);

/* Exact size of the encoded data in bits (sum of freq * code length). */
long huffman_encoded_bits(const HuffmanTree *tree);

/* Longest code in the tree. */
int  huffman_max_code_len(const HuffmanTree *tree);

/* Bytes needed to store the table so a decoder can rebuild the tree:
   1 byte for the count + (1 byte symbol + 4 byte frequency) per distinct symbol. */
long huffman_header_bytes(const HuffmanTree *tree);

/* Shannon entropy in bits per symbol: no lossless symbol code can beat it. */
double huffman_entropy(const HuffmanTree *tree);

/* Packs the codes of data into out, most significant bit first.
   Returns the number of bytes used, or -1 if out is too small or a symbol has no code. */
long huffman_encode(const HuffmanTree *tree, const unsigned char *data, long length,
                    unsigned char *out, long out_size);

/* Walks the tree over `bits` bits. Returns the number of symbols written to out,
   or -1 if out is too small or the bits end in the middle of a code. */
long huffman_decode(const HuffmanTree *tree, const unsigned char *packed, long bits,
                    unsigned char *out, long out_size);

/* Log helpers: turn the logs into text, one line per entry. Caller frees the result. */
#define HUFF_FIELD_TIMESTAMP 0
#define HUFF_FIELD_SOURCE_IP 1
#define HUFF_FIELD_DEST_IP   2
#define HUFF_FIELD_EVENT     3
#define HUFF_FIELD_STATUS    4
#define HUFF_FIELD_PAYLOAD   5
#define HUFF_FIELD_COUNT     6

char *logs_to_text(const LogDatabase *db, long *length);                  /* whole CSV-style lines */
char *log_field_text(const LogDatabase *db, int field, long *length);     /* one column, one value per line */

#endif