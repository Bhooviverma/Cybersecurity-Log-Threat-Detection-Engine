#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>
#include "huffman.h"
#include "huffman_report.h"

static int ask_number(const char *prompt) {
    char buffer[128];
    printf("%s", prompt);
    if (fgets(buffer, sizeof(buffer), stdin) == NULL) return 0;
    return atoi(buffer);
}

static double elapsed_ms(clock_t start) {
    return (double)(clock() - start) * 1000.0 / CLOCKS_PER_SEC;
}

static void symbol_name(int s, char *out) {
    if (s == '\n') strcpy(out, "\\n");
    else if (s == ' ') strcpy(out, "space");
    else if (s > 32 && s < 127) sprintf(out, "%c", s);
    else sprintf(out, "0x%02X", s);
}

/* "76.9%" as text, so the % sign sits right next to the number */
static void pct(char *out, double value) {
    sprintf(out, "%.1f%%", value);
}

/* smallest number of bits that can number `count` different symbols */
static int fixed_width_bits(int count) {
    int width = 1;
    while ((1 << width) < count) width++;
    return count <= 1 ? 1 : width;
}

/* ---------- 1. compress the whole log and verify it ---------- */

static void report_compress(const LogDatabase *db) {
    long length = 0;
    char *text = logs_to_text(db, &length);
    if (text == NULL) { printf("Out of memory.\n"); return; }

    HuffmanTree tree;
    if (!huffman_build((const unsigned char *)text, length, &tree)) {
        printf("Nothing to compress.\n");
        free(text);
        return;
    }

    long bits = huffman_encoded_bits(&tree);
    long bytes = (bits + 7) / 8;
    unsigned char *packed = malloc((size_t)bytes + 1);
    unsigned char *back = malloc((size_t)length + 1);
    if (packed == NULL || back == NULL) {
        printf("Out of memory.\n");
        free(packed); free(back); free(text); huffman_free(&tree);
        return;
    }

    clock_t t0 = clock();
    long written = huffman_encode(&tree, (const unsigned char *)text, length, packed, bytes);
    double encode_ms = elapsed_ms(t0);
    t0 = clock();
    long decoded = huffman_decode(&tree, packed, bits, back, length);
    double decode_ms = elapsed_ms(t0);
    int lossless = written == bytes && decoded == length && memcmp(back, text, (size_t)length) == 0;

    long header = huffman_header_bytes(&tree);
    long total = bytes + header;

    printf("\n===== Step 8: Huffman compression of the log file =====\n");
    printf("Original size        : %ld bytes (8 bits per character)\n", length);
    printf("Distinct characters  : %d\n", tree.symbols_used);
    printf("Compressed payload   : %ld bytes (%ld bits)\n", bytes, bits);
    printf("Code table (header)  : %ld bytes\n", header);
    printf("Total compressed     : %ld bytes   (%.1f%% of the original, %.1f%% saved)\n", total,
           100.0 * (double)total / (double)length, 100.0 - 100.0 * (double)total / (double)length);
    printf("Average code length  : %.3f bits per character\n", (double)bits / (double)length);
    printf("Entropy lower bound  : %.3f bits per character (no symbol code can beat this)\n", huffman_entropy(&tree));
    printf("Longest code         : %d bits\n", huffman_max_code_len(&tree));
    printf("Encode / decode time : %.4f ms / %.4f ms\n", encode_ms, decode_ms);
    printf("Decoded text identical to the original (lossless): %s\n", lossless ? "YES" : "NO");

    printf("\nMost frequent characters and their codes\n");
    printf("%-8s %-8s %-8s %s\n", "Char", "Count", "Bits", "Code");
    printf("------------------------------------------------\n");
    int shown[HUFF_SYMBOLS] = { 0 };
    for (int row = 0; row < 12 && row < tree.symbols_used; row++) {
        int best = -1;
        for (int s = 0; s < HUFF_SYMBOLS; s++)
            if (!shown[s] && tree.freq[s] > 0 && (best < 0 || tree.freq[s] > tree.freq[best])) best = s;
        shown[best] = 1;
        char name[16];
        symbol_name(best, name);
        printf("%-8s %-8ld %-8d %s\n", name, tree.freq[best], tree.code_len[best], tree.codes[best]);
    }
    printf("Frequent characters get short codes, rare ones get long codes.\n");
    if (total >= length)
        printf("Note: on a very small file the code table costs more than it saves.\n");

    free(packed); free(back); free(text);
    huffman_free(&tree);
}

/* ---------- 2. compare strategies, then field by field ---------- */

static void report_compare(const LogDatabase *db) {
    long length = 0;
    char *text = logs_to_text(db, &length);
    if (text == NULL) { printf("Out of memory.\n"); return; }
    HuffmanTree tree;
    if (!huffman_build((const unsigned char *)text, length, &tree)) { free(text); return; }

    int width = fixed_width_bits(tree.symbols_used);
    long fixed_bytes = ((long)width * length + 7) / 8 + 1 + tree.symbols_used;
    long huff_payload = (huffman_encoded_bits(&tree) + 7) / 8;
    long huff_total = huff_payload + huffman_header_bytes(&tree);

    printf("\n===== Compression strategies on the same log text (%ld bytes) =====\n", length);
    char r1[16], r2[16], r3[16], r4[16];
    pct(r1, 100.0);
    pct(r2, 100.0 * (double)fixed_bytes / (double)length);
    pct(r3, 100.0 * (double)huff_total / (double)length);
    pct(r4, 100.0 * huffman_entropy(&tree) / 8.0);
    printf("%-34s %-14s %-10s %s\n", "Strategy", "Size (bytes)", "Ratio", "Bits per char (all-in)");
    printf("-----------------------------------------------------------------------------\n");
    printf("%-34s %-14ld %-10s %d\n", "Plain text (8 bits per char)", length, r1, 8);
    printf("%-34s %-14ld %-10s %d\n", "Fixed-width codes + table", fixed_bytes, r2, width);
    printf("%-34s %-14ld %-10s %.3f\n", "Huffman (payload + table)", huff_total, r3,
           8.0 * (double)huff_total / (double)length);
    printf("%-34s %-14.0f %-10s %.3f\n", "Entropy bound (payload only)", huffman_entropy(&tree) * (double)length / 8.0,
           r4, huffman_entropy(&tree));
    printf("Fixed-width uses the same number of bits for every character; Huffman gives common\n"
           "characters fewer bits. Both are lossless. Huffman's payload is never larger than fixed-width's;\n"
           "on small files the bigger code table can cancel the gain.\n");
    huffman_free(&tree);
    free(text);

    static const char *names[HUFF_FIELD_COUNT] = { "Timestamp", "Source IP", "Dest IP", "Event type", "Status", "Payload" };
    printf("\nHuffman applied to each column separately\n");
    printf("%-12s %-10s %-10s %-10s %-9s %s\n", "Column", "Original", "Payload", "Ratio", "Bits/char", "Distinct chars");
    printf("--------------------------------------------------------------------------\n");
    for (int f = 0; f < HUFF_FIELD_COUNT; f++) {
        long flen = 0;
        char *col = log_field_text(db, f, &flen);
        HuffmanTree t;
        if (col != NULL && huffman_build((const unsigned char *)col, flen, &t)) {
            long payload = (huffman_encoded_bits(&t) + 7) / 8;
            char ratio[16];
            pct(ratio, 100.0 * (double)payload / (double)flen);
            printf("%-12s %-10ld %-10ld %-10s %-9.3f %d\n", names[f], flen, payload, ratio,
                   (double)huffman_encoded_bits(&t) / (double)flen, t.symbols_used);
            huffman_free(&t);
        }
        free(col);
    }
    printf("Repetitive columns compress better than the free-text payload (payload bits are only for the data, not the table).\n");
}

/* ---------- 3. stress and adversarial inputs ---------- */

static void stress_row(const char *name, const unsigned char *data, long length) {
    HuffmanTree tree;
    clock_t t0 = clock();
    if (!huffman_build(data, length, &tree)) { printf("%-34s (could not build)\n", name); return; }
    long bits = huffman_encoded_bits(&tree);
    long bytes = (bits + 7) / 8;
    unsigned char *packed = malloc((size_t)bytes + 1);
    unsigned char *back = malloc((size_t)length + 1);
    int ok = 0;
    if (packed && back) {
        huffman_encode(&tree, data, length, packed, bytes);
        ok = huffman_decode(&tree, packed, bits, back, length) == length && memcmp(back, data, (size_t)length) == 0;
    }
    double ms = elapsed_ms(t0);
    long total = bytes + huffman_header_bytes(&tree);
    char ratio[16];
    pct(ratio, 100.0 * (double)total / (double)length);
    printf("%-34s %-10ld %-10ld %-9s %-8d %-10.3f %s\n", name, length, total,
           ratio, huffman_max_code_len(&tree), ms, ok ? "yes" : "NO");
    free(packed); free(back);
    huffman_free(&tree);
}

static void report_stress(const LogDatabase *db) {
    printf("\n===== Stress and adversarial inputs =====\n");
    printf("%-34s %-10s %-10s %-9s %-8s %-10s %s\n", "Dataset", "Bytes", "Compressed", "Ratio", "Longest", "Time (ms)", "Lossless");
    printf("-----------------------------------------------------------------------------------------------\n");

    long length = 0;
    char *text = logs_to_text(db, &length);
    if (text != NULL) {
        stress_row("Your logs", (const unsigned char *)text, length);
        long repeats = 1000000 / length + 1;                       /* about 1 MB of log text */
        long big_len = length * repeats;
        unsigned char *big = malloc((size_t)big_len);
        if (big != NULL) {
            for (long r = 0; r < repeats; r++) memcpy(big + r * length, text, (size_t)length);
            stress_row("Your logs repeated to ~1 MB", big, big_len);
            free(big);
        }
        free(text);
    }

    long n = 200000;
    unsigned char *data = malloc((size_t)n);
    if (data == NULL) return;

    memset(data, 'A', (size_t)n);
    stress_row("One repeated character", data, n);

    srand(2026);
    for (long i = 0; i < n; i++) data[i] = (unsigned char)(rand() % 256);
    stress_row("Random bytes (worst case)", data, n);

    for (long i = 0; i < n; i++) data[i] = (unsigned char)(rand() % 100 < 90 ? 'a' : 'a' + rand() % 8);
    stress_row("Skewed: 90% one letter", data, n);

    long fib[26], pos = 0;                                          /* Fibonacci counts give the deepest tree */
    fib[0] = 1; fib[1] = 1;
    for (int i = 2; i < 26; i++) fib[i] = fib[i - 1] + fib[i - 2];
    for (int s = 0; s < 24 && pos < n; s++)
        for (long k = 0; k < fib[s] && pos < n; k++) data[pos++] = (unsigned char)s;
    stress_row("Fibonacci frequencies (deep tree)", data, pos);

    printf("Random bytes cannot be compressed (the table even adds overhead). A single repeated\n"
           "character costs 1 bit each. Time grows linearly with input size: O(n + k log k).\n");
    free(data);
}

/* ---------- menu ---------- */

void huffman_menu(const LogDatabase *db) {
    if (db->count == 0) {
        printf("No logs loaded. Choose option 1 first.\n");
        return;
    }
    printf("\n------ Step 8: Huffman coding (log compression) ------\n");
    printf("1. Compress the logs and verify the result\n");
    printf("2. Compare strategies and compress column by column\n");
    printf("3. Stress and adversarial inputs\n");
    printf("0. Back\n");
    switch (ask_number("Enter choice: ")) {
    case 1: report_compress(db); break;
    case 2: report_compare(db); break;
    case 3: report_stress(db); break;
    case 0: break;
    default: printf("Invalid choice.\n");
    }
}