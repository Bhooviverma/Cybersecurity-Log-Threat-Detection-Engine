#include <stdlib.h>
#include <string.h>
#include "string_match.h"

#define BASE 256ULL        /* number of possible characters */
#define MODULUS 1000003ULL /* a prime, keeps hash values small */

void to_lowercase(const char *src, char *dest, int size) {
    int i = 0;
    for (; src[i] != '\0' && i < size - 1; i++) {
        dest[i] = (src[i] >= 'A' && src[i] <= 'Z') ? (char)(src[i] + 32) : src[i];
    }
    dest[i] = '\0';
}

/* ---------------- Naive ---------------- */
int naive_search(const char *text, const char *pattern, long *comparisons) {
    int n = (int)strlen(text), m = (int)strlen(pattern);
    if (m == 0) return 0;

    for (int start = 0; start <= n - m; start++) {
        int j = 0;
        while (j < m) {
            (*comparisons)++;
            if (text[start + j] != pattern[j]) break;
            j++;
        }
        if (j == m) return start;
    }
    return -1;
}

/* ---------------- KMP ---------------- */

/* lps[i] = length of the longest proper prefix of pattern[0..i]
   that is also a suffix of it. It tells us how far to fall back on a mismatch. */
static void build_lps(const char *pattern, int m, int *lps, long *comparisons) {
    int len = 0, i = 1;
    lps[0] = 0;
    while (i < m) {
        (*comparisons)++;
        if (pattern[i] == pattern[len]) {
            lps[i++] = ++len;
        } else if (len > 0) {
            len = lps[len - 1];
        } else {
            lps[i++] = 0;
        }
    }
}

int kmp_search(const char *text, const char *pattern, long *comparisons) {
    int n = (int)strlen(text), m = (int)strlen(pattern);
    if (m == 0) return 0;

    int *lps = malloc((size_t)m * sizeof(int));
    if (lps == NULL) return -1;
    build_lps(pattern, m, lps, comparisons);

    int i = 0, j = 0, result = -1;
    while (i < n) {
        (*comparisons)++;
        if (text[i] == pattern[j]) {
            i++; j++;
            if (j == m) { result = i - m; break; }
        } else if (j > 0) {
            j = lps[j - 1];      /* reuse the part already matched */
        } else {
            i++;
        }
    }
    free(lps);
    return result;
}

/* ---------------- Rabin-Karp ---------------- */
int rabin_karp_search(const char *text, const char *pattern, long *comparisons) {
    int n = (int)strlen(text), m = (int)strlen(pattern);
    if (m == 0) return 0;
    if (m > n) return -1;

    /* high = BASE^(m-1) mod MODULUS, used to remove the leftmost character */
    unsigned long long high = 1, pattern_hash = 0, window_hash = 0;
    for (int i = 0; i < m - 1; i++) high = (high * BASE) % MODULUS;

    for (int i = 0; i < m; i++) {
        pattern_hash = (pattern_hash * BASE + (unsigned char)pattern[i]) % MODULUS;
        window_hash  = (window_hash  * BASE + (unsigned char)text[i])    % MODULUS;
    }

    for (int start = 0; start <= n - m; start++) {
        (*comparisons)++;                         /* one hash comparison */
        if (pattern_hash == window_hash) {        /* possible match: verify */
            int j = 0;
            while (j < m) {
                (*comparisons)++;
                if (text[start + j] != pattern[j]) break;
                j++;
            }
            if (j == m) return start;
        }
        if (start < n - m) {                      /* roll the window one step */
            unsigned long long removed = ((unsigned char)text[start] * high) % MODULUS;
            window_hash = ((window_hash + MODULUS - removed) * BASE
                           + (unsigned char)text[start + m]) % MODULUS;
        }
    }
    return -1;
}