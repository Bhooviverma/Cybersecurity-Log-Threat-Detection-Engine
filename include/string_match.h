#ifndef STRING_MATCH_H
#define STRING_MATCH_H

/* All three return the index of the FIRST match of pattern in text, or -1.
   *comparisons is increased for every character/hash comparison made,
   so the algorithms can be compared fairly (caller sets it to 0 first). */

/* Naive: try every position. Best O(n), Worst O(n*m). */
int naive_search(const char *text, const char *pattern, long *comparisons);

/* KMP: uses a failure table so the text is never re-read. O(n + m). */
int kmp_search(const char *text, const char *pattern, long *comparisons);

/* Rabin-Karp: rolling hash, characters compared only when hashes match.
   Average O(n + m), Worst O(n*m) (many hash collisions). */
int rabin_karp_search(const char *text, const char *pattern, long *comparisons);

/* Copy src to dest in lowercase (SQL keywords can be written in any case) */
void to_lowercase(const char *src, char *dest, int size);

#endif