#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "log_parser.h"

#define LINE_BUFFER_SIZE 512
#define INITIAL_CAPACITY 64
#define EXPECTED_COMMAS  7   /* 8 columns => at least 7 commas */

/* ---------- Helper functions (private to this file) ---------- */

/* Remove trailing '\n' and '\r' from a line */
static void trim_newline(char *text) {
    size_t length = strlen(text);
    while (length > 0 && (text[length - 1] == '\n' || text[length - 1] == '\r')) {
        text[--length] = '\0';
    }
}

/* Copy one field from *cursor into dest, then move cursor past the comma.
   If is_last is 1, the rest of the line is copied (so payloads may contain commas). */
static void read_field(const char **cursor, char *dest, size_t size, int is_last) {
    const char *start = *cursor;
    const char *end = start;

    while (*end != '\0' && (is_last || *end != ',')) {
        end++;
    }

    size_t length = (size_t)(end - start);
    if (length >= size) {
        length = size - 1;           /* prevent buffer overflow */
    }
    memcpy(dest, start, length);
    dest[length] = '\0';

    *cursor = (*end == ',') ? end + 1 : end;
}

/* Count commas in a line (used to validate the row format) */
static int count_commas(const char *line) {
    int commas = 0;
    for (int i = 0; line[i] != '\0'; i++) {
        if (line[i] == ',') commas++;
    }
    return commas;
}

/* Convert one CSV line into a LogEntry. Returns 1 on success, 0 if malformed. */
static int parse_line(const char *line, LogEntry *entry) {
    char port_text[16];
    char bytes_text[16];
    const char *cursor = line;

    if (count_commas(line) < EXPECTED_COMMAS) {
        return 0;
    }

    read_field(&cursor, entry->timestamp,  TIMESTAMP_LEN, 0);
    read_field(&cursor, entry->source_ip,  IP_LEN,        0);
    read_field(&cursor, entry->dest_ip,    IP_LEN,        0);
    read_field(&cursor, entry->event_type, FIELD_LEN,     0);
    read_field(&cursor, entry->status,     FIELD_LEN,     0);
    read_field(&cursor, port_text,         sizeof(port_text),  0);
    read_field(&cursor, bytes_text,        sizeof(bytes_text), 0);
    read_field(&cursor, entry->payload,    PAYLOAD_LEN,   1);   /* last column */

    entry->port  = atoi(port_text);
    entry->bytes = atoi(bytes_text);

    return entry->source_ip[0] != '\0';   /* a log must have a source IP */
}

/* Double the array size when it is full */
static int grow_if_needed(LogDatabase *db) {
    if (db->count < db->capacity) {
        return 1;
    }
    int new_capacity = (db->capacity == 0) ? INITIAL_CAPACITY : db->capacity * 2;
    LogEntry *bigger = realloc(db->entries, (size_t)new_capacity * sizeof(LogEntry));
    if (bigger == NULL) {
        return 0;
    }
    db->entries = bigger;
    db->capacity = new_capacity;
    return 1;
}

/* ---------- Public functions ---------- */

void init_database(LogDatabase *db) {
    db->entries = NULL;
    db->count = 0;
    db->capacity = 0;
}

void free_database(LogDatabase *db) {
    free(db->entries);
    init_database(db);
}

int load_logs(const char *filename, LogDatabase *db) {
    FILE *file = fopen(filename, "r");
    if (file == NULL) {
        printf("Error: cannot open file '%s'\n", filename);
        return -1;
    }

    free_database(db);   /* discard any previously loaded data */

    char line[LINE_BUFFER_SIZE];
    int line_number = 0;
    int skipped = 0;

    while (fgets(line, sizeof(line), file) != NULL) {
        line_number++;
        trim_newline(line);

        if (line_number == 1) continue;        /* skip header row */
        if (line[0] == '\0') continue;         /* skip blank lines */

        if (!grow_if_needed(db)) {
            printf("Error: out of memory\n");
            fclose(file);
            return -1;
        }

        if (parse_line(line, &db->entries[db->count])) {
            db->count++;
        } else {
            printf("Warning: skipped malformed line %d\n", line_number);
            skipped++;
        }
    }

    fclose(file);
    printf("Loaded %d records from '%s' (%d skipped).\n", db->count, filename, skipped);
    return db->count;
}

void print_logs(const LogDatabase *db) {
    if (db->count == 0) {
        printf("No logs loaded. Choose option 1 first.\n");
        return;
    }

    printf("\n%-4s %-19s %-15s %-15s %-13s %-8s %-5s %-6s %s\n",
           "No.", "Timestamp", "Source IP", "Dest IP", "Event", "Status", "Port", "Bytes", "Payload");
    printf("---------------------------------------------------------------------------------------------------------\n");

    for (int i = 0; i < db->count; i++) {
        const LogEntry *e = &db->entries[i];
        printf("%-4d %-19s %-15s %-15s %-13s %-8s %-5d %-6d %s\n",
               i + 1, e->timestamp, e->source_ip, e->dest_ip,
               e->event_type, e->status, e->port, e->bytes, e->payload);
    }
    printf("\nTotal: %d records\n", db->count);
}

void print_summary(const LogDatabase *db) {
    if (db->count == 0) {
        printf("No logs loaded. Choose option 1 first.\n");
        return;
    }

    int login_count = 0, http_count = 0, connection_count = 0;
    int failed_count = 0, blocked_count = 0;

    for (int i = 0; i < db->count; i++) {
        const LogEntry *e = &db->entries[i];

        if (strcmp(e->event_type, "LOGIN") == 0)             login_count++;
        else if (strcmp(e->event_type, "HTTP_REQUEST") == 0) http_count++;
        else if (strcmp(e->event_type, "CONNECTION") == 0)   connection_count++;

        if (strcmp(e->status, "FAILED") == 0)       failed_count++;
        else if (strcmp(e->status, "BLOCKED") == 0) blocked_count++;
    }

    printf("\n===== Dataset Summary =====\n");
    printf("Total records     : %d\n", db->count);
    printf("LOGIN events      : %d\n", login_count);
    printf("HTTP_REQUEST      : %d\n", http_count);
    printf("CONNECTION events : %d\n", connection_count);
    printf("FAILED status     : %d\n", failed_count);
    printf("BLOCKED status    : %d\n", blocked_count);
}