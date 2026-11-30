#ifndef LOG_PARSER_H
#define LOG_PARSER_H

/* Field size limits (each includes space for the '\0' terminator) */
#define TIMESTAMP_LEN 20
#define IP_LEN        16
#define FIELD_LEN     16
#define PAYLOAD_LEN   256

/* One row of the CSV file = one security log entry */
typedef struct {
    char timestamp[TIMESTAMP_LEN];   /* e.g. 2026-10-20 09:00:01          */
    char source_ip[IP_LEN];          /* who generated the event           */
    char dest_ip[IP_LEN];            /* the target machine                */
    char event_type[FIELD_LEN];      /* LOGIN, HTTP_REQUEST, CONNECTION   */
    char status[FIELD_LEN];          /* SUCCESS, FAILED, BLOCKED          */
    int  port;                       /* destination port                  */
    int  bytes;                      /* size of the event in bytes        */
    char payload[PAYLOAD_LEN];       /* username, URL, packet flag, etc.  */
} LogEntry;

/* Dynamic array that holds all loaded logs */
typedef struct {
    LogEntry *entries;
    int count;       /* number of logs stored   */
    int capacity;    /* allocated space         */
} LogDatabase;

/* Prepare an empty database */
void init_database(LogDatabase *db);

/* Release memory held by the database */
void free_database(LogDatabase *db);

/* Read a CSV file into db. Returns number of records loaded, or -1 on error */
int load_logs(const char *filename, LogDatabase *db);

/* Print every log in a formatted table */
void print_logs(const LogDatabase *db);

/* Print totals: records, failed events, count per event type */
void print_summary(const LogDatabase *db);

#endif