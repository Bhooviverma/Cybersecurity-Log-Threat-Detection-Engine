#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "log_parser.h"
#include "sorting.h"
#include "searching.h"
#include "benchmark.h"
#include "sqli_detector.h"
#include "threat_detector.h"
#include "alerts.h"
#include "dp_report.h"
#include "dijkstra_report.h"
#include "huffman_report.h"

#define DEFAULT_FILE "data/sample_logs.csv"

static void print_menu(void)
{
    printf("\n====== Cybersecurity Log Threat Detection Engine ======\n");
    printf("1. Load CSV log file\n");
    printf("2. Display all logs\n");
    printf("3. Show dataset summary\n");
    printf("4. Sort logs (Merge Sort / Quick Sort)\n");
    printf("5. Search logs by IP (Binary Search)\n");
    printf("6. Benchmark sorting algorithms\n");
    printf("7. Show complexity table\n");
    printf("8. Detect SQL injection (Naive / KMP / Rabin-Karp)\n");
    printf("9. Compare string matching algorithms\n");
    printf("10. Run full threat analysis (brute-force / SQLi / DDoS)\n");
    printf("11. Alerts, severity and Greedy prioritisation\n");
    printf("12. Dynamic programming (Knapsack / LCS / Matrix chain / OBST / graphs / TSP)\n");
    printf("13. Dijkstra shortest attack paths and host exposure\n");
    printf("14. Huffman coding (log compression)\n");
    printf("0. Exit\n");
    printf("Enter choice: ");
}

static int ask_number(const char *prompt)
{
    char buffer[128];
    printf("%s", prompt);
    if (fgets(buffer, sizeof(buffer), stdin) == NULL)
        return 0;
    return atoi(buffer);
}

static void ask_text(const char *prompt, char *dest, size_t size)
{
    printf("%s", prompt);
    if (fgets(dest, (int)size, stdin) == NULL)
        dest[0] = '\0';
    dest[strcspn(dest, "\r\n")] = '\0';
}

/* Option 4: sort a COPY of the logs and display it */
static void sort_menu(const LogDatabase *db)
{
    if (db->count == 0)
    {
        printf("No logs loaded. Choose option 1 first.\n");
        return;
    }

    int key_choice = ask_number("Sort by: 1) Timestamp  2) Source IP  3) Bytes : ");
    int algorithm = ask_number("Algorithm: 1) Merge Sort  2) Quick Sort : ");
    if (key_choice < 1 || key_choice > 3 || algorithm < 1 || algorithm > 2)
    {
        printf("Invalid selection.\n");
        return;
    }

    SortKey key = (SortKey)(key_choice - 1);
    LogEntry *copy = clone_entries(db->entries, db->count);
    if (copy == NULL)
    {
        printf("Error: out of memory\n");
        return;
    }

    if (algorithm == 1)
    {
        if (!merge_sort(copy, db->count, key))
        {
            printf("Error: out of memory\n");
            free(copy);
            return;
        }
    }
    else
    {
        quick_sort(copy, db->count, key);
    }

    LogDatabase sorted_view = {copy, db->count, db->count}; /* reuse print_logs */
    print_logs(&sorted_view);
    printf("Sorted correctly: %s\n", is_sorted(copy, db->count, key) ? "YES" : "NO");
    free(copy);
}

/* Option 8: run SQL injection detection with the chosen algorithm */
static void sqli_menu(const LogDatabase *db)
{
    if (db->count == 0)
    {
        printf("No logs loaded. Choose option 1 first.\n");
        return;
    }

    int choice = ask_number("Algorithm: 1) Naive  2) KMP  3) Rabin-Karp : ");
    if (choice < 1 || choice > 3)
    {
        printf("Invalid selection.\n");
        return;
    }

    long comparisons = 0;
    int flagged = scan_sql_injection(db, (MatchAlgorithm)(choice - 1), 1, &comparisons);
    printf("\nSQL injection attempts found: %d  (comparisons used: %ld)\n", flagged, comparisons);
}

int main(void)
{
    LogDatabase db;
    char input[128];
    int running = 1;

    init_database(&db);

    while (running)
    {
        print_menu();
        if (fgets(input, sizeof(input), stdin) == NULL)
            break;

        switch (atoi(input))
        {
        case 1:
            ask_text("Enter CSV file name (press Enter for 'data/sample_logs.csv'): ", input, sizeof(input));
            if (input[0] == '\0')
                strcpy(input, DEFAULT_FILE);
            load_logs(input, &db);
            break;
        case 2:
            print_logs(&db);
            break;
        case 3:
            print_summary(&db);
            break;
        case 4:
            sort_menu(&db);
            break;
        case 5:
            ask_text("Enter source IP to search: ", input, sizeof(input));
            search_ip_report(&db, input);
            break;
        case 6:
            run_sort_benchmark(&db);
            break;
        case 7:
            print_complexity_table();
            break;
        case 8:
            sqli_menu(&db);
            break;
        case 9:
            compare_string_algorithms(&db);
            break;
        case 10:
        {
            ThreatReport report;
            if (analyze_threats(&db, &report))
            {
                print_threat_report(&report);
                free_report(&report);
            }
            break;
        }
        case 11:
        {
            ThreatReport report;
            AlertList alerts;
            if (!analyze_threats(&db, &report))
                break;
            if (generate_alerts(&report, &alerts))
            {
                if (prioritize_alerts(&alerts))
                {
                    print_alerts(&alerts);
                    int budget = ask_number("\nAnalyst time budget in minutes (e.g. 40): ");
                    if (budget > 0)
                        greedy_select(&alerts, budget);
                }
                free_alerts(&alerts);
            }
            free_report(&report);
            break;
        }
        case 12:
            dp_menu(&db);
            break;
        case 13:
            dijkstra_menu(&db);
            break;
        case 14:
            huffman_menu(&db);
            break;
        case 0:
            running = 0;
            break;
        default:
            printf("Invalid choice. Try again.\n");
        }
    }

    free_database(&db);
    printf("Goodbye.\n");
    return 0;
}