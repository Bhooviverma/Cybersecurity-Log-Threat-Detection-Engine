# Cybersecurity Log Threat Detection Engine

A **Design and Analysis of Algorithms (DAA) PBL project** that applies
classical algorithms to cybersecurity log analysis.

The project reads network/security logs from a CSV file and uses
sorting, searching, string matching, greedy methods, dynamic
programming, graph algorithms, and Huffman coding to detect threats and
analyze security events.

## Features

-   Load and display cybersecurity logs from CSV files
-   Generate dataset summaries
-   Sort logs using **Merge Sort** and **Quick Sort**
-   Search source IP addresses using **Binary Search**
-   Benchmark sorting algorithms
-   Compare algorithm time and space complexities
-   Detect SQL injection patterns using:
    -   Naive String Matching
    -   Knuth-Morris-Pratt (KMP)
    -   Rabin-Karp
-   Detect:
    -   Brute-force login attacks
    -   SQL injection attempts
    -   DDoS activity
-   Generate alerts and prioritize them using a **Greedy strategy**
-   Apply **0/1 Knapsack Dynamic Programming** for optimal alert
    selection
-   Match attack sequences using **Longest Common Subsequence (LCS)**
-   Optimize correlation operations using **Matrix Chain
    Multiplication**
-   Build an **Optimal Binary Search Tree**
-   Analyze attack paths using **Bellman-Ford**, **Floyd-Warshall**, and
    **Dijkstra**
-   Solve an analyst investigation tour using **Held-Karp TSP**
-   Compress log data using **Huffman Coding**
-   Run unit tests for dynamic-programming-related functionality

## Algorithms Used

  -----------------------------------------------------------------------
  Algorithm                           Application in the Project
  ----------------------------------- -----------------------------------
  Merge Sort                          Sorting logs by timestamp, source
                                      IP, or bytes

  Quick Sort                          Alternative log sorting and
                                      benchmarking

  Binary Search                       Finding logs and statistics for a
                                      source IP

  Naive Matching                      SQL injection signature matching

  KMP                                 Efficient SQL injection signature
                                      matching

  Rabin-Karp                          Hash-based SQL injection signature
                                      matching

  Greedy Selection                    Prioritizing alerts under analyst
                                      time constraints

  0/1 Knapsack                        Optimal alert selection within a
                                      time budget

  LCS                                 Matching event sequences with
                                      attack playbooks

  Matrix Chain Multiplication         Optimizing correlation/join order

  Optimal BST                         Optimizing IP lookup based on
                                      access frequency

  Bellman-Ford                        Single-source attack-path analysis

  Floyd-Warshall                      All-pairs attack-path analysis

  Dijkstra                            Shortest attack paths and host
                                      exposure

  Held-Karp TSP                       Optimizing analyst investigation
                                      order

  Huffman Coding                      Lossless compression of security
                                      logs
  -----------------------------------------------------------------------

## Threat Detection

The engine performs a full threat analysis on loaded logs.

### Brute Force

An IP is flagged when it produces at least **5 failed login attempts**.

### SQL Injection

HTTP request payloads are checked for SQL injection signatures using
string-matching algorithms.

### DDoS

A DDoS pattern is detected when at least **8 connection events occur
within a 5-second sliding window**.

These values are defined in `include/threat_detector.h` and can be
changed for experiments or demonstrations.

## Project Structure

``` text
DAA PBL/
├── data/
│   └── sample_logs.csv
├── include/
│   ├── alerts.h
│   ├── benchmark.h
│   ├── dijkstra.h
│   ├── dijkstra_report.h
│   ├── dp.h
│   ├── dp_report.h
│   ├── huffman.h
│   ├── huffman_report.h
│   ├── log_parser.h
│   ├── searching.h
│   ├── sorting.h
│   ├── sqli_detector.h
│   ├── string_match.h
│   └── threat_detector.h
├── src/
│   ├── alerts.c
│   ├── benchmark.c
│   ├── dijkstra.c
│   ├── dijkstra_report.c
│   ├── dp.c
│   ├── dp_report.c
│   ├── huffman.c
│   ├── huffman_report.c
│   ├── log_parser.c
│   ├── main.c
│   ├── searching.c
│   ├── sorting.c
│   ├── sqli_detector.c
│   ├── string_match.c
│   └── threat_detector.c
├── tests/
│   └── test_dp.c
├── build.bat
├── build_tests.bat
└── threat_engine.exe
```

## Requirements

-   Windows, Linux, or macOS for the C backend
-   GCC compiler
-   C11-compatible compiler
-   Command Prompt / PowerShell / terminal

On Windows, GCC can be installed using **MinGW-w64** or a similar GCC
distribution.

## Build and Run

### Windows --- Backend

Open Command Prompt or PowerShell in the project folder and run:

``` bash
gcc -std=c11 -O2 -Iinclude src/alerts.c src/benchmark.c src/dijkstra_report.c src/dijkstra.c src/dp_report.c src/dp.c src/huffman_report.c src/huffman.c src/log_parser.c src/searching.c src/sorting.c src/sqli_detector.c src/string_match.c src/threat_detector.c src/main.c -o threat_engine.exe
```

Then run:

``` bash
threat_engine.exe
```

If an already compiled `threat_engine.exe` is present, you can run it
directly.

> **Note:** The included `build.bat` also references
> `src/dashboard_tui.cpp` and `src/dashboard_gui.cpp`. Those two
> frontend source files are not included in the current project archive,
> so the backend command above is the reliable way to compile this
> version.

### Linux/macOS

``` bash
gcc -std=c11 -O2 -Iinclude \
src/alerts.c src/benchmark.c src/dijkstra_report.c src/dijkstra.c \
src/dp_report.c src/dp.c src/huffman_report.c src/huffman.c \
src/log_parser.c src/searching.c src/sorting.c src/sqli_detector.c \
src/string_match.c src/threat_detector.c src/main.c \
-o threat_engine
```

Run it with:

``` bash
./threat_engine
```

## Using the Program

After starting the application, the main menu provides the following
options:

``` text
1.  Load CSV log file
2.  Display all logs
3.  Show dataset summary
4.  Sort logs (Merge Sort / Quick Sort)
5.  Search logs by IP (Binary Search)
6.  Benchmark sorting algorithms
7.  Show complexity table
8.  Detect SQL injection (Naive / KMP / Rabin-Karp)
9.  Compare string matching algorithms
10. Run full threat analysis
11. Alerts, severity and Greedy prioritisation
12. Dynamic programming
13. Dijkstra shortest attack paths and host exposure
14. Huffman coding
0.  Exit
```

For the included dataset, select **Option 1** and press **Enter**
without entering a filename to load:

``` text
data/sample_logs.csv
```

## Input CSV Format

The expected CSV columns are:

``` text
timestamp,source_ip,dest_ip,event_type,status,port,bytes,payload
```

Example:

``` text
2026-10-20 09:00:01,192.168.1.10,10.0.0.5,LOGIN,SUCCESS,22,512,user=alice
```

The project recognizes log information such as `LOGIN`, `HTTP_REQUEST`,
and `CONNECTION` events together with statuses such as `SUCCESS`,
`FAILED`, and `BLOCKED`.

## Dynamic Programming Module

The Dynamic Programming menu demonstrates several DAA concepts using
cybersecurity scenarios:

1.  **0/1 Knapsack** --- chooses the optimal set of alerts under a
    limited analyst time budget.
2.  **Greedy vs DP** --- compares greedy alert selection with the exact
    DP solution.
3.  **LCS** --- compares event sequences with predefined attack
    playbooks.
4.  **Matrix Chain Multiplication** --- finds an efficient
    correlation/join order.
5.  **Optimal BST** --- creates an efficient lookup structure for
    frequently accessed IPs.
6.  **Bellman-Ford & Floyd-Warshall** --- analyzes attack paths between
    hosts.
7.  **Held-Karp TSP** --- determines an efficient order for
    investigating alerts.

## Dijkstra Module

The Dijkstra module constructs a host graph from the logs and calculates
shortest attack paths.

Edge effort is modeled from event status:

-   `SUCCESS` → cost 1
-   `FAILED` → cost 3
-   `BLOCKED` → cost 5

It also compares heap-based Dijkstra, array-based Dijkstra, and
Bellman-Ford, and ranks host exposure from flagged attackers.

## Huffman Compression

The Huffman module demonstrates lossless compression of log data. It
reports information such as:

-   Original size
-   Compressed payload size
-   Compression ratio
-   Average code length
-   Entropy lower bound
-   Encode/decode time
-   Lossless verification

It can also compare compression strategies and test stress/adversarial
inputs.

## Running Tests

On Windows:

``` bash
build_tests.bat
```

The script compiles `tests/test_dp.c` with the required project modules
and runs the resulting test executable.

## Complexity Highlights

  Algorithm            Typical / Average Time   Extra Space
  -------------------- ------------------------ ----------------------------
  Merge Sort           O(n log n)               O(n)
  Quick Sort           O(n log n)               O(log n) average recursion
  Binary Search        O(log n)                 O(1)
  KMP                  O(n + m)                 O(m)
  Rabin-Karp           O(n + m) average         O(1)
  0/1 Knapsack         O(nW)                    O(nW)
  LCS                  O(nm)                    O(nm)
  Matrix Chain         O(n³)                    O(n²)
  Floyd-Warshall       O(V³)                    O(V²)
  Dijkstra with Heap   O(E log V)               O(V + E)
  Held-Karp TSP        O(2\^k × k²)             O(2\^k × k)
  Huffman Coding       O(n + k log k)           O(k)

## Learning Objectives

This project demonstrates how algorithms studied in **Design and
Analysis of Algorithms** can be mapped to practical cybersecurity
problems. Instead of implementing algorithms only as isolated programs,
the project integrates them into a common log-analysis workflow for
threat detection, prioritization, graph analysis, optimization, and
compression.

## Future Improvements

-   Add a complete graphical dashboard
-   Support live/streaming log input
-   Add more attack signatures and detection rules
-   Export detected alerts and reports
-   Add visualization of attack graphs
-   Support larger real-world cybersecurity datasets
-   Add automated performance charts
-   Expand unit and integration testing

## Author

**Bhoovi Verma**\
B.Tech Computer Science & Engineering

## Academic Context

Developed as a **Design and Analysis of Algorithms (DAA) Project-Based
Learning (PBL)** project.

------------------------------------------------------------------------

If you find this project useful, consider giving the repository a ⭐.
