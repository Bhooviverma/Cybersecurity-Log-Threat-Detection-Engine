@echo off
echo ===================================================
echo [1/3] Compiling C Threat Engine Backend...
echo ===================================================

if exist threat_engine.exe del threat_engine.exe
if exist dashboard_gui.exe del dashboard_gui.exe
if exist dashboard_tui.exe del dashboard_tui.exe

gcc -std=c11 -O2 -I./include ^
src/alerts.c ^
src/benchmark.c ^
src/dijkstra_report.c ^
src/dijkstra.c ^
src/dp_report.c ^
src/dp.c ^
src/huffman_report.c ^
src/huffman.c ^
src/log_parser.c ^
src/searching.c ^
src/sorting.c ^
src/sqli_detector.c ^
src/string_match.c ^
src/threat_detector.c ^
src/main.c ^
-o threat_engine.exe

if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] C Backend compilation failed!
    pause
    exit /b %ERRORLEVEL%
)

echo ===================================================
echo [2/3] Compiling C++ Frontends (TUI + Win32 GUI)...
echo ===================================================

g++ -std=c++17 -O2 src/dashboard_tui.cpp -o dashboard_tui.exe
g++ -std=c++17 -O2 src/dashboard_gui.cpp -lgdi32 -o dashboard_gui.exe

echo ===================================================
echo [3/3] Running Engine & Launching C++ Frontend...
echo ===================================================

threat_engine.exe
dashboard_tui.exe
start dashboard_gui.exe
pause
