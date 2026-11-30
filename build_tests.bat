@echo off
REM Builds and runs the Step 6 unit tests. Run from the project root.
setlocal
gcc -O2 -Wall -Iinclude tests\test_dp.c src\alerts.c src\dp.c src\log_parser.c src\sqli_detector.c src\string_match.c src\threat_detector.c src\sorting.c src\searching.c -o tests\test_dp.exe || goto :err
tests\test_dp.exe
goto :eof
:err
echo Build failed.
exit /b 1
