#ifndef DP_REPORT_H
#define DP_REPORT_H

#include "log_parser.h"

/* Console menu for Step 6: runs each dynamic-programming module on the loaded logs
   and prints a readable report (reads its own choices from stdin). */
void dp_menu(const LogDatabase *db);

#endif
