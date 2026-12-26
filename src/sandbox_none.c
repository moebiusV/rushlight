#include "sandbox.h"

int sandbox_pledge(const char *promises) { (void)promises; return 0; }
int sandbox_unveil(const char *path, const char *permissions) { (void)path; (void)permissions; return 0; }
