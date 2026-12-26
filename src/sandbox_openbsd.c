#include <unistd.h>
#include "sandbox.h"

int sandbox_pledge(const char *promises) { return pledge(promises, NULL); }
int sandbox_unveil(const char *path, const char *permissions) { return unveil(path, permissions); }
