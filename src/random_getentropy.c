#include <unistd.h>
#include <sys/types.h>
#include <sys/random.h>
#include "random.h"

int rush_random_fill(void *p, size_t n) { return getentropy(p, n) == 0 ? 0 : -1; }
