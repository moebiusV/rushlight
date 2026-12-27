#include <stdlib.h>
#include "random.h"

int rush_random_fill(void *p, size_t n) { arc4random_buf(p, n); return 0; }
