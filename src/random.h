/*
 * random.h -- random bytes from the system.  configure picks one of random_*.c.
 */
#ifndef RANDOM_H
#define RANDOM_H

#include <stddef.h>

/* fill p with n (at most 256) random bytes; 0, or -1 when the system gives none */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((visibility("hidden")))                  /* the library's own: not part of its interface */
#endif
int rush_random_fill(void *p, size_t n);

#endif
