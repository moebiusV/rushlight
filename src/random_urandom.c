#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include "random.h"

int rush_random_fill(void *p, size_t n)
{
    unsigned char *b = p;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    while (n) {
        ssize_t k = read(fd, b, n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) { close(fd); return -1; }
        b += k; n -= (size_t)k;
    }
    close(fd);
    return 0;
}
