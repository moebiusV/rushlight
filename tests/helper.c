/*
 * helper.c -- what the end to end test needs:  helper echo PORT  echoes every connection until its end;
 * helper send PORT  sends standard input, says it is done, and prints what comes back (exit 1 if the connection is cut off);
 * a PORT with a / in it is the path of a Unix socket, for send and hold.
 * helper hold PORT  opens a TCP connection and waits until the server closes it (exit 0 when closed by peer).
 */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>

static int put(int fd, const char *b, ssize_t n)
{
    while (n > 0) { ssize_t k = write(fd, b, (size_t)n); if (k <= 0) return -1; b += k; n -= k; }
    return 0;
}

int main(int argc, char **argv)
{
    struct sockaddr_in a;
    char b[4096];
    ssize_t n;
    int fd, one = 1;
    if (argc != 3) return 2;
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_IGN);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)atoi(argv[2]));
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if ((fd = socket(strchr(argv[2], '/') ? AF_UNIX : AF_INET, SOCK_STREAM, 0)) < 0) return 2;
    if (!strcmp(argv[1], "echo")) {
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(fd, 8) != 0) return 2;
        for (;;) {
            int c = accept(fd, NULL, NULL);
            if (c < 0) continue;
            if (fork() == 0) {
                while ((n = read(c, b, sizeof b)) > 0) if (put(c, b, n) != 0) break;
                _exit(0);
            }
            close(c);
        }
    }
    if (strchr(argv[2], '/')) {                        /* a Unix socket */
        struct sockaddr_un u;
        memset(&u, 0, sizeof u);
        u.sun_family = AF_UNIX;
        snprintf(u.sun_path, sizeof u.sun_path, "%s", argv[2]);
        if (connect(fd, (struct sockaddr *)&u, sizeof u) != 0) return 1;
    } else if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) return 1;
    if (!strcmp(argv[1], "hold")) {
        while ((n = read(fd, b, sizeof b)) > 0) continue;
        return 0;
    }
    if (fork() == 0) {
        while ((n = read(0, b, sizeof b)) > 0) if (put(fd, b, n) != 0) break;
        shutdown(fd, SHUT_WR);
        _exit(0);
    }
    while ((n = read(fd, b, sizeof b)) > 0) if (put(1, b, n) != 0) return 1;
    return n == 0 ? 0 : 1;
}
