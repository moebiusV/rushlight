/*
 * client.c -- client HOST PORT: standard input (up to 16 KiB) to a rushlight server, the answer to standard output.
 * The key is built in; no key file is read.  The server is example server.c or "rushlight serve" (rushlight-examples(7)).
 *
 * Copyright (c) 2026 David Walther.  ISC licence: see COPYING.
 */
#include <netdb.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <key.h>                                    /* made by rushlight embed */
#include "record.h"

static int fail(const char *what)
{
    fprintf(stderr, "client: %s\n", what);
    return 1;
}

int main(int argc, char **argv)
{
    static unsigned char data[RUSH_MAX_DATA];
    unsigned char hello[RUSH_HELLO], reply[RUSH_REPLY], eph[32];
    struct addrinfo hints, *a;
    RushClient c;
    RushSession s;
    size_t n;
    long k;
    int fd;

    if (argc != 3) { fputs("usage: client HOST PORT\n", stderr); return 2; }
    n = fread(data, 1, sizeof data, stdin);
    if (n == sizeof data && getchar() != EOF) return fail("this example sends at most 16 KiB");
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(argv[1], argv[2], &hints, &a) != 0) return fail("no such address");
    fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
    if (fd < 0 || connect(fd, a->ai_addr, a->ai_addrlen) != 0) return fail("cannot connect");
    freeaddrinfo(a);
    if (random32(eph) != 0) return fail("no random bytes");

    rush_client_hello(&c, rush_key_id, rush_key_seed, (uint64_t)time(NULL), eph, hello);
    if (put(fd, hello, sizeof hello) != 0 || get(fd, reply, sizeof reply) != 0) return fail("no answer from the server");
    if (rush_client_finish(&c, reply, &s, NULL) != 0) return fail("wrong key, or the clocks do not agree");
    if (send_record(fd, &s, PING, 0) != 0) return fail("cannot send");     /* proves that we hold the key */
    memcpy(rec + RUSH_LEN + 1, data, n);
    if ((n && send_record(fd, &s, DATA, n) != 0) || send_record(fd, &s, END, 0) != 0) return fail("cannot send");

    while ((k = receive_record(fd, &s)) >= 0 && rec[RUSH_LEN] != END)
        if (rec[RUSH_LEN] == DATA) fwrite(rec + RUSH_LEN + 1, 1, (size_t)k, stdout);
    close(fd);
    if (k < 0) return fail("the answer was cut off");
    return fflush(stdout) != 0;
}
