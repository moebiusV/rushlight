/*
 * server.c -- server PORT: on this machine, send each connection its own bytes back, one connection at a time.
 * The key is built in; no key file is read.  The client is example client.c or "rushlight connect" (rushlight-examples(7)).
 *
 * Copyright (c) 2026 David Walther.  ISC licence: see COPYING.
 */
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <key.h>                                    /* made by rushlight embed */
#include "record.h"

enum { WAIT_S = 40 };                              /* a silent peer is dropped; rushlight connect pings every 15 s */

static void serve_one(int fd)
{
    unsigned char hello[RUSH_HELLO], reply[RUSH_REPLY], id[RUSH_ID], eph[32];
    RushSession s;
    long k;

    if (get(fd, hello, sizeof hello) != 0 || rush_hello_id(hello, id) != 0 || memcmp(id, rush_key_id, RUSH_ID) != 0) return;
    if (random32(eph) != 0 || rush_server(hello, rush_key_seed, (uint64_t)time(NULL), eph, reply, &s) != 0) return;
    if (put(fd, reply, sizeof reply) != 0) return;
    if (receive_record(fd, &s) != 0 || rec[RUSH_LEN] != PING) return;          /* not proven, not served */

    while ((k = receive_record(fd, &s)) >= 0 && rec[RUSH_LEN] != END)
        if (rec[RUSH_LEN] == DATA && send_record(fd, &s, DATA, (size_t)k) != 0) return;
    if (k < 0 || send_record(fd, &s, END, 0) != 0) return;
    shutdown(fd, SHUT_WR);
    while (read(fd, rec, sizeof rec) > 0) continue;
}

int main(int argc, char **argv)
{
    struct addrinfo hints, *a;
    struct timeval wait = { WAIT_S, 0 };
    int ls, fd, one = 1;

    if (argc != 2) { fputs("usage: server PORT\n", stderr); return 2; }
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    ls = -1;
    if (getaddrinfo("127.0.0.1", argv[1], &hints, &a) == 0) ls = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
    if (ls < 0 || setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0 || bind(ls, a->ai_addr, a->ai_addrlen) != 0 ||
        listen(ls, 4) != 0) {
        fprintf(stderr, "server: cannot listen on port %s\n", argv[1]);
        return 1;
    }
    freeaddrinfo(a);
    signal(SIGPIPE, SIG_IGN);
    for (;;) {
        if ((fd = accept(ls, NULL, NULL)) < 0) continue;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof wait);
        serve_one(fd);
        close(fd);
    }
}
