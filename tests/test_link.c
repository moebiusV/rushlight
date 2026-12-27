/*
 * test_link.c -- many links in one process, each on its own; a key that is not known; and a plain side that stops taking data.
 *
 * Copyright (c) 2026 David Walther.  ISC licence: see COPYING.
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include "rushlight-link.h"

enum { N = 12, BULK = 300000 };

static int checks, fails;
static void check(int ok, const char *what) { checks++; if (!ok) { fails++; printf("FAIL: %s\n", what); } }

/* each tunnel has a key of its own; the server's table is looked up by id */
static int find(void *arg, const uint8_t *id, uint8_t *secret)
{
    (void)arg;
    if (id[0] >= N) return -1;
    memset(secret, 100 + id[0], 32);
    return 0;
}

struct tunnel {
    rush_link *c, *s;
    int app[2], wire[2], svc[2];                       /* app[0] is the test's end, svc[1] too */
    int crc, src;
    size_t sent, got;
};

static void pair(int fd[2])
{
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) != 0) { perror("socketpair"); _exit(2); }
    fcntl(fd[0], F_SETFL, O_NONBLOCK);
    fcntl(fd[1], F_SETFL, O_NONBLOCK);
}

static void open_tunnel(struct tunnel *t, int i)
{
    uint8_t id[8] = { 0 }, secret[32];
    memset(t, 0, sizeof *t);
    id[0] = (uint8_t)i;
    memset(secret, 100 + i, 32);
    pair(t->app); pair(t->wire); pair(t->svc);
    t->c = rush_link_client(t->wire[0], t->app[1], id, secret);
    t->s = rush_link_server(t->wire[1], NULL, find, NULL);
}

static void close_tunnel(struct tunnel *t)
{
    rush_link_free(t->c); rush_link_free(t->s);
    close(t->app[0]); close(t->app[1]); close(t->wire[0]); close(t->wire[1]); close(t->svc[0]); close(t->svc[1]);
}

/* one turn of every link */
static void turn(struct tunnel *t, int n)
{
    struct pollfd p[N * 4];
    int i, j, np = 0, fd[2], ev[2];
    for (i = 0; i < n; i++)
        for (j = 0; j < 2; j++) {
            rush_link *l = j ? t[i].s : t[i].c;
            int k;
            rush_link_wait(l, fd, ev);
            for (k = 0; k < 2; k++) {
                p[np].fd = fd[k];
                p[np].events = (short)((ev[k] & RUSH_LINK_IN ? POLLIN : 0) | (ev[k] & RUSH_LINK_OUT ? POLLOUT : 0));
                np++;
            }
        }
    poll(p, (nfds_t)np, 10);
    for (i = 0; i < n; i++) {
        if (t[i].crc != RUSH_LINK_DONE && t[i].crc != RUSH_LINK_FAILED) t[i].crc = rush_link_step(t[i].c);
        if (t[i].src != RUSH_LINK_DONE && t[i].src != RUSH_LINK_FAILED) t[i].src = rush_link_step(t[i].s);
        if (t[i].src == RUSH_LINK_PROVEN) { rush_link_plain(t[i].s, t[i].svc[0]); t[i].src = RUSH_LINK_MORE; }
    }
}

static void many(void)
{
    static struct tunnel t[N];
    static unsigned char buf[4096];
    int i, rounds, done = 0, wrong = 0;
    for (i = 0; i < N; i++) open_tunnel(&t[i], i);
    for (rounds = 0; rounds < 20000 && done < N; rounds++) {
        turn(t, N);
        for (i = 0, done = 0; i < N; i++) {
            ssize_t k;
            if (t[i].sent < BULK) {                    /* every tunnel carries bytes of its own */
                size_t want = BULK - t[i].sent < sizeof buf ? BULK - t[i].sent : sizeof buf;
                memset(buf, 'a' + i, want);
                if ((k = write(t[i].app[0], buf, want)) > 0) t[i].sent += (size_t)k;
                if (t[i].sent == BULK) shutdown(t[i].app[0], SHUT_WR);
            }
            while ((k = read(t[i].svc[1], buf, sizeof buf)) > 0) {
                ssize_t x;
                for (x = 0; x < k; x++) if (buf[x] != 'a' + i) wrong = 1;
                t[i].got += (size_t)k;
            }
            if (k == 0) shutdown(t[i].svc[1], SHUT_WR);
            if (t[i].crc == RUSH_LINK_DONE && t[i].src == RUSH_LINK_DONE) done++;
        }
    }
    check(done == N, "a dozen tunnels in one process all end well");
    for (i = 0; i < N && t[i].got == BULK; i++) continue;
    check(i == N && !wrong, "each carries its own bytes and no other's");
    for (i = 0; i < N; i++) close_tunnel(&t[i]);
}

static void refused(void)
{
    struct tunnel t;
    int rounds;
    open_tunnel(&t, N);                                /* an id the server does not have */
    for (rounds = 0; rounds < 1000 && (t.crc != RUSH_LINK_FAILED || t.src != RUSH_LINK_FAILED); rounds++) {
        turn(&t, 1);
        if (t.src == RUSH_LINK_FAILED) shutdown(t.wire[1], SHUT_RDWR);
    }
    check(t.crc == RUSH_LINK_FAILED && t.src == RUSH_LINK_FAILED, "an unknown key is refused");
    check(strstr(rush_link_error(t.s), "not known") != NULL, "and the server says why");
    close_tunnel(&t);
}

static void stalled(void)
{
    static unsigned char buf[4096];
    struct tunnel t;
    time_t start = time(NULL);
    open_tunnel(&t, 0);
    rush_link_timeouts(t.s, 5000, 1000);
    while (t.src != RUSH_LINK_FAILED && time(NULL) - start < 20) {
        turn(&t, 1);
        if (write(t.app[0], buf, sizeof buf) < 0 && errno != EAGAIN) break;    /* nothing ever reads svc[1] */
    }
    check(t.src == RUSH_LINK_FAILED && strstr(rush_link_error(t.s), "stopped taking") != NULL, "a stuck plain side is cut off");
    close_tunnel(&t);
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    alarm(60);
    many();
    refused();
    stalled();
    printf("%d checks, %d failed\n", checks, fails);
    return fails != 0;
}
