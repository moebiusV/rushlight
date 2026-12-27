/*
 * link.c -- a rushlight tunnel as a state machine.  Each direction has its own buffer, so that one that is stuck does not stop the other.
 *
 * Copyright (c) 2026 David Walther.  ISC licence: see COPYING.
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include "random.h"
#include "rushlight.h"
#include "rushlight-link.h"

enum { PING_MS = 15000, IDLE_MS = 45000, DRAIN_MS = 5000, HANDSHAKE_MS = 5000, STALL_MS = 600000,
       FRAME = RUSH_LEN + RUSH_MAX_RECORD + RUSH_TAG };

enum state { C_HELLO, C_REPLY, S_HELLO, S_REPLY, S_PING, S_PROVEN, RELAY, DRAIN, DONE, FAILED };

struct rush_link {
    enum state state;
    int wire, plain;
    rush_find_key find;
    void *arg;
    RushClient client;
    RushSession s;
    long long deadline, last_tx, last_rx, moved;
    int stall_ms;
    int local_eof, eof_sent, remote_eof, plain_shut;
    const char *error;
    size_t outn, outoff;                               /* what is going to the wire */
    size_t got, need;                                  /* what is coming from it */
    const unsigned char *pp;                           /* what of that still goes to the plain side */
    size_t pleft;
    unsigned char out[FRAME], in[FRAME];
};

static long long now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void nonblock(int fd)
{
    int f = fcntl(fd, F_GETFL, 0);
    if (f >= 0) fcntl(fd, F_SETFL, f | O_NONBLOCK);
}

static void linger_reset(int fd, int on)
{
    struct linger l;
    l.l_onoff = on; l.l_linger = 0;
    setsockopt(fd, SOL_SOCKET, SO_LINGER, &l, sizeof l);
}

static int again(void) { return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR; }

static int fail(rush_link *l, const char *why)
{
    l->state = FAILED;
    l->error = why;
    rush_session_wipe(&l->s);
    rush_wipe(&l->client, sizeof l->client);           /* it is still there when the handshake did not finish */
    return RUSH_LINK_FAILED;
}

static rush_link *make(int wire, enum state state)
{
    rush_link *l = calloc(1, sizeof *l);
    if (!l) return NULL;
    l->state = state;
    l->wire = wire;
    l->plain = -1;
    l->error = "";
    l->stall_ms = STALL_MS;
    l->deadline = now_ms() + HANDSHAKE_MS;
    nonblock(wire);
    return l;
}

rush_link *rush_link_client(int wire, int plain, const uint8_t *id, const uint8_t *secret)
{
    unsigned char eph[32];
    rush_link *l = make(wire, C_HELLO);
    if (!l) return NULL;
    if (rush_random_fill(eph, sizeof eph) != 0) { free(l); return NULL; }
    rush_client_hello(&l->client, id, secret, eph, l->out);
    rush_wipe(eph, sizeof eph);
    l->outn = RUSH_HELLO;
    rush_link_plain(l, plain);
    return l;
}

rush_link *rush_link_server(int wire, const uint8_t *hello, rush_find_key find, void *arg)
{
    rush_link *l = make(wire, S_HELLO);
    if (!l) return NULL;
    l->find = find;
    l->arg = arg;
    if (hello) { memcpy(l->in, hello, RUSH_HELLO); l->got = RUSH_HELLO; }
    return l;
}

void rush_link_plain(rush_link *l, int plain)
{
    l->plain = plain;
    nonblock(plain);
    linger_reset(plain, 1);
    if (l->state == S_PROVEN) {
        l->state = RELAY;
        l->got = 0; l->need = RUSH_LEN;
        l->last_tx = l->last_rx = l->moved = now_ms();
    }
}

void rush_link_timeouts(rush_link *l, int handshake_ms, int stall_ms)
{
    l->deadline = now_ms() + handshake_ms;
    l->stall_ms = stall_ms;
}

int rush_link_wait(const rush_link *l, int fd[2], int events[2])
{
    int plain = 0, wire = 0, ms = 1000;
    long long left;
    switch (l->state) {
    case C_HELLO: case S_REPLY: wire = RUSH_LINK_OUT; break;
    case C_REPLY: case S_PING: case DRAIN: wire = RUSH_LINK_IN; break;
    case S_HELLO: if (l->got < RUSH_HELLO) wire = RUSH_LINK_IN; else ms = 0; break;
    case RELAY:
        plain = (l->outoff == l->outn && !l->local_eof ? RUSH_LINK_IN : 0) | (l->pleft ? RUSH_LINK_OUT : 0);
        wire = (l->outoff < l->outn ? RUSH_LINK_OUT : 0) | (!l->pleft ? RUSH_LINK_IN : 0);
        break;
    default: ms = 0; break;
    }
    fd[0] = plain ? l->plain : -1;                     /* a descriptor nothing is wanted of would still report a hang-up, for ever */
    fd[1] = wire ? l->wire : -1;
    events[0] = plain; events[1] = wire;
    if (l->state < S_PROVEN || l->state == DRAIN) {
        left = l->deadline - now_ms();
        if (left < ms) ms = left > 0 ? (int)left : 0;
    }
    return ms;
}

/* read towards need bytes of in; 1 when they are there, 0 not yet, -1 the connection has ended or broken */
static int fill(rush_link *l, size_t need)
{
    ssize_t k;
    if (l->got >= need) return 1;
    k = read(l->wire, l->in + l->got, need - l->got);
    if (k < 0 && again()) return 0;
    if (k <= 0) return -1;
    l->got += (size_t)k;
    return l->got >= need;
}

/* write what is in out; 1 when it has gone, 0 not yet, -1 broken */
static int flush(rush_link *l)
{
    ssize_t k;
    if (l->outoff < l->outn) {
        k = write(l->wire, l->out + l->outoff, l->outn - l->outoff);
        if (k < 0 && again()) return 0;
        if (k <= 0) return -1;
        l->outoff += (size_t)k;
    }
    if (l->outoff < l->outn) return 0;
    l->outoff = l->outn = 0;
    return 1;
}

/* seal the record whose type and data already stand in out */
static int seal(rush_link *l, int type, size_t data)
{
    l->out[RUSH_LEN] = (unsigned char)type;
    if (rush_seal(&l->s.send, l->out, data + 1) != 0) return -1;
    l->outoff = 0;
    l->outn = RUSH_LEN + data + 1 + RUSH_TAG;
    l->last_tx = now_ms();
    return 0;
}

static int answer(rush_link *l)
{
    unsigned char id[RUSH_ID], secret[32], eph[32];
    int rc = -1;
    if (rush_hello_id(l->in, id) != 0 || l->find(l->arg, id, secret) != 0) goto done;
    if (rush_random_fill(eph, sizeof eph) != 0) goto done;
    rc = rush_server(l->in, secret, eph, l->out, &l->s);
done:
    rush_wipe(secret, sizeof secret); rush_wipe(eph, sizeof eph);
    if (rc == 0) { l->outoff = 0; l->outn = RUSH_REPLY; l->got = 0; }
    return rc;
}

/* once both ends are done: say no more, and take what is still coming so that the close does not reset the connection under the last record */
static int finished(rush_link *l)
{
    if (l->remote_eof && !l->pleft && !l->plain_shut) { shutdown(l->plain, SHUT_WR); l->plain_shut = 1; }
    if (!l->eof_sent || l->outoff != l->outn || !l->plain_shut) return 0;
    shutdown(l->wire, SHUT_WR);
    l->state = DRAIN;
    l->deadline = now_ms() + DRAIN_MS;
    return 1;
}

static int relay(rush_link *l)
{
    long long now = now_ms();
    ssize_t k;
    int r;
    if (l->outoff == l->outn) {
        l->outoff = l->outn = 0;
        if (l->local_eof && !l->eof_sent) {
            if (seal(l, RUSH_REC_EOF, 0) != 0) return fail(l, "the record counter is exhausted");
            l->eof_sent = 1;
        } else if (now - l->last_tx >= PING_MS && seal(l, RUSH_REC_PING, 0) != 0) return fail(l, "the record counter is exhausted");
    }
    if (!l->pleft && now - l->last_rx >= IDLE_MS) return fail(l, "nothing heard from the other end");
    if (l->pleft && now - l->moved >= l->stall_ms) return fail(l, "the plain side has stopped taking data");

    if (l->outoff == l->outn && !l->local_eof) {
        k = read(l->plain, l->out + RUSH_LEN + 1, RUSH_MAX_DATA);
        if (k > 0) { if (seal(l, RUSH_REC_DATA, (size_t)k) != 0) return fail(l, "the record counter is exhausted"); }
        else if (k == 0) l->local_eof = 1;
        else if (!again()) return fail(l, "the plain side broke");
    }
    if (l->pleft) {
        k = write(l->plain, l->pp, l->pleft);
        if (k > 0) { l->pp += k; l->pleft -= (size_t)k; l->moved = now; if (!l->pleft) l->last_rx = now; }
        else if (k < 0 && !again()) return fail(l, "the plain side broke");
    }
    if (l->outoff < l->outn && flush(l) < 0) return fail(l, "the connection was cut off");
    if (finished(l)) return RUSH_LINK_MORE;            /* before reading: the other end may close as soon as it has our EOF */
    if (!l->pleft) {                                   /* after the other end's EOF too: its pings show that it is there */
        r = fill(l, l->need);
        if (r < 0) return fail(l, "the connection was cut off");
        if (r > 0 && l->need == RUSH_LEN) {
            long n = rush_record_len(l->in);
            if (n < 1) return fail(l, "a bad record");
            l->need = RUSH_LEN + (size_t)n + RUSH_TAG;
        } else if (r > 0) {
            size_t n = l->need - RUSH_LEN - RUSH_TAG;
            if (rush_open(&l->s.recv, l->in, n) != 0) return fail(l, "a record that does not open");
            l->last_rx = now;
            if (l->in[RUSH_LEN] == RUSH_REC_DATA && !l->remote_eof) { l->pp = l->in + RUSH_LEN + 1; l->pleft = n - 1; l->moved = now; }
            else if (l->in[RUSH_LEN] == RUSH_REC_EOF && !l->remote_eof && n == 1) l->remote_eof = 1;
            else if (!(l->in[RUSH_LEN] == RUSH_REC_PING && n == 1)) return fail(l, "a bad record");
            l->got = 0; l->need = RUSH_LEN;
        }
    }
    finished(l);
    return RUSH_LINK_MORE;
}

int rush_link_step(rush_link *l)
{
    int r;
    ssize_t k;
    if (l->state < S_PROVEN && now_ms() >= l->deadline) return fail(l, "the handshake took too long");
    switch (l->state) {
    case C_HELLO:
        if ((r = flush(l)) < 0) return fail(l, "no answer from the server");
        if (r) l->state = C_REPLY;
        return RUSH_LINK_MORE;
    case C_REPLY:
        if ((r = fill(l, RUSH_REPLY)) < 0) return fail(l, "the server closed the connection: it does not take this key, or it is busy");
        if (!r) return RUSH_LINK_MORE;
        if (rush_client_finish(&l->client, l->in, &l->s) != 0) return fail(l, "the server does not hold this key");
        if (seal(l, RUSH_REC_PING, 0) != 0) return fail(l, "the record counter is exhausted");
        l->state = RELAY;
        l->got = 0; l->need = RUSH_LEN;
        l->last_rx = l->moved = now_ms();
        return RUSH_LINK_MORE;
    case S_HELLO:
        if ((r = fill(l, RUSH_HELLO)) < 0) return fail(l, "the client went away");
        if (!r) return RUSH_LINK_MORE;
        if (answer(l) != 0) return fail(l, "a key that is not known, or a wrong secret");
        l->state = S_REPLY;
        return RUSH_LINK_MORE;
    case S_REPLY:
        if ((r = flush(l)) < 0) return fail(l, "the client went away");
        if (r) l->state = S_PING;
        return RUSH_LINK_MORE;
    case S_PING:
        if ((r = fill(l, RUSH_LEN + 1 + RUSH_TAG)) < 0) return fail(l, "the client did not finish the handshake");
        if (!r) return RUSH_LINK_MORE;
        if (rush_record_len(l->in) != 1 || rush_open(&l->s.recv, l->in, 1) != 0 || l->in[RUSH_LEN] != RUSH_REC_PING)
            return fail(l, "the client did not finish the handshake");
        l->state = S_PROVEN;
        return RUSH_LINK_PROVEN;
    case S_PROVEN: return RUSH_LINK_PROVEN;
    case RELAY: return relay(l);
    case DRAIN:
        k = read(l->wire, l->in, sizeof l->in);
        if ((k > 0 || (k < 0 && again())) && now_ms() < l->deadline) return RUSH_LINK_MORE;
        linger_reset(l->plain, 0);
        l->state = DONE;
        rush_session_wipe(&l->s);
        return RUSH_LINK_DONE;
    case DONE: return RUSH_LINK_DONE;
    default: return RUSH_LINK_FAILED;
    }
}

int rush_link_run(rush_link *l)
{
    for (;;) {
        struct pollfd p[2];
        int fd[2], events[2], i, rc, ms = rush_link_wait(l, fd, events);
        for (i = 0; i < 2; i++) {
            p[i].fd = fd[i];
            p[i].events = (short)((events[i] & RUSH_LINK_IN ? POLLIN : 0) | (events[i] & RUSH_LINK_OUT ? POLLOUT : 0));
            p[i].revents = 0;
        }
        if (poll(p, 2, ms) < 0 && errno != EINTR) return fail(l, "poll failed");
        if ((rc = rush_link_step(l)) != RUSH_LINK_MORE) return rc;
    }
}

const char *rush_link_error(const rush_link *l) { return l->error; }

void rush_link_free(rush_link *l)
{
    if (!l) return;
    rush_wipe(l, sizeof *l);
    free(l);
}
