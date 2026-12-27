/*
 * pump.c -- the two directions of a connection, each with its own buffer, so that one that is stuck does not stop the other.
 *
 * Copyright (c) 2026 David Walther.  ISC licence: see COPYING.
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include "pump.h"

enum { PING_MS = 15000, IDLE_MS = 45000, CHECK_MS = 5000, DRAIN_MS = 5000,
       FRAME = RUSH_LEN + RUSH_MAX_RECORD + RUSH_TAG };

long long pump_now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int wait_for(int fd, short ev, long long deadline)
{
    for (;;) {
        struct pollfd p;
        long long left = deadline - pump_now_ms();
        int r;
        if (left <= 0) return -1;
        p.fd = fd; p.events = ev; p.revents = 0;
        r = poll(&p, 1, (int)left);
        if (r > 0) return 0;
        if (r == 0 || errno != EINTR) return -1;
    }
}

int pump_read_by(int fd, unsigned char *b, size_t n, long long deadline)
{
    while (n) {
        ssize_t k;
        if (wait_for(fd, POLLIN, deadline) != 0) return -1;
        k = read(fd, b, n);
        if (k < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (k <= 0) return -1;
        b += k; n -= (size_t)k;
    }
    return 0;
}

int pump_write_by(int fd, const unsigned char *b, size_t n, long long deadline)
{
    while (n) {
        ssize_t k;
        if (wait_for(fd, POLLOUT, deadline) != 0) return -1;
        k = write(fd, b, n);
        if (k < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (k <= 0) return -1;
        b += k; n -= (size_t)k;
    }
    return 0;
}

void pump_nonblock(int fd)
{
    int f = fcntl(fd, F_GETFL, 0);
    if (f >= 0) fcntl(fd, F_SETFL, f | O_NONBLOCK);
}

/* seal the record whose type and data already stand in buf; its length on the wire, or 0 on error */
static size_t seal(RushSession *s, unsigned char *buf, int type, size_t data)
{
    buf[RUSH_LEN] = (unsigned char)type;
    if (rush_seal(&s->send, buf, data + 1) != 0) return 0;
    return RUSH_LEN + data + 1 + RUSH_TAG;
}

int pump(int plain, int wire, RushSession *s, long long stall_ms, int (*allowed)(void *), void *arg)
{
    static unsigned char out[FRAME], in[FRAME];
    size_t outn = 0, outoff = 0;                       /* the record going to the wire */
    size_t got = 0, need = RUSH_LEN;                   /* the record coming from it */
    const unsigned char *pp = NULL;                    /* what of it still goes to the plain side */
    size_t pleft = 0;
    int local_eof = 0, eof_sent = 0, remote_eof = 0, plain_shut = 0, rc = -1;
    long long now = pump_now_ms(), last_tx = now, last_rx = now, last_check = now, moved = now;

    pump_nonblock(plain); pump_nonblock(wire);
    for (;;) {
        struct pollfd p[2];
        ssize_t k;
        now = pump_now_ms();
        if (outoff == outn) {
            outoff = outn = 0;
            if (local_eof && !eof_sent) {
                outn = seal(s, out, RUSH_REC_EOF, 0);
                if (!outn) goto done;
                eof_sent = 1;
            } else if (now - last_tx >= PING_MS) {
                outn = seal(s, out, RUSH_REC_PING, 0);
                if (!outn) goto done;
            }
            if (outn) last_tx = now;
        }
        if (remote_eof && !pleft && !plain_shut) { shutdown(plain, SHUT_WR); plain_shut = 1; }
        if (eof_sent && outoff == outn && plain_shut) break;
        if (!pleft && now - last_rx >= IDLE_MS) goto done;
        if (pleft && now - moved >= stall_ms) goto done;    /* the plain side has stopped taking data */
        if (now - last_check >= CHECK_MS) {
            if (allowed && !allowed(arg)) goto done;
            last_check = now;
        }

        p[0].events = (short)((outoff == outn && !local_eof ? POLLIN : 0) | (pleft ? POLLOUT : 0));
        p[1].events = (short)((outoff < outn ? POLLOUT : 0) | (!pleft ? POLLIN : 0));
        p[0].fd = p[0].events ? plain : -1;            /* a descriptor nothing is wanted of would still report a hang-up, for ever */
        p[1].fd = p[1].events ? wire : -1;
        p[0].revents = p[1].revents = 0;
        if (poll(p, 2, 1000) < 0) { if (errno == EINTR) continue; goto done; }

        if ((p[0].events & POLLIN) && (p[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            k = read(plain, out + RUSH_LEN + 1, RUSH_MAX_DATA);
            if (k > 0) {
                outn = seal(s, out, RUSH_REC_DATA, (size_t)k);
                if (!outn) goto done;
                outoff = 0; last_tx = pump_now_ms();
            } else if (k == 0) local_eof = 1;
            else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) goto done;
        }
        if (pleft && (p[0].revents & (POLLOUT | POLLHUP | POLLERR))) {
            k = write(plain, pp, pleft);
            if (k > 0) { pp += k; pleft -= (size_t)k; moved = pump_now_ms(); if (!pleft) last_rx = moved; }
            else if (k < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) goto done;
        }
        if (outoff < outn && (p[1].revents & (POLLOUT | POLLHUP | POLLERR))) {
            k = write(wire, out + outoff, outn - outoff);
            if (k > 0) outoff += (size_t)k;
            else if (k < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) goto done;
        }
        if ((p[1].events & POLLIN) && !pleft && (p[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            k = read(wire, in + got, need - got);
            if (k == 0) goto done;                     /* cut off before the other end said it was done */
            if (k < 0) { if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue; goto done; }
            got += (size_t)k;
            if (got == RUSH_LEN && need == RUSH_LEN) {
                long n = rush_record_len(in);
                if (n < 1) goto done;
                need = RUSH_LEN + (size_t)n + RUSH_TAG;
            } else if (got == need) {
                size_t n = need - RUSH_LEN - RUSH_TAG;
                if (rush_open(&s->recv, in, n) != 0) goto done;
                last_rx = pump_now_ms();
                if (in[RUSH_LEN] == RUSH_REC_DATA && !remote_eof) { pp = in + RUSH_LEN + 1; pleft = n - 1; moved = last_rx; }
                else if (in[RUSH_LEN] == RUSH_REC_EOF && !remote_eof && n == 1) remote_eof = 1;
                else if (!(in[RUSH_LEN] == RUSH_REC_PING && n == 1)) goto done;
                got = 0; need = RUSH_LEN;
            }
        }
    }
    /* both are done: say no more, and take what is still coming so that the close does not reset the connection under the last record */
    shutdown(wire, SHUT_WR);
    now = pump_now_ms();
    while (wait_for(wire, POLLIN, now + DRAIN_MS) == 0 && read(wire, in, sizeof in) > 0) continue;
    rc = 0;
done:
    rush_wipe(out, sizeof out); rush_wipe(in, sizeof in);
    return rc;
}
