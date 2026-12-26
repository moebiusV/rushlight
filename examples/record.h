/*
 * record.h -- what the example client and server share: reading, writing and random bytes around rushlight.h.
 *
 * Copyright (c) 2026 David Walther.  ISC licence: see COPYING.
 */
#ifndef RECORD_H
#define RECORD_H

#include <stdio.h>
#include <unistd.h>
#include <rushlight.h>

enum { DATA = 0, END = 1, PING = 2 };              /* the first byte of a record (rushlight-protocol(7)) */

/* one record at a time: the type is at rec[RUSH_LEN], the data after it */
static unsigned char rec[RUSH_LEN + RUSH_MAX_RECORD + RUSH_TAG];

static int get(int fd, unsigned char *p, size_t n)
{
    while (n) { ssize_t k = read(fd, p, n); if (k <= 0) return -1; p += k; n -= (size_t)k; }
    return 0;
}

static int put(int fd, const unsigned char *p, size_t n)
{
    while (n) { ssize_t k = write(fd, p, n); if (k <= 0) return -1; p += k; n -= (size_t)k; }
    return 0;
}

/* send the n bytes of data that already stand at rec + RUSH_LEN + 1 */
static int send_record(int fd, RushSession *s, int type, size_t n)
{
    rec[RUSH_LEN] = (unsigned char)type;
    rush_seal(&s->send, rec, n + 1);
    return put(fd, rec, RUSH_LEN + n + 1 + RUSH_TAG);
}

/* the number of data bytes in the next record; -1 if it is not good */
static long receive_record(int fd, RushSession *s)
{
    long n;
    if (get(fd, rec, RUSH_LEN) != 0 || (n = rush_record_len(rec)) < 1) return -1;
    if (get(fd, rec + RUSH_LEN, (size_t)n + RUSH_TAG) != 0 || rush_open(&s->recv, rec, (size_t)n) != 0) return -1;
    return n - 1;
}

static int random32(unsigned char *p)
{
    FILE *f = fopen("/dev/urandom", "rb");
    int ok = f && fread(p, 1, 32, f) == 32;
    if (f) fclose(f);
    return ok ? 0 : -1;
}

#endif
