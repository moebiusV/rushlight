/*
 * pump.h -- carry the bytes of a plain connection through an encrypted one, both ways at once.
 */
#ifndef PUMP_H
#define PUMP_H

#include "rushlight.h"

enum { REC_DATA = 0, REC_EOF = 1, REC_PING = 2 };              /* the first byte of a record's plaintext */

long long pump_now_ms(void);

/* read or write exactly n bytes of a blocking or non-blocking socket before the deadline; 0, or -1 */
int pump_read_by(int fd, unsigned char *b, size_t n, long long deadline);
int pump_write_by(int fd, const unsigned char *b, size_t n, long long deadline);

/* Carry plain <-> wire until both directions have ended (0) or something breaks (-1).  allowed(arg) is asked every few seconds: 0 ends the
 * connection.  Both descriptors are closed by the caller. */
int pump(int plain, int wire, RushSession *s, int (*allowed)(void *), void *arg);

#endif
