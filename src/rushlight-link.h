/*
 * rushlight-link.h -- a rushlight tunnel as an object: the handshake, then the bytes both ways (rushlight-link.h(3)).
 *
 * Copyright (c) 2026 David Walther.  ISC licence: see COPYING.
 *
 * Each link holds all of its own state, and no call blocks except rush_link_run, so one program can have as many as it likes, as client,
 * server or both.  The descriptors are sockets that the caller made and that the caller closes.  Ignore SIGPIPE.
 */
#ifndef RUSH_LINK_H
#define RUSH_LINK_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct rush_link rush_link;

enum { RUSH_LINK_FAILED = -1, RUSH_LINK_MORE = 0, RUSH_LINK_PROVEN = 1, RUSH_LINK_DONE = 2 };     /* from step and run */
enum { RUSH_LINK_IN = 1, RUSH_LINK_OUT = 2 };                                                     /* from wait */

/* the server's keys: put the 32 bytes of the key with this 8 byte id into secret and return 0, or return -1 */
typedef int (*rush_find_key)(void *arg, const uint8_t *id, uint8_t *secret);

/* a client: wire is connected to the server, plain is what to carry.  NULL if there is no memory or no random bytes. */
rush_link *rush_link_client(int wire, int plain, const uint8_t *id, const uint8_t *secret);
/* a server: wire is an accepted connection.  hello is NULL, or the hello if the caller has read it from wire already. */
rush_link *rush_link_server(int wire, const uint8_t *hello, rush_find_key find, void *arg);
/* a server, after RUSH_LINK_PROVEN: what to carry the client's bytes to */
void rush_link_plain(rush_link *l, int plain);
/* how long the handshake may take (5 s), and how long the plain side may take no data (10 min), in milliseconds */
void rush_link_timeouts(rush_link *l, int handshake_ms, int stall_ms);

/* what to poll for before the next step: up to two descriptors and their events (a descriptor of -1 is not wanted).  The return value is
 * the most milliseconds to wait. */
int rush_link_wait(const rush_link *l, int fd[2], int events[2]);
/* do what can be done now */
int rush_link_step(rush_link *l);
/* wait and step until something other than RUSH_LINK_MORE */
int rush_link_run(rush_link *l);
/* why it failed */
const char *rush_link_error(const rush_link *l);
/* wipe and free.  Unless the link reached RUSH_LINK_DONE, closing the plain socket then resets it, so that a cut transfer cannot pass for
 * a whole one (a Unix socket has no reset). */
void rush_link_free(rush_link *l);

#ifdef __cplusplus
}
#endif

#endif
