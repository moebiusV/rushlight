/*
 * fuzz_link.c -- libFuzzer target for the tunnel object (src/link.c):  make fuzz  (needs clang).
 * The harness is the other end.  It holds the key, so that what the fuzzer writes can be sealed into records that open and reach
 * the relay; it can also send any bytes at all, at any point.
 *
 * The first byte chooses: bit 0, the link is the client (else the server); bit 1, start it at the beginning, with no handshake
 * made for it (else it starts relaying, from a copy of a link whose handshake was made once: X25519 is too slow to repeat);
 * bit 2, with bit 1, give the server a good hello first.
 * Then operations, each one byte of what to do, one of length, and that many bytes of data.
 */
#include "rushlight.h"
#include "link.c"
#include <signal.h>

static const uint8_t ID[RUSH_ID] = { 1 }, SEED[32] = { 2 }, RND[32] = { 3 };

/* no system randomness: a run must be repeatable */
int rush_random_fill(void *p, size_t n) { memset(p, 4, n); return 0; }

static int find(void *arg, const uint8_t *id, uint8_t *secret)
{
    (void)arg;
    if (memcmp(id, ID, RUSH_ID) != 0) return -1;
    memcpy(secret, SEED, 32);
    return 0;
}

static rush_link ready[2];                            /* [client]: a link that is relaying, */
static RushSession peer[2];                            /* the other end's keys for it, */
static uint8_t hello[RUSH_HELLO];                      /* and a good hello */

static void put(int fd, const uint8_t *p, size_t n)
{
    ssize_t k = write(fd, p, n);                       /* non-blocking: what does not fit is lost, as on a bad line */
    (void)k;
}

static void drain(int fd)
{
    uint8_t b[4096];
    while (read(fd, b, sizeof b) > 0) continue;
}

/* let the link do what it can */
static int step(rush_link *l)
{
    int i, rc = RUSH_LINK_MORE;
    for (i = 0; i < 4 && rc == RUSH_LINK_MORE; i++) rc = rush_link_step(l);
    return rc;
}

/* make both kinds of link ready, with real handshakes */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    uint8_t msg[128], rec[RUSH_LEN + 1 + RUSH_TAG];
    RushClient c;
    int client, wire[2], plain[2];
    (void)argc; (void)argv;
    signal(SIGPIPE, SIG_IGN);
    for (client = 0; client < 2; client++) {
        RushSession *s = &peer[client];
        rush_link *l;
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, wire) != 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, plain) != 0) abort();
        l = client ? rush_link_client(wire[0], plain[0], ID, SEED) : rush_link_server(wire[0], NULL, find, NULL);
        if (!l) abort();
        if (client) {                                  /* the server's half */
            step(l);
            if (read(wire[1], msg, RUSH_HELLO) != RUSH_HELLO || rush_server(msg, SEED, RND, msg + RUSH_HELLO, s) != 0) abort();
            put(wire[1], msg + RUSH_HELLO, RUSH_REPLY);
            if (step(l) != RUSH_LINK_MORE) abort();
        } else {                                       /* the client's half, and its first record */
            rush_client_hello(&c, ID, SEED, RND, hello);
            put(wire[1], hello, RUSH_HELLO);
            step(l);
            if (read(wire[1], msg, RUSH_REPLY) != RUSH_REPLY || rush_client_finish(&c, msg, s) != 0) abort();
            rec[RUSH_LEN] = RUSH_REC_PING;
            if (rush_seal(&s->send, rec, 1) != 0) abort();
            put(wire[1], rec, sizeof rec);
            if (step(l) != RUSH_LINK_PROVEN) abort();
            rush_link_plain(l, plain[0]);
        }
        if (l->state != RELAY) abort();
        if (client) {                                  /* take its ping, so that the peer's counter agrees */
            if (read(wire[1], rec, sizeof rec) != (ssize_t)sizeof rec || rush_open(&s->recv, rec, 1) != 0) abort();
        }
        ready[client] = *l;
        rush_link_free(l);
        close(wire[0]); close(wire[1]); close(plain[0]); close(plain[1]);
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    int wire[2], plain[2], client, mode, rc = RUSH_LINK_MORE;
    uint8_t buf[RUSH_LEN + 256 + RUSH_TAG];
    rush_link *l;
    RushSession s;

    if (size < 1) return 0;
    mode = data[0]; client = mode & 1;
    data++; size--;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, wire) != 0) return 0;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, plain) != 0) { close(wire[0]); close(wire[1]); return 0; }
    nonblock(wire[1]); nonblock(plain[1]);
    s = peer[client];
    if (mode & 2) {
        l = client ? rush_link_client(wire[0], plain[0], ID, SEED) : rush_link_server(wire[0], NULL, find, NULL);
        if (l && !client && (mode & 4)) { put(wire[1], hello, RUSH_HELLO); step(l); }
    } else if ((l = malloc(sizeof *l)) != NULL) {
        *l = ready[client];
        l->wire = wire[0]; l->plain = plain[0];
        l->last_tx = l->last_rx = l->moved = now_ms();
        nonblock(wire[0]); nonblock(plain[0]);
    }
    if (!l) goto done;

    while (size >= 2 && rc != RUSH_LINK_DONE && rc != RUSH_LINK_FAILED) {
        int op = data[0] % 5, fd[2], events[2];
        size_t n = data[1];
        data += 2; size -= 2;
        if (n > size) n = size;
        if (op == 0) {                                 /* a record that opens, holding these bytes */
            memcpy(buf + RUSH_LEN, data, n);
            if (n && rush_seal(&s.send, buf, n) == 0) put(wire[1], buf, RUSH_LEN + n + RUSH_TAG);
        } else if (op == 1) put(wire[1], data, n);     /* any bytes on the wire */
        else if (op == 2) put(plain[1], data, n);      /* the plain side speaks */
        else if (op == 3) shutdown(plain[1], SHUT_WR);
        else shutdown(wire[1], SHUT_WR);
        data += n; size -= n;
        rush_link_wait(l, fd, events);
        rc = step(l);
        if (rc == RUSH_LINK_PROVEN) { rush_link_plain(l, plain[0]); rc = RUSH_LINK_MORE; }
        drain(wire[1]); drain(plain[1]);
    }
done:
    rush_link_free(l);
    close(wire[0]); close(wire[1]); close(plain[0]); close(plain[1]);
    return 0;
}
