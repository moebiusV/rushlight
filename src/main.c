/*
 * main.c -- rushlight: an encrypted tunnel for machines that cannot build a modern TLS stack (rushlight(1)).
 *
 * Copyright (c) 2026 David Walther.  ISC licence: see COPYING.
 *
 * serve takes rushlight connections and passes them on in the clear; connect takes plain connections and carries them to a serve.  A process
 * for each connection, no threads.
 */
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include "keys.h"
#include "pump.h"
#include "random.h"
#include "rushlight.h"
#include "version.h"

enum { MAX_CONN = 64, MAX_UNPROVEN = 8, HANDSHAKE_MS = 5000 };

struct addr { char host[256]; char port[16]; };

struct conf {
    int serving;
    struct addr listen, target;
    char keyfile[1024];
    const char *name;                                  /* connect: the key to use */
};

static void say(const char *fmt, ...)
{
    va_list ap;
    fputs("rushlight: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

/* "host:port", "[address]:port", "*:port" or a port alone (this machine only) */
static int parse_addr(const char *s, struct addr *a)
{
    const char *colon = strrchr(s, ':'), *h = s;
    size_t n;
    if (!colon) { snprintf(a->host, sizeof a->host, "127.0.0.1"); colon = s - 1; }
    else {
        n = (size_t)(colon - s);
        if (n >= 2 && h[0] == '[' && h[n - 1] == ']') { h++; n -= 2; }
        if (n == 0 || n >= sizeof a->host) return -1;
        memcpy(a->host, h, n); a->host[n] = 0;
    }
    n = strlen(colon + 1);
    if (n == 0 || n > 5 || strspn(colon + 1, "0123456789") != n || atol(colon + 1) < 1 || atol(colon + 1) > 65535) return -1;
    memcpy(a->port, colon + 1, n + 1);
    return 0;
}

static struct addrinfo *lookup(const struct addr *a, int passive)
{
    struct addrinfo hints, *res = NULL;
    const char *host = passive && !strcmp(a->host, "*") ? NULL : a->host;
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = host ? AF_UNSPEC : AF_INET;
    hints.ai_flags = passive ? AI_PASSIVE : 0;
    if (getaddrinfo(host, a->port, &hints, &res) != 0) return NULL;
    return res;
}

static int listen_on(const struct addr *a)
{
    struct addrinfo *res = lookup(a, 1);
    int fd = -1, one = 1;
    if (!res) { say("%s: no such address", a->host); return -1; }
    fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0 || bind(fd, res->ai_addr, res->ai_addrlen) != 0 || listen(fd, 16) != 0) {
        say("cannot listen on %s:%s: %s", a->host, a->port, strerror(errno));
        if (fd >= 0) close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static int dial(const struct addr *a)
{
    struct addrinfo *res = lookup(a, 0), *p;
    int fd = -1;
    for (p = res; p && fd < 0; p = p->ai_next) {
        int f, err = 0;
        socklen_t len = sizeof err;
        struct pollfd w;
        if ((fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol)) < 0) continue;
        f = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, f | O_NONBLOCK);
        if (connect(fd, p->ai_addr, p->ai_addrlen) != 0) {
            w.fd = fd; w.events = POLLOUT; w.revents = 0;
            if (errno != EINPROGRESS || poll(&w, 1, HANDSHAKE_MS) != 1 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err) { close(fd); fd = -1; continue; }
        }
        fcntl(fd, F_SETFL, f);
    }
    if (res) freeaddrinfo(res);
    return fd;
}

/* a connection that is cut off must not look like one that ended */
static void reset_on_close(int fd)
{
    struct linger l;
    l.l_onoff = 1; l.l_linger = 0;
    setsockopt(fd, SOL_SOCKET, SO_LINGER, &l, sizeof l);
}

/* the key with this id (id not NULL) or this name (name not NULL, or the only key); 0 if it is there */
static int find_key(const char *keyfile, const unsigned char *id, const char *name, struct keys_conf_key *k)
{
    struct keys_conf c;
    size_t i;
    int rc = -1;
    if (keys_read(keyfile, &c) == 0)
        for (i = 0; i < c.nkeys && rc != 0; i++)
            if (id ? !memcmp(c.keys[i].id, id, RUSH_ID) : name ? !strcmp(c.keys[i].name, name) : c.nkeys == 1) { *k = c.keys[i]; rc = 0; }
    keys_conf_free(&c);
    return rc;
}

/* asked while a connection runs: is its key still in the file, unchanged?  The file is read again only when it has changed. */
struct watch { const char *keyfile; struct keys_conf_key key; struct stat st; int ok; };

static int still_allowed(void *arg)
{
    struct watch *w = arg;
    struct keys_conf_key k;
    struct stat st;
    if (stat(w->keyfile, &st) != 0) return 0;
    if (st.st_ino == w->st.st_ino && st.st_size == w->st.st_size && st.st_mtime == w->st.st_mtime && st.st_ctime == w->st.st_ctime) return w->ok;
    w->st = st;
    w->ok = find_key(w->keyfile, w->key.id, NULL, &k) == 0 && rush_equal(k.secret, w->key.secret, 32);
    rush_wipe(&k, sizeof k);
    return w->ok;
}

/* serve: one connection from a client; proven_fd is closed once the client has shown that it holds a key */
static void serve_one(const struct conf *c, int wire, int proven_fd)
{
    unsigned char hello[RUSH_HELLO], reply[RUSH_REPLY], id[RUSH_ID], secret[32], eph[32], first[RUSH_LEN + 1 + RUSH_TAG];
    long long deadline = pump_now_ms() + HANDSHAKE_MS;
    struct watch w;
    RushSession s;
    int known, rc, plain;

    memset(&w, 0, sizeof w);
    w.keyfile = c->keyfile;
    w.ok = 1;
    if (pump_read_by(wire, hello, sizeof hello, deadline) != 0 || rush_hello_id(hello, id) != 0) return;
    if (stat(c->keyfile, &w.st) != 0) memset(&w.st, 0, sizeof w.st);
    known = find_key(c->keyfile, id, NULL, &w.key) == 0;
    /* a key that is not known is answered like any other, with a secret nobody holds */
    if (known) memcpy(secret, w.key.secret, 32);
    else if (random_fill(secret, 32) != 0) return;
    if (random_fill(eph, 32) != 0) return;
    rc = rush_server(hello, secret, (uint64_t)time(NULL), eph, reply, &s);
    rush_wipe(eph, sizeof eph); rush_wipe(secret, sizeof secret);
    if (rc < 0 || pump_write_by(wire, reply, sizeof reply, deadline) != 0) goto done;
    if (rc == 1) { if (known) say("%s: the two clocks are more than %d seconds apart", w.key.name, RUSH_STEP_S * RUSH_SKEW); goto done; }
    if (pump_read_by(wire, first, sizeof first, deadline) != 0 || rush_record_len(first) != 1 || rush_open(&s.recv, first, 1) != 0 ||
        first[RUSH_LEN] != REC_PING || !known) {
        say("refused a connection: a key that is not known, or a wrong secret");
        goto done;
    }
    close(proven_fd);
    say("%s connected", w.key.name);
    if ((plain = dial(&c->target)) < 0) { say("cannot reach %s:%s", c->target.host, c->target.port); goto done; }
    if (pump(plain, wire, &s, still_allowed, &w) != 0) { reset_on_close(plain); say("%s: the connection was cut off", w.key.name); }
    close(plain);
done:
    rush_wipe(&w, sizeof w); rush_wipe(&s, sizeof s);
}

/* connect: one plain connection from this side, carried to the server */
static void connect_one(const struct conf *c, int plain)
{
    unsigned char hello[RUSH_HELLO], reply[RUSH_REPLY], eph[32], first[RUSH_LEN + 1 + RUSH_TAG];
    long long deadline, off = 0;
    struct keys_conf_key k;
    RushClient cl;
    RushSession s;
    int wire = -1, rc, ok = 0;

    if (find_key(c->keyfile, NULL, c->name, &k) != 0) { say("no key: %s", c->keyfile); goto done; }
    if ((wire = dial(&c->target)) < 0) { say("cannot reach %s:%s", c->target.host, c->target.port); goto done; }
    if (random_fill(eph, sizeof eph) != 0) { say("no random bytes"); goto done; }
    deadline = pump_now_ms() + HANDSHAKE_MS;
    rush_client_hello(&cl, k.id, k.secret, (uint64_t)time(NULL), eph, hello);
    rush_wipe(eph, sizeof eph);
    if (pump_write_by(wire, hello, sizeof hello, deadline) != 0 || pump_read_by(wire, reply, sizeof reply, deadline) != 0) { say("no answer from the server"); goto done; }
    rc = rush_client_finish(&cl, reply, &s, &off);
    if (rc < 0) { say("the server does not accept the key \"%s\"", k.name); goto done; }
    if (rc > 0) { say("the clock of this machine is %ld seconds off", (long)-off); goto done; }
    first[RUSH_LEN] = REC_PING;
    rush_seal(&s.send, first, 1);
    if (pump_write_by(wire, first, sizeof first, deadline) != 0) { say("no answer from the server"); goto done; }
    ok = pump(plain, wire, &s, NULL, NULL) == 0;
    if (!ok) say("the connection was cut off (a key that the server has removed, or the network)");
done:
    if (!ok) reset_on_close(plain);
    if (wire >= 0) close(wire);
    rush_wipe(&k, sizeof k); rush_wipe(&s, sizeof s); rush_wipe(&cl, sizeof cl);
}

/* accept and fork.  A child of serve holds the write end of a pipe until its client is proven: the end of file on it is the proof (or the
 * child's death), and until then it counts against MAX_UNPROVEN. */
static int run(const struct conf *c)
{
    pid_t pids[MAX_CONN];
    int pipes[MAX_CONN], n = 0, i, ls;
    if ((ls = listen_on(&c->listen)) < 0) return 1;
    say("%s on %s:%s, %s %s:%s", c->serving ? "serving" : "listening", c->listen.host, c->listen.port,
        c->serving ? "passing on to" : "to the server at", c->target.host, c->target.port);
    for (;;) {
        struct pollfd p[MAX_CONN + 1];
        int unproven = 0, pfd[2] = { -1, -1 }, fd;
        pid_t pid;
        for (i = 0; i < n; ) {
            if (waitpid(pids[i], NULL, WNOHANG) == pids[i]) {
                if (pipes[i] >= 0) close(pipes[i]);
                n--; pids[i] = pids[n]; pipes[i] = pipes[n];
            } else i++;
        }
        p[0].fd = ls; p[0].events = POLLIN; p[0].revents = 0;
        for (i = 0; i < n; i++) { p[i + 1].fd = pipes[i]; p[i + 1].events = POLLIN; p[i + 1].revents = 0; }
        if (poll(p, (nfds_t)n + 1, 1000) < 0) { if (errno == EINTR) continue; say("poll: %s", strerror(errno)); return 1; }
        for (i = 0; i < n; i++)
            if (pipes[i] >= 0 && p[i + 1].revents) { close(pipes[i]); pipes[i] = -1; }
        if (!(p[0].revents & POLLIN)) continue;
        if ((fd = accept(ls, NULL, NULL)) < 0) { if (errno != EINTR && errno != ECONNABORTED) { say("accept: %s", strerror(errno)); sleep(1); } continue; }
        for (i = 0; i < n; i++) unproven += pipes[i] >= 0;
        if (n >= MAX_CONN || unproven >= MAX_UNPROVEN || (c->serving && pipe(pfd) != 0)) { close(fd); continue; }
        pid = fork();
        if (pid == 0) {
            close(ls);
            for (i = 0; i < n; i++) if (pipes[i] >= 0) close(pipes[i]);
            if (c->serving) { close(pfd[0]); serve_one(c, fd, pfd[1]); }
            else connect_one(c, fd);
            _exit(0);
        }
        close(fd);
        if (c->serving) close(pfd[1]);
        if (pid < 0) { say("fork: %s", strerror(errno)); if (c->serving) close(pfd[0]); continue; }
        pids[n] = pid; pipes[n] = pfd[0]; n++;
    }
}

static void usage(FILE *f)
{
    fputs("Usage: rushlight serve -l ADDR:PORT -t ADDR:PORT [-k KEYFILE]\n"
          "       rushlight connect -l ADDR:PORT [-t HOST:PORT] [-n NAME] [-k KEYFILE]\n"
          "       rushlight new-key NAME [-s HOST:PORT] [-k KEYFILE]\n"
          "       rushlight add-key FILE|- [-k KEYFILE]\n"
          "       rushlight embed [-n NAME] [-k KEYFILE]\n"
          "An encrypted tunnel that needs no TLS library.\n\n"
          "  serve      take rushlight connections on -l and pass them on in the clear to -t\n"
          "  connect    take plain connections on -l and carry them to the serve at -t\n"
          "  new-key    make a key, add it to the key file and print the copy for the other machine\n"
          "  add-key    add the key of such a copy (- is standard input)\n"
          "  embed      print a key as C, to build into a program\n\n"
          "  -h, --help     display this help and exit\n"
          "  -V, --version  output version information and exit\n\n"
          "See rushlight(1).  Report bugs at https://github.com/moebiusV/rushlight/issues\n", f);
}

int main(int argc, char **argv)
{
    static struct conf c;
    const char *cmd, *arg = NULL, *listen_arg = NULL, *target = NULL, *server = NULL, *keyfile = NULL;
    struct keys_conf kc;
    int opt;

    if (argc < 2) { usage(stderr); return 2; }
    cmd = argv[1];
    if (!strcmp(cmd, "--help") || !strcmp(cmd, "-h")) { usage(stdout); return 0; }
    if (!strcmp(cmd, "--version") || !strcmp(cmd, "-V")) { printf("rushlight %s\nCopyright (c) 2026 David Walther.  ISC licence.\n", rushlight_version); return 0; }
    argc--; argv++;
    if (!strcmp(cmd, "new-key") || !strcmp(cmd, "add-key")) {
        if (argc < 2 || (argv[1][0] == '-' && argv[1][1])) { usage(stderr); return 2; }
        arg = argv[1];
        argc--; argv++;
    } else if (strcmp(cmd, "serve") && strcmp(cmd, "connect") && strcmp(cmd, "embed")) { usage(stderr); return 2; }
    while ((opt = getopt(argc, argv, "l:t:k:n:s:")) != -1) {
        if (opt == 'l') listen_arg = optarg;
        else if (opt == 't') target = optarg;
        else if (opt == 'k') keyfile = optarg;
        else if (opt == 'n') c.name = optarg;
        else if (opt == 's') server = optarg;
        else { usage(stderr); return 2; }
    }
    if (optind != argc) { usage(stderr); return 2; }
    if (keyfile ? strlen(keyfile) >= sizeof c.keyfile : keys_default_path(c.keyfile, sizeof c.keyfile) != 0) { say("where is the key file?  give -k"); return 2; }
    if (keyfile) snprintf(c.keyfile, sizeof c.keyfile, "%s", keyfile);
    if (!strcmp(cmd, "new-key")) return keys_new(c.keyfile, arg, server) ? 1 : 0;
    if (!strcmp(cmd, "add-key")) return keys_add(c.keyfile, arg) ? 1 : 0;

    if (!strcmp(cmd, "embed")) return keys_embed(c.keyfile, c.name) ? 1 : 0;

    c.serving = !strcmp(cmd, "serve");
    if (keys_read(c.keyfile, &kc) != 0) return 1;
    if (!c.serving) {
        struct keys_conf_key k;
        if (find_key(c.keyfile, NULL, c.name, &k) != 0) {
            say(c.name ? "no key of that name in %s" : "%s must hold exactly one key, or choose one with -n", c.keyfile);
            return 1;
        }
        rush_wipe(&k, sizeof k);
        if (!target && kc.server[0]) target = kc.server;
    }
    if (!listen_arg || !target) { usage(stderr); return 2; }
    if (parse_addr(listen_arg, &c.listen) != 0) { say("-l %s: not ADDR:PORT", listen_arg); return 2; }
    if (parse_addr(target, &c.target) != 0) { say("-t %s: not HOST:PORT", target); return 2; }
    keys_conf_free(&kc);
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stderr, NULL, _IOLBF, 0);
    return run(&c);
}
