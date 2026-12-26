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
#include "sandbox.h"
#include "version.h"

enum { MAX_CONN = 64, MAX_UNPROVEN = 16, MAX_UNPROVEN_PER_IP = 2, HANDSHAKE_MS = 5000, MAX_LISTEN = 8 };

struct addr { char host[256]; char port[16]; };

struct peer_ip {
    int family;
    unsigned char addr[16];
};

struct conf {
    int serving;
    struct addr listen, target;
    char keyfile[1024];
    const char *name;                                  /* connect: the key to use */
};

static int chld_pipe[2] = { -1, -1 };

static void on_sigchld(int sig)
{
    int saved = errno;
    char b = 1;
    (void)sig;
    if (chld_pipe[1] >= 0) {
        ssize_t r = write(chld_pipe[1], &b, 1);
        (void)r;
    }
    errno = saved;
}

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
    if (!colon) snprintf(a->host, sizeof a->host, "127.0.0.1");
    else {
        n = (size_t)(colon - s);
        if (n >= 2 && h[0] == '[' && h[n - 1] == ']') { h++; n -= 2; }
        if (n == 0 || n >= sizeof a->host) return -1;
        memcpy(a->host, h, n); a->host[n] = 0;
    }
    h = colon ? colon + 1 : s;                         /* the port */
    n = strlen(h);
    if (n == 0 || n > 5 || strspn(h, "0123456789") != n || atol(h) < 1 || atol(h) > 65535) return -1;
    memcpy(a->port, h, n + 1);
    return 0;
}

static struct addrinfo *lookup(const struct addr *a, int passive)
{
    struct addrinfo hints, *res = NULL;
    const char *host = passive && !strcmp(a->host, "*") ? NULL : a->host;
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    hints.ai_flags = passive ? AI_PASSIVE : 0;
    if (getaddrinfo(host, a->port, &hints, &res) != 0) return NULL;
    return res;
}

/* bind all addresses returned by getaddrinfo (up to cap); returns number of listening sockets */
static int listen_on(const struct addr *a, int *fds, int cap)
{
    struct addrinfo *res = lookup(a, 1), *p;
    int n = 0, one = 1, last_err = 0;
    if (!res) { say("%s: no such address", a->host); return 0; }
    for (p = res; p && n < cap; p = p->ai_next) {
        int fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) { last_err = errno; continue; }
#ifdef IPV6_V6ONLY
        if (p->ai_family == AF_INET6) setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
#endif
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (bind(fd, p->ai_addr, p->ai_addrlen) != 0 || listen(fd, 16) != 0) {
            last_err = errno;
            close(fd);
            continue;
        }
        pump_nonblock(fd);                             /* a client that gives up between poll and accept must not stop the loop */
        fds[n++] = fd;
    }
    freeaddrinfo(res);
    if (n == 0) say("cannot listen on %s:%s: %s", a->host, a->port, strerror(last_err ? last_err : EADDRNOTAVAIL));
    return n;
}

static int dial(const struct addr *a)
{
    struct addrinfo *res = lookup(a, 0), *p;
    long long deadline = pump_now_ms() + HANDSHAKE_MS;
    int fd = -1;
    for (p = res; p && fd < 0; p = p->ai_next) {
        long long left = deadline - pump_now_ms();
        int f, err = 0;
        socklen_t len = sizeof err;
        struct pollfd w;
        if (left <= 0) break;
        if ((fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol)) < 0) continue;
        f = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, f | O_NONBLOCK);
        if (connect(fd, p->ai_addr, p->ai_addrlen) != 0) {
            w.fd = fd; w.events = POLLOUT; w.revents = 0;
            if (errno != EINPROGRESS || poll(&w, 1, (int)left) != 1 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err) {
                close(fd);
                fd = -1;
                continue;
            }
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

static void extract_peer_ip(const struct sockaddr_storage *ss, struct peer_ip *out)
{
    memset(out, 0, sizeof *out);
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)ss;
        out->family = AF_INET;
        memcpy(out->addr, &sin->sin_addr, 4);
    } else if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ss;
        static const unsigned char v4mapped[12] = { 0,0,0,0,0,0,0,0,0,0,0xff,0xff };
        if (memcmp(sin6->sin6_addr.s6_addr, v4mapped, 12) == 0) {
            out->family = AF_INET;
            memcpy(out->addr, sin6->sin6_addr.s6_addr + 12, 4);
        } else {
            out->family = AF_INET6;
            memcpy(out->addr, sin6->sin6_addr.s6_addr, 8);     /* one client usually has a whole /64 */
        }
    }
}

static int peer_ip_eq(const struct peer_ip *a, const struct peer_ip *b)
{
    return a->family != 0 && a->family == b->family && memcmp(a->addr, b->addr, 16) == 0;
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

/* asked while a connection runs: is its key still in the file, unchanged?  The file is read again when changed or modified within the same second. */
struct watch { const char *keyfile; struct keys_conf_key key; struct stat st; time_t read_at; int ok; };

static int still_allowed(void *arg)
{
    struct watch *w = arg;
    struct keys_conf_key k;
    struct stat st;
    time_t now;
    if (stat(w->keyfile, &st) != 0) return 0;
    if (st.st_ino == w->st.st_ino && st.st_size == w->st.st_size &&
        st.st_mtime == w->st.st_mtime && st.st_ctime == w->st.st_ctime &&
        st.st_mtime < w->read_at && st.st_ctime < w->read_at)
        return w->ok;
    now = time(NULL);
    w->st = st;
    w->read_at = now;
    memset(&k, 0, sizeof k);
    w->ok = find_key(w->keyfile, w->key.id, NULL, &k) == 0 && rush_equal(k.secret, w->key.secret, 32);
    rush_wipe(&k, sizeof k);
    return w->ok;
}

/* a process that cannot give up what it should does not go on */
static int confine(const char *promises)
{
    if (sandbox_pledge(promises) == 0) return 0;
    say("pledge: %s", strerror(errno));
    return -1;
}

/* a running tunnel sees the key file and what the resolver reads, and nothing else */
static int hide_files(const char *keyfile)
{
    static const char *const resolver[] = { "/etc/hosts", "/etc/resolv.conf", "/etc/services" };
    size_t i;
    if (sandbox_unveil(keyfile, "r") != 0) { say("unveil %s: %s", keyfile, strerror(errno)); return -1; }
    for (i = 0; i < sizeof resolver / sizeof *resolver; i++)
        if (sandbox_unveil(resolver[i], "r") != 0 && errno != ENOENT) { say("unveil %s: %s", resolver[i], strerror(errno)); return -1; }
    if (sandbox_unveil(NULL, NULL) != 0) { say("unveil: %s", strerror(errno)); return -1; }
    return 0;
}

/* serve: one connection from a client; proven_fd is closed once the client has shown that it holds a key */
static void serve_one(const struct conf *c, int wire, int proven_fd)
{
    unsigned char hello[RUSH_HELLO], reply[RUSH_REPLY], id[RUSH_ID], secret[32], eph[32], first[RUSH_LEN + 1 + RUSH_TAG];
    long long deadline = pump_now_ms() + HANDSHAKE_MS;
    struct watch w;
    RushSession s;
    int known, rc, plain;

    if (confine("stdio rpath inet dns") != 0) return;
    pump_nonblock(wire);
    memset(&w, 0, sizeof w);
    memset(&s, 0, sizeof s);
    w.keyfile = c->keyfile;
    w.ok = 1;
    if (pump_read_by(wire, hello, sizeof hello, deadline) != 0 || rush_hello_id(hello, id) != 0) return;
    w.read_at = time(NULL);
    if (stat(c->keyfile, &w.st) != 0) memset(&w.st, 0, sizeof w.st);
    known = find_key(c->keyfile, id, NULL, &w.key) == 0;
    /* a key that is not known is answered like any other, with a secret nobody holds */
    if (known) memcpy(secret, w.key.secret, 32);
    else if (random_fill(secret, 32) != 0) goto done;
    if (random_fill(eph, 32) != 0) goto done;
    rc = rush_server(hello, secret, eph, reply, &s);
    rush_wipe(eph, sizeof eph); rush_wipe(secret, sizeof secret);
    if (rc != 0 || pump_write_by(wire, reply, sizeof reply, deadline) != 0) goto done;
    if (pump_read_by(wire, first, sizeof first, deadline) != 0 || rush_record_len(first) != 1 || rush_open(&s.recv, first, 1) != 0 ||
        first[RUSH_LEN] != RUSH_REC_PING || !known) {
        say("refused a connection: a key that is not known, or a wrong secret");
        goto done;
    }
    close(proven_fd);
    say("%s connected", w.key.name);
    if ((plain = dial(&c->target)) < 0) { say("cannot reach %s:%s", c->target.host, c->target.port); goto done; }
    if (confine("stdio rpath inet") != 0) { reset_on_close(plain); close(plain); goto done; }   /* inet: for SO_LINGER */
    if (pump(plain, wire, &s, still_allowed, &w) != 0) { reset_on_close(plain); say("%s: the connection was cut off", w.key.name); }
    close(plain);
done:
    rush_wipe(eph, sizeof eph); rush_wipe(secret, sizeof secret);
    rush_wipe(&w, sizeof w); rush_session_wipe(&s);
}

/* connect: one plain connection from this side, carried to the server */
static void connect_one(const struct conf *c, int plain)
{
    unsigned char hello[RUSH_HELLO], reply[RUSH_REPLY], eph[32], first[RUSH_LEN + 1 + RUSH_TAG];
    long long deadline;
    struct keys_conf_key k;
    RushClient cl;
    RushSession s;
    int wire = -1, ok = 0;

    memset(&k, 0, sizeof k);
    memset(&cl, 0, sizeof cl);
    memset(&s, 0, sizeof s);
    if (confine("stdio rpath inet dns") != 0) goto done;
    if (find_key(c->keyfile, NULL, c->name, &k) != 0) { say("no key: %s", c->keyfile); goto done; }
    if ((wire = dial(&c->target)) < 0) { say("cannot reach %s:%s", c->target.host, c->target.port); goto done; }
    if (confine("stdio inet") != 0) goto done;
    pump_nonblock(wire);
    if (random_fill(eph, sizeof eph) != 0) { say("no random bytes"); goto done; }
    deadline = pump_now_ms() + HANDSHAKE_MS;
    rush_client_hello(&cl, k.id, k.secret, eph, hello);
    rush_wipe(eph, sizeof eph);
    if (pump_write_by(wire, hello, sizeof hello, deadline) != 0 || pump_read_by(wire, reply, sizeof reply, deadline) != 0) { say("no answer from the server"); goto done; }
    if (rush_client_finish(&cl, reply, &s) != 0) { say("the server does not accept the key \"%s\"", k.name); goto done; }
    first[RUSH_LEN] = RUSH_REC_PING;
    if (rush_seal(&s.send, first, 1) != 0 || pump_write_by(wire, first, sizeof first, deadline) != 0) { say("no answer from the server"); goto done; }
    ok = pump(plain, wire, &s, NULL, NULL) == 0;
    if (!ok) say("the connection was cut off (a key that the server has removed, or the network)");
done:
    if (!ok) reset_on_close(plain);
    if (wire >= 0) close(wire);
    rush_wipe(eph, sizeof eph);
    rush_wipe(&k, sizeof k); rush_session_wipe(&s); rush_wipe(&cl, sizeof cl);
}

static void reap_children(pid_t *pids, int *pipes, struct peer_ip *peers, int *n)
{
    int i;
    for (i = 0; i < *n; ) {
        if (waitpid(pids[i], NULL, WNOHANG) == pids[i]) {
            if (pipes[i] >= 0) close(pipes[i]);
            (*n)--;
            pids[i] = pids[*n];
            pipes[i] = pipes[*n];
            peers[i] = peers[*n];
        } else i++;
    }
}

static void drain_chld_pipe(void)
{
    char buf[64];
    while (read(chld_pipe[0], buf, sizeof buf) > 0) continue;
}

/* accept and fork.  A child of serve holds the write end of a pipe until its client is proven: the end of file on it is the proof (or the
 * child's death), and until then it counts against MAX_UNPROVEN and MAX_UNPROVEN_PER_IP. */
static int run(const struct conf *c)
{
    pid_t pids[MAX_CONN];
    int pipes[MAX_CONN], ls[MAX_LISTEN], nls, n = 0, i, k;
    struct peer_ip peers[MAX_CONN];
    struct sigaction sa;

    if (pipe(chld_pipe) != 0) { say("pipe: %s", strerror(errno)); return 1; }
    pump_nonblock(chld_pipe[0]);
    pump_nonblock(chld_pipe[1]);
    fcntl(chld_pipe[0], F_SETFD, FD_CLOEXEC);
    fcntl(chld_pipe[1], F_SETFD, FD_CLOEXEC);
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_sigchld;
    sa.sa_flags = SA_RESTART;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGCHLD, &sa, NULL) != 0) { say("sigaction: %s", strerror(errno)); return 1; }

    nls = listen_on(&c->listen, ls, MAX_LISTEN);
    if (nls == 0) return 1;
    if (hide_files(c->keyfile) != 0 || confine("stdio rpath inet dns proc") != 0) return 1;
    say("%s on %s:%s, %s %s:%s", c->serving ? "serving" : "listening", c->listen.host, c->listen.port,
        c->serving ? "passing on to" : "to the server at", c->target.host, c->target.port);
    for (;;) {
        struct pollfd p[MAX_LISTEN + 1 + MAX_CONN];
        reap_children(pids, pipes, peers, &n);
        for (k = 0; k < nls; k++) { p[k].fd = ls[k]; p[k].events = POLLIN; p[k].revents = 0; }
        p[nls].fd = chld_pipe[0]; p[nls].events = POLLIN; p[nls].revents = 0;
        for (i = 0; i < n; i++) { p[nls + 1 + i].fd = pipes[i]; p[nls + 1 + i].events = POLLIN; p[nls + 1 + i].revents = 0; }
        if (poll(p, (nfds_t)(nls + 1 + n), 1000) < 0) { if (errno == EINTR) continue; say("poll: %s", strerror(errno)); return 1; }
        if (p[nls].revents & POLLIN) drain_chld_pipe();
        for (i = 0; i < n; i++)
            if (pipes[i] >= 0 && p[nls + 1 + i].revents) { close(pipes[i]); pipes[i] = -1; }
        reap_children(pids, pipes, peers, &n);
        for (k = 0; k < nls; k++) {
            struct sockaddr_storage ss;
            socklen_t slen = sizeof ss;
            struct peer_ip peer;
            int unproven = 0, same_ip = 0, pfd[2] = { -1, -1 }, fd;
            pid_t pid;
            if (!(p[k].revents & POLLIN)) continue;
            if ((fd = accept(ls[k], (struct sockaddr *)&ss, &slen)) < 0) {
                if (errno != EINTR && errno != ECONNABORTED && errno != EAGAIN && errno != EWOULDBLOCK) { say("accept: %s", strerror(errno)); sleep(1); }
                continue;
            }
            extract_peer_ip(&ss, &peer);
            for (i = 0; i < n; i++) {
                if (pipes[i] >= 0) {
                    unproven++;
                    if (peer_ip_eq(&peers[i], &peer)) same_ip++;
                }
            }
            if (n >= MAX_CONN || unproven >= MAX_UNPROVEN || (c->serving && same_ip >= MAX_UNPROVEN_PER_IP) || (c->serving && pipe(pfd) != 0)) {
                close(fd);
                continue;
            }
            pid = fork();
            if (pid == 0) {
                int j;
                signal(SIGCHLD, SIG_DFL);
                close(chld_pipe[0]); close(chld_pipe[1]);
                for (j = 0; j < nls; j++) close(ls[j]);
                for (j = 0; j < n; j++) if (pipes[j] >= 0) close(pipes[j]);
                if (c->serving) { close(pfd[0]); serve_one(c, fd, pfd[1]); }
                else connect_one(c, fd);
                _exit(0);
            }
            close(fd);
            if (c->serving) close(pfd[1]);
            if (pid < 0) { say("fork: %s", strerror(errno)); if (c->serving) close(pfd[0]); continue; }
            pids[n] = pid; pipes[n] = pfd[0]; peers[n] = peer; n++;
        }
    }
}

static void usage(FILE *f)
{
    fputs("Usage: rushlight serve -l ADDR:PORT -t ADDR:PORT [-k KEYFILE]\n"
          "       rushlight connect -l ADDR:PORT [-t HOST:PORT] [-n NAME] [-k KEYFILE]\n"
          "       rushlight new-key NAME [-s HOST:PORT] [-k KEYFILE]\n"
          "       rushlight add-key FILE|- [-k KEYFILE]\n"
          "       rushlight del-key NAME [-k KEYFILE]\n"
          "       rushlight embed [-n NAME] [-k KEYFILE]\n"
          "An encrypted tunnel that needs no TLS library.\n\n"
          "  serve      take rushlight connections on -l and pass them on in the clear to -t\n"
          "  connect    take plain connections on -l and carry them to the serve at -t\n"
          "  new-key    make a key, add it to the key file and print the copy for the other machine\n"
          "  add-key    add the key of such a copy (- is standard input)\n"
          "  del-key    remove a key from the key file\n"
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
    if (!strcmp(cmd, "new-key") || !strcmp(cmd, "add-key") || !strcmp(cmd, "del-key")) {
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
    if (!strcmp(cmd, "new-key") || !strcmp(cmd, "add-key") || !strcmp(cmd, "del-key")) {
        if (confine("stdio rpath wpath cpath flock fattr chown") != 0) return 1;
    } else if (!strcmp(cmd, "embed") && confine("stdio rpath") != 0) return 1;
    if (!strcmp(cmd, "new-key")) return keys_new(c.keyfile, arg, server) ? 1 : 0;
    if (!strcmp(cmd, "add-key")) return keys_add(c.keyfile, arg) ? 1 : 0;
    if (!strcmp(cmd, "del-key")) return keys_del(c.keyfile, arg) ? 1 : 0;
    if (!strcmp(cmd, "embed")) return keys_embed(c.keyfile, c.name) ? 1 : 0;

    c.serving = !strcmp(cmd, "serve");
    if (keys_read(c.keyfile, &kc) != 0) return 1;
    if (!c.serving) {
        struct keys_conf_key k;
        memset(&k, 0, sizeof k);
        if (find_key(c.keyfile, NULL, c.name, &k) != 0) {
            say(c.name ? "no key of that name in %s" : "%s must hold exactly one key, or choose one with -n", c.keyfile);
            keys_conf_free(&kc);
            return 1;
        }
        if (!target && k.server[0]) {
            static char target_buf[sizeof k.server];
            memcpy(target_buf, k.server, sizeof target_buf);
            target = target_buf;
        }
        rush_wipe(&k, sizeof k);
    }
    keys_conf_free(&kc);
    if (!listen_arg || !target) { usage(stderr); return 2; }
    if (parse_addr(listen_arg, &c.listen) != 0) { say("-l %s: not ADDR:PORT", listen_arg); return 2; }
    if (parse_addr(target, &c.target) != 0) { say("-t %s: not HOST:PORT", target); return 2; }
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stderr, NULL, _IOLBF, 0);
    return run(&c);
}
