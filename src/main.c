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
#include <grp.h>
#include <pwd.h>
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
#include <sys/un.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include "keys.h"
#include "random.h"
#include "rushlight.h"
#include "rushlight-link.h"
#include "sandbox.h"
#include "version.h"

enum { MAX_CONN = 64, MAX_UNPROVEN = 16, MAX_UNPROVEN_PER_IP = 2, MAX_WAITING = 64, SEEN = 1024, HANDSHAKE_MS = 5000, MAX_LISTEN = 8 };
enum { STALL_MS = 600000, CHECK_MS = 5000 };            /* stall: the plain side takes no byte; check: is the key still there? */

/* a TCP address, or a Unix socket: then port is empty and host is its path */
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
    const char *user;                                  /* run as this user once listening */
};

static int chld_pipe[2] = { -1, -1 };
static volatile sig_atomic_t stopping;

static void on_signal(int sig)
{
    int saved = errno;
    char b = 1;
    if (sig != SIGCHLD) stopping = 1;
    if (chld_pipe[1] >= 0) {
        ssize_t r = write(chld_pipe[1], &b, 1);
        (void)r;
    }
    errno = saved;
}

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

static void say(const char *fmt, ...)
{
    va_list ap;
    fputs("rushlight: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

/* A port alone (this machine only), "host:port", "[address]:port" or "*:port" is TCP; anything else is the path of a Unix socket */
static int parse_addr(const char *s, struct addr *a)
{
    const char *colon = strrchr(s, ':'), *h = s;
    size_t n;
    if (strchr(s, '/') || (!colon && s[strspn(s, "0123456789")] != 0)) {
        struct sockaddr_un u;
        if (strlen(s) >= sizeof u.sun_path || strlen(s) >= sizeof a->host) return -1;
        snprintf(a->host, sizeof a->host, "%s", s);
        a->port[0] = 0;
        return 0;
    }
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

static void unix_address(const struct addr *a, struct sockaddr_un *u)
{
    memset(u, 0, sizeof *u);
    u->sun_family = AF_UNIX;
    memcpy(u->sun_path, a->host, strlen(a->host));     /* parse_addr has checked the length */
}

/* a socket that only its owner can use.  One that nothing answers on is left over from an earlier run and is replaced. */
static int listen_unix(const struct addr *a)
{
    struct sockaddr_un u;
    struct stat st;
    mode_t old;
    int fd, rc, err;
    unix_address(a, &u);
    if (lstat(a->host, &st) == 0 && S_ISSOCK(st.st_mode) && (fd = socket(AF_UNIX, SOCK_STREAM, 0)) >= 0) {
        if (connect(fd, (struct sockaddr *)&u, sizeof u) != 0 && errno == ECONNREFUSED) unlink(a->host);
        close(fd);
    }
    if ((fd = socket(AF_UNIX, SOCK_STREAM, 0)) < 0) { say("socket: %s", strerror(errno)); return -1; }
    old = umask(0177);
    rc = bind(fd, (struct sockaddr *)&u, sizeof u);
    err = errno;
    umask(old);
    if (rc == 0 && listen(fd, 16) == 0) { nonblock(fd); return fd; }
    say("cannot listen on %s: %s", a->host, strerror(rc ? err : errno));
    close(fd);
    return -1;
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
        nonblock(fd);                             /* a client that gives up between poll and accept must not stop the loop */
        fds[n++] = fd;
    }
    freeaddrinfo(res);
    if (n == 0) say("cannot listen on %s:%s: %s", a->host, a->port, strerror(last_err ? last_err : EADDRNOTAVAIL));
    return n;
}

static int dial(const struct addr *a)
{
    struct addrinfo *res, *p;
    long long deadline = now_ms() + HANDSHAKE_MS;
    int fd = -1;
    if (!a->port[0]) {
        struct sockaddr_un u;
        unix_address(a, &u);
        if ((fd = socket(AF_UNIX, SOCK_STREAM, 0)) >= 0 && connect(fd, (struct sockaddr *)&u, sizeof u) != 0) { close(fd); fd = -1; }
        return fd;
    }
    res = lookup(a, 0);
    for (p = res; p && fd < 0; p = p->ai_next) {
        long long left = deadline - now_ms();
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

/* a connection that is cut off must not look like one that ended: rush_link clears this when both directions have ended */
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

/* what a process that dials needs: a Unix socket is a promise of its own */
static const char *dialing(const struct conf *c)
{
    return c->target.port[0] ? "stdio rpath inet dns" : "stdio rpath inet unix";
}

/* become this user and its group, and no other; -1 if that cannot be done */
static int drop_to(const char *user)
{
    struct passwd *pw = getpwnam(user);
    gid_t gid;
    uid_t uid;
    if (!pw) { say("-u %s: no such user", user); return -1; }
    gid = pw->pw_gid; uid = pw->pw_uid;
    /* already that user: there is nothing to give up, and setgroups would be refused */
    if (uid != 0 && getuid() == uid && geteuid() == uid && getgid() == gid && getegid() == gid) return 0;
    if (setgroups(1, &gid) != 0 || setgid(gid) != 0 || setuid(uid) != 0) { say("-u %s: %s", user, strerror(errno)); return -1; }
    return 0;
}

/* carry a link to its end.  allowed(arg) is asked every few seconds: 0 ends it.  0 if both directions ended well. */
static int carry(rush_link *l, int (*allowed)(void *), void *arg, const char **why)
{
    long long checked = now_ms();
    for (;;) {
        struct pollfd p[2];
        int fd[2], events[2], i, rc, ms = rush_link_wait(l, fd, events);
        for (i = 0; i < 2; i++) {
            p[i].fd = fd[i];
            p[i].events = (short)((events[i] & RUSH_LINK_IN ? POLLIN : 0) | (events[i] & RUSH_LINK_OUT ? POLLOUT : 0));
            p[i].revents = 0;
        }
        if (poll(p, 2, ms) < 0 && errno != EINTR) { *why = "poll failed"; return -1; }
        if (allowed && now_ms() - checked >= CHECK_MS) {
            if (!allowed(arg)) { *why = "its key is gone"; return -1; }
            checked = now_ms();
        }
        rc = rush_link_step(l);
        if (rc == RUSH_LINK_DONE) return 0;
        if (rc == RUSH_LINK_FAILED) { *why = rush_link_error(l); return -1; }
    }
}

static int watched_key(void *arg, const uint8_t *id, uint8_t *secret)
{
    const struct watch *w = arg;
    if (memcmp(id, w->key.id, RUSH_ID) != 0) return -1;
    memcpy(secret, w->key.secret, 32);
    return 0;
}

/* serve: one connection whose hello has been checked; proven_fd is closed once the client has shown that the hello was not a repeat */
static void serve_one(const struct conf *c, int wire, int proven_fd, const unsigned char *hello, const struct keys_conf_key *key,
                      long long deadline)
{
    struct watch w;
    rush_link *l = NULL;
    const char *why = "";
    long long left = deadline - now_ms();
    int plain = -1;

    if (confine(dialing(c)) != 0) return;
    memset(&w, 0, sizeof w);
    w.keyfile = c->keyfile;
    w.key = *key;
    w.ok = 1;
    w.read_at = time(NULL);
    if (stat(c->keyfile, &w.st) != 0) memset(&w.st, 0, sizeof w.st);
    if (!(l = rush_link_server(wire, hello, watched_key, &w))) goto done;
    rush_link_timeouts(l, left > 0 ? (int)left : 0, STALL_MS);
    if (rush_link_run(l) != RUSH_LINK_PROVEN) {
        say("refused a connection: %s: %s", w.key.name, rush_link_error(l));
        goto done;
    }
    close(proven_fd);
    say("%s connected", w.key.name);
    if ((plain = dial(&c->target)) < 0) { say("cannot reach %s:%s", c->target.host, c->target.port); goto done; }
    rush_link_plain(l, plain);
    if (confine("stdio rpath inet") != 0) goto done;   /* inet: for SO_LINGER */
    if (carry(l, still_allowed, &w, &why) != 0) say("%s: the connection was cut off: %s", w.key.name, why);
done:
    rush_link_free(l);
    if (plain >= 0) close(plain);
    rush_wipe(&w, sizeof w);
}

/* connect: one plain connection from this side, carried to the server */
static void connect_one(const struct conf *c, int plain)
{
    struct keys_conf_key k;
    rush_link *l = NULL;
    const char *why = "";
    int wire = -1;

    memset(&k, 0, sizeof k);
    reset_on_close(plain);                             /* until it has ended well, it is cut off */
    if (confine(dialing(c)) != 0) return;
    if (find_key(c->keyfile, NULL, c->name, &k) != 0) { say("no key: %s", c->keyfile); goto done; }
    if ((wire = dial(&c->target)) < 0) { say("cannot reach %s:%s", c->target.host, c->target.port); goto done; }
    if (confine("stdio inet") != 0) goto done;
    l = rush_link_client(wire, plain, k.id, k.secret);
    rush_wipe(k.secret, sizeof k.secret);              /* the handshake has it now; nothing here reads it again */
    if (!l) { say("no random bytes, or no memory"); goto done; }
    if (carry(l, NULL, NULL, &why) != 0) say("the connection with key \"%s\" failed: %s", k.name, why);
done:
    rush_link_free(l);
    if (wire >= 0) close(wire);
    rush_wipe(&k, sizeof k);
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

/* what a new child must undo of its parent */
static void become_child(const sigset_t *before, const int *ls, int nls, const int *pipes, int n)
{
    int j;
    signal(SIGCHLD, SIG_DFL); signal(SIGTERM, SIG_DFL); signal(SIGINT, SIG_DFL);
    sigprocmask(SIG_SETMASK, before, NULL);
    close(chld_pipe[0]); close(chld_pipe[1]);
    for (j = 0; j < nls; j++) close(ls[j]);
    for (j = 0; j < n; j++) if (pipes[j] >= 0) close(pipes[j]);
}

/* A connection to serve that has not yet sent a whole hello.  It costs a descriptor and this, and no process. */
struct waiting {
    int fd;
    size_t got;
    long long deadline;
    struct peer_ip peer;
    unsigned char hello[RUSH_HELLO];
};

/* the public keys of the hellos that have been taken, so that a repeated one is refused while it is remembered */
struct seen { unsigned char e[SEEN][32]; size_t next, used; };

static int repeated(struct seen *seen, const unsigned char *hello)
{
    const unsigned char *e = hello + 5 + RUSH_ID;
    size_t i;
    for (i = 0; i < seen->used; i++)
        if (!memcmp(seen->e[i], e, 32)) return 1;
    memcpy(seen->e[seen->next], e, 32);
    seen->next = (seen->next + 1) % SEEN;
    if (seen->used < SEEN) seen->used++;
    return 0;
}

/* read what there is of a hello; 1 when it is whole, -1 when the connection is no good */
static int hear(struct waiting *q)
{
    ssize_t k = read(q->fd, q->hello + q->got, sizeof q->hello - q->got);
    if (k < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
    if (k <= 0) return -1;
    q->got += (size_t)k;
    return q->got == sizeof q->hello;
}

/* serve checks each hello here and gives only a good one a process.  Such a child holds the write end of a pipe until its client has sent
 * the first record: the end of file on it is the proof (or the child's death), and until then it counts against MAX_UNPROVEN.  Those still
 * waiting and those not yet proven count against MAX_UNPROVEN_PER_IP; when the waiting places are full the oldest makes room. */
static int run(const struct conf *c)
{
    pid_t pids[MAX_CONN];
    int pipes[MAX_CONN], ls[MAX_LISTEN], nls, n = 0, i, k;
    struct peer_ip peers[MAX_CONN];
    static struct waiting queue[MAX_WAITING];           /* in order of arrival */
    static struct seen seen;
    int nq = 0;
    struct sigaction sa;
    sigset_t stops, before;
    int local = !c->listen.port[0];

    if (pipe(chld_pipe) != 0) { say("pipe: %s", strerror(errno)); return 1; }
    nonblock(chld_pipe[0]);
    nonblock(chld_pipe[1]);
    fcntl(chld_pipe[0], F_SETFD, FD_CLOEXEC);
    fcntl(chld_pipe[1], F_SETFD, FD_CLOEXEC);
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sa.sa_flags = SA_RESTART;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGCHLD, &sa, NULL) != 0 || sigaction(SIGTERM, &sa, NULL) != 0 || sigaction(SIGINT, &sa, NULL) != 0) { say("sigaction: %s", strerror(errno)); return 1; }

    sigemptyset(&stops);
    sigaddset(&stops, SIGTERM);
    sigaddset(&stops, SIGINT);

    /* a port is bound while still privileged; a Unix socket is made as the user, so that it is theirs */
    if (local) {
        if (c->user && drop_to(c->user) != 0) return 1;
        nls = (ls[0] = listen_unix(&c->listen)) >= 0;
    } else nls = listen_on(&c->listen, ls, MAX_LISTEN);
    if (nls == 0) return 1;
    if (c->user && !local && drop_to(c->user) != 0) return 1;
    if (c->user) {                                     /* fail now, not at the first client, if that user cannot read the keys */
        struct keys_conf kc;
        if (keys_read(c->keyfile, &kc) != 0) return 1;
        keys_conf_free(&kc);
    }
    if (!c->target.port[0] && sandbox_unveil(c->target.host, "rw") != 0) { say("unveil %s: %s", c->target.host, strerror(errno)); return 1; }
    if (hide_files(c->keyfile) != 0) return 1;
    if (confine(c->target.port[0] ? "stdio rpath inet dns unix proc" : "stdio rpath inet unix proc") != 0) return 1;
    say("%s on %s%s%s, %s %s%s%s", c->serving ? "serving" : "listening", c->listen.host, local ? "" : ":", c->listen.port,
        c->serving ? "passing on to" : "to the server at", c->target.host, c->target.port[0] ? ":" : "", c->target.port);
    while (!stopping) {
        struct pollfd p[MAX_LISTEN + 1 + MAX_CONN + MAX_WAITING];
        int base, q, kept;
        reap_children(pids, pipes, peers, &n);
        /* connect is one tunnel: while it is in use the next connection waits to be accepted */
        for (k = 0; k < nls; k++) { p[k].fd = c->serving || n == 0 ? ls[k] : -1; p[k].events = POLLIN; p[k].revents = 0; }
        p[nls].fd = chld_pipe[0]; p[nls].events = POLLIN; p[nls].revents = 0;
        for (i = 0; i < n; i++) { p[nls + 1 + i].fd = pipes[i]; p[nls + 1 + i].events = POLLIN; p[nls + 1 + i].revents = 0; }
        base = nls + 1 + n;
        for (q = 0; q < nq; q++) { p[base + q].fd = queue[q].fd; p[base + q].events = POLLIN; p[base + q].revents = 0; }
        if (poll(p, (nfds_t)(base + nq), 1000) < 0) { if (errno == EINTR) continue; say("poll: %s", strerror(errno)); return 1; }
        if (p[nls].revents & POLLIN) drain_chld_pipe();
        for (i = 0; i < n; i++)
            if (pipes[i] >= 0 && p[nls + 1 + i].revents) { close(pipes[i]); pipes[i] = -1; }
        /* the hellos: a whole and good one gets a process.  This goes before reaping, which would move the children. */
        for (q = 0, kept = 0; q < nq; q++) {
            struct waiting *w = &queue[q];
            unsigned char id[RUSH_ID];
            struct keys_conf_key key;
            int got = p[base + q].revents ? hear(w) : 0, unproven = 0, pfd[2];
            pid_t pid;
            if (got == 0 && now_ms() < w->deadline) { queue[kept++] = *w; continue; }
            if (got != 1) { close(w->fd); continue; }
            for (i = 0; i < n; i++) if (pipes[i] >= 0) unproven++;
            memset(&key, 0, sizeof key);
            if (rush_hello_id(w->hello, id) != 0 || find_key(c->keyfile, id, NULL, &key) != 0 || rush_hello_check(w->hello, key.secret) != 0)
                say("refused a connection: a key that is not known, or a wrong secret");
            else if (repeated(&seen, w->hello))
                say("refused a connection: a repeated hello");
            else if (n < MAX_CONN && unproven < MAX_UNPROVEN && pipe(pfd) == 0) {
                sigprocmask(SIG_BLOCK, &stops, &before);   /* so that a child never runs the parent's handler */
                pid = fork();
                if (pid == 0) {
                    int j;
                    become_child(&before, ls, nls, pipes, n);
                    close(pfd[0]);
                    for (j = 0; j < kept; j++) close(queue[j].fd);
                    for (j = q + 1; j < nq; j++) close(queue[j].fd);
                    serve_one(c, w->fd, pfd[1], w->hello, &key, w->deadline);
                    _exit(0);
                }
                sigprocmask(SIG_SETMASK, &before, NULL);
                close(pfd[1]);
                if (pid < 0) { say("fork: %s", strerror(errno)); close(pfd[0]); }
                else { pids[n] = pid; pipes[n] = pfd[0]; peers[n] = w->peer; n++; }
            }
            rush_wipe(&key, sizeof key);
            close(w->fd);
        }
        nq = kept;
        reap_children(pids, pipes, peers, &n);
        for (k = 0; k < nls; k++) {
            struct sockaddr_storage ss;
            socklen_t slen = sizeof ss;
            struct peer_ip peer;
            int same_ip = 0, fd;
            pid_t pid;
            if (!(p[k].revents & POLLIN) || (!c->serving && n > 0)) continue;
            if ((fd = accept(ls[k], (struct sockaddr *)&ss, &slen)) < 0) {
                if (errno != EINTR && errno != ECONNABORTED && errno != EAGAIN && errno != EWOULDBLOCK) { say("accept: %s", strerror(errno)); sleep(1); }
                continue;
            }
            extract_peer_ip(&ss, &peer);
            if (c->serving) {
                for (i = 0; i < n; i++) if (pipes[i] >= 0 && peer_ip_eq(&peers[i], &peer)) same_ip++;
                for (i = 0; i < nq; i++) if (peer_ip_eq(&queue[i].peer, &peer)) same_ip++;
                if (same_ip >= MAX_UNPROVEN_PER_IP) { close(fd); continue; }
                if (nq == MAX_WAITING) {
                    close(queue[0].fd);
                    memmove(queue, queue + 1, (size_t)--nq * sizeof *queue);
                }
                nonblock(fd);
                queue[nq].fd = fd; queue[nq].got = 0; queue[nq].peer = peer; queue[nq].deadline = now_ms() + HANDSHAKE_MS;
                nq++;
                continue;
            }
            sigprocmask(SIG_BLOCK, &stops, &before);
            pid = fork();
            if (pid == 0) {
                become_child(&before, ls, nls, pipes, n);
                connect_one(c, fd);
                _exit(0);
            }
            sigprocmask(SIG_SETMASK, &before, NULL);
            close(fd);
            if (pid < 0) { say("fork: %s", strerror(errno)); continue; }
            pids[n] = pid; pipes[n] = -1; peers[n] = peer; n++;
        }
    }
    /* stopping: the tunnels stop with us.  A Unix socket is left behind; the next run replaces it. */
    for (i = 0; i < n; i++) kill(pids[i], SIGTERM);
    for (i = 0; i < n; i++) while (waitpid(pids[i], NULL, 0) < 0 && errno == EINTR) continue;
    say("stopped");
    return 0;
}

/* Where the local side is when no address is given: the Unix socket NAME.sock in $XDG_RUNTIME_DIR/rushlight, or beside the key file when
 * there is no runtime directory or another user is to run us.  0, or -1 with a message. */
static int default_socket(const struct conf *c, const char *name, char *out, size_t cap)
{
    const char *run = c->user ? NULL : getenv("XDG_RUNTIME_DIR");
    const char *slash = strrchr(c->keyfile, '/');
    char dir[sizeof c->keyfile];
    struct sockaddr_un u;
    if (run && run[0] == '/') {
        if (snprintf(dir, sizeof dir, "%s/rushlight", run) >= (int)sizeof dir) dir[0] = 0;
        if (dir[0] && mkdir(dir, 0700) != 0 && errno != EEXIST) { say("%s: %s", dir, strerror(errno)); return -1; }
    } else if (slash) snprintf(dir, sizeof dir, "%.*s", (int)(slash - c->keyfile), c->keyfile);
    else snprintf(dir, sizeof dir, ".");
    if (!dir[0] || snprintf(out, cap, "%s/%s.sock", dir, name) >= (int)cap || strlen(out) >= sizeof u.sun_path) {
        say("the default socket path is too long: give an address");
        return -1;
    }
    return 0;
}

static void usage(FILE *f)
{
    fputs("Usage: rushlight serve -l ADDR:PORT [-t ADDR:PORT|PATH] [-k KEYFILE] [-u USER]\n"
          "       rushlight connect [-l ADDR:PORT|PATH] [-t HOST:PORT] [-n NAME] [-k KEYFILE] [-u USER]\n"
          "       rushlight new-key NAME [-s HOST:PORT] [-k KEYFILE]\n"
          "       rushlight add-key FILE|- [-k KEYFILE]\n"
          "       rushlight del-key NAME [-k KEYFILE]\n"
          "       rushlight embed [-n NAME] [-k KEYFILE]\n"
          "An encrypted tunnel that needs no TLS library.\n\n"
          "  serve      take rushlight connections on -l and pass them on in the clear to -t\n"
          "  connect    take plain connections on -l, one at a time, and carry them to the serve at -t\n"
          "  new-key    make a key, add it to the key file and print the copy for the other machine\n"
          "  add-key    add the key of such a copy (- is standard input)\n"
          "  del-key    remove a key from the key file\n"
          "  embed      print a key as C, to build into a program\n\n"
          "  -u USER        run as USER once listening (when started as root)\n"
          "  The local side (-t of serve, -l of connect) is a Unix socket unless a port or\n"
          "  ADDR:PORT is given; without it, service.sock or NAME.sock in\n"
          "  $XDG_RUNTIME_DIR/rushlight, or beside the key file.\n\n"
          "  -h, --help     display this help and exit\n"
          "  -V, --version  output version information and exit\n\n"
          "See rushlight(1).  Report bugs at https://github.com/moebiusV/rushlight/issues\n", f);
}

int main(int argc, char **argv)
{
    static struct conf c;
    const char *cmd, *arg = NULL, *listen_arg = NULL, *target = NULL, *server = NULL, *keyfile = NULL;
    struct keys_conf kc;
    static char sock[sizeof c.listen.host];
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
    while ((opt = getopt(argc, argv, "l:t:k:n:s:u:")) != -1) {
        if (opt == 'l') listen_arg = optarg;
        else if (opt == 't') target = optarg;
        else if (opt == 'k') keyfile = optarg;
        else if (opt == 'n') c.name = optarg;
        else if (opt == 's') server = optarg;
        else if (opt == 'u') c.user = optarg;
        else { usage(stderr); return 2; }
    }
    if (optind != argc) { usage(stderr); return 2; }
    if (keyfile && !keyfile[0]) { say("-k: an empty file name"); return 2; }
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
        if (!listen_arg) {
            if (default_socket(&c, k.name, sock, sizeof sock) != 0) { rush_wipe(&k, sizeof k); keys_conf_free(&kc); return 1; }
            listen_arg = sock;
        }
        rush_wipe(&k, sizeof k);
    }
    keys_conf_free(&kc);
    if (c.serving && !target) {
        if (default_socket(&c, "service", sock, sizeof sock) != 0) return 1;
        target = sock;
    }
    if (!listen_arg || !target) { usage(stderr); return 2; }
    if (parse_addr(listen_arg, &c.listen) != 0) { say("-l %s: not ADDR:PORT", listen_arg); return 2; }
    if (parse_addr(target, &c.target) != 0) { say("-t %s: not HOST:PORT", target); return 2; }
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stderr, NULL, _IOLBF, 0);
    return run(&c);
}
