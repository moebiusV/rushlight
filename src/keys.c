/*
 * keys.c -- the key file: made, added to, deleted from and replaced whole, never edited in place (rushlight-keys(5)).
 *
 * Copyright (c) 2026 David Walther.  ISC licence: see COPYING.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include "keys.h"
#include "random.h"
#include "rushlight.h"

enum { PATH_CAP = 1024, FILE_CAP = 1 << 20 };

int keys_default_path(char *out, size_t cap)
{
    const char *base = getenv("XDG_CONFIG_HOME"), *tail = "/rushlight/keys";
    int n;
    if (!base || base[0] != '/') {
        base = getenv("HOME");
        tail = "/.config/rushlight/keys";
    }
    if (!base || !base[0]) return -1;
    n = snprintf(out, cap, "%s%s", base, tail);
    return n > 0 && (size_t)n < cap ? 0 : -1;
}

static int check_private(const char *path, const struct stat *st)
{
    if ((st->st_mode & 0077) != 0) {
        fprintf(stderr, "rushlight: %s: accessible by others (mode %04o); run chmod 600\n",
                path, (unsigned)(st->st_mode & 0777));
        return -1;
    }
    return 0;
}

/* the text of a file, held only in memory that is wiped: stdio would keep copies of the secrets */
struct text { char *p; size_t len, cap; };

static void text_free(struct text *t)
{
    if (t->p) { rush_wipe(t->p, t->cap); free(t->p); }
    memset(t, 0, sizeof *t);
}

/* all of fd, up to FILE_CAP bytes; 0, or -1 with errno set */
static int slurp(int fd, struct text *t)
{
    for (;;) {
        ssize_t n;
        if (t->len == t->cap) {
            size_t cap = t->cap ? 2 * t->cap : 4096;
            char *p;
            if (t->cap >= FILE_CAP) { errno = EFBIG; return -1; }
            if (!(p = malloc(cap))) return -1;
            if (t->len) { memcpy(p, t->p, t->len); rush_wipe(t->p, t->cap); }
            free(t->p);
            t->p = p;
            t->cap = cap;
        }
        n = read(fd, t->p + t->len, t->cap - t->len);
        if (n == 0) return 0;
        if (n > 0) t->len += (size_t)n;
        else if (errno != EINTR) return -1;
    }
}

/* read the key file, checking the file that was opened, not the name, which may by then be another file.
 * 0; 1 when there is none and missing_ok (nothing printed); -1 after printing why. */
static int load(const char *path, struct text *t, struct stat *st, int missing_ok)
{
    int fd = open(path, O_RDONLY), rc = -1;
    memset(t, 0, sizeof *t);
    if (fd < 0 && errno == ENOENT && missing_ok) return 1;
    if (fd < 0 || fstat(fd, st) != 0) fprintf(stderr, "rushlight: %s: %s\n", path, strerror(errno));
    else if (check_private(path, st) != 0) ;
    else if (slurp(fd, t) != 0) fprintf(stderr, "rushlight: %s: %s\n", path, strerror(errno));
    else rc = 0;
    if (fd >= 0) close(fd);
    if (rc != 0) text_free(t);
    return rc;
}

int keys_read(const char *path, struct keys_conf *c)
{
    struct text t;
    struct stat st;
    int rc;
    keys_conf_init(c);
    if (load(path, &t, &st, 0) != 0) return -1;
    rc = keys_conf_parse_buf(t.p, t.len, path, c);
    text_free(&t);
    return rc;
}

static void hex(const unsigned char *b, size_t n, char *out)
{
    size_t i;
    for (i = 0; i < n; i++) snprintf(out + 2 * i, 3, "%02x", b[i]);
}

/* make the directories that path needs, private to the user */
static void make_parents(const char *path)
{
    char d[PATH_CAP];
    char *s;
    if (!path[0]) return;
    snprintf(d, sizeof d, "%s", path);
    for (s = strchr(d + 1, '/'); s; s = strchr(s + 1, '/')) {
        *s = 0;
        mkdir(d, 0700);
        *s = '/';
    }
}

static int preserve_owner(int out, const struct stat *st)
{
    struct stat nst;
    if (fstat(out, &nst) == 0 && nst.st_uid == st->st_uid && nst.st_gid == st->st_gid)
        return 0;
    if (fchown(out, st->st_uid, st->st_gid) != 0 && errno != EPERM)
        return -1;
    return 0;
}

static int write_all(int fd, const char *p, size_t n)
{
    while (n) {
        ssize_t k = write(fd, p, n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return -1;
        p += k;
        n -= (size_t)k;
    }
    return 0;
}

/* a rename is on the disk only when its directory is */
static int sync_dir(const char *path)
{
    char d[PATH_CAP];
    char *s;
    int fd, rc;
    snprintf(d, sizeof d, "%s", path);
    if (!(s = strrchr(d, '/'))) snprintf(d, sizeof d, ".");
    else s[s == d] = 0;
    if ((fd = open(d, O_RDONLY)) < 0) return -1;
    rc = fsync(fd) != 0 && errno != EINVAL && errno != EBADF ? -1 : 0;      /* some systems cannot sync a directory */
    close(fd);
    return rc;
}

/* copy the lines of old, leaving out those of the key named skip (NULL: none) */
static int copy_lines(int fd, const struct text *old, const char *skip)
{
    char line[KEYS_CONF_LINE_MAX], name[65];
    size_t i = 0;
    int rc = 0;
    while (i < old->len && rc == 0) {
        const char *end = memchr(old->p + i, '\n', old->len - i);
        size_t n = end ? (size_t)(end - (old->p + i)) : old->len - i;
        if (n >= sizeof line) { errno = EINVAL; rc = -1; break; }
        memcpy(line, old->p + i, n);
        line[n] = 0;
        if (!skip || !keys_conf_line_key_name(line, name, sizeof name) || strcmp(name, skip))
            if (write_all(fd, line, n) != 0 || write_all(fd, "\n", 1) != 0) rc = -1;
        i += n + 1;
    }
    rush_wipe(line, sizeof line);
    rush_wipe(name, sizeof name);
    return rc;
}

/* the one way the key file changes: a new 0600 file beside it, renamed into place.  st is NULL when there was none. */
static int rewrite(const char *path, const struct text *old, const struct stat *st, const char *skip, const char *more)
{
    char tmp[PATH_CAP + 8];
    int fd;

    snprintf(tmp, sizeof tmp, "%s.XXXXXX", path);
    if ((fd = mkstemp(tmp)) < 0) { fprintf(stderr, "rushlight: %s: %s\n", path, strerror(errno)); return -1; }
    if (fchmod(fd, 0600) != 0 || copy_lines(fd, old, skip) != 0 || (st && preserve_owner(fd, st) != 0) ||
        write_all(fd, more, strlen(more)) != 0 || fsync(fd) != 0) {
        fprintf(stderr, "rushlight: %s: %s\n", path, strerror(errno));
        close(fd);
        unlink(tmp);
        return -1;
    }
    if (close(fd) != 0 || rename(tmp, path) != 0) {
        fprintf(stderr, "rushlight: %s: %s\n", path, strerror(errno));
        unlink(tmp);
        return -1;
    }
    if (sync_dir(path) != 0) fprintf(stderr, "rushlight: %s: changed, but the directory could not be synced: %s\n", path, strerror(errno));
    return 0;
}

/* a lock beside the file, so that two of these commands cannot lose one another's key */
static int lock_keys(const char *path)
{
    char name[PATH_CAP + 8];
    struct flock fl;
    int fd;
    snprintf(name, sizeof name, "%s.lock", path);
    if ((fd = open(name, O_RDWR | O_CREAT, 0600)) < 0) return -1;
    memset(&fl, 0, sizeof fl);
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    while (fcntl(fd, F_SETLKW, &fl) != 0)
        if (errno != EINTR) { close(fd); return -1; }
    return fd;
}

static int add_keys(const char *path, const struct keys_conf_key *keys, size_t nkeys)
{
    struct keys_conf have;
    struct text old;
    struct stat st;
    int missing;
    char idh[17], sech[65], date[32];
    char *all = NULL;
    size_t cap = 0, used = 0, i, j;
    time_t now = time(NULL);
    struct tm *tm;
    int lock, rc = -1;

    if (strlen(path) >= PATH_CAP) { fputs("rushlight: the name of the key file is too long\n", stderr); return -1; }
    if (nkeys == 0) return 0;
    if (nkeys > (size_t)-1 / 512) { fputs("rushlight: out of memory\n", stderr); return -1; }
    make_parents(path);
    if ((lock = lock_keys(path)) < 0) { fprintf(stderr, "rushlight: %s: %s\n", path, strerror(errno)); return -1; }
    keys_conf_init(&have);
    missing = load(path, &old, &st, 1);
    if (missing < 0 || (!missing && keys_conf_parse_buf(old.p, old.len, path, &have) != 0)) {
        fprintf(stderr, "rushlight: %s is not a good key file; nothing was added\n", path);
        goto done;
    }
    for (i = 0; i < nkeys; i++) {
        for (j = 0; j < have.nkeys; j++) {
            if (!strcmp(have.keys[j].name, keys[i].name)) {
                fprintf(stderr, "rushlight: there is already a key named %s; remove it with del-key first\n", keys[i].name);
                goto done;
            }
            if (!memcmp(have.keys[j].id, keys[i].id, 8)) {
                fprintf(stderr, "rushlight: that key is already in %s\n", path);
                goto done;
            }
        }
        for (j = i + 1; j < nkeys; j++) {
            if (!strcmp(keys[i].name, keys[j].name)) {
                fprintf(stderr, "rushlight: duplicate key name %s\n", keys[i].name);
                goto done;
            }
            if (!memcmp(keys[i].id, keys[j].id, 8)) {
                fputs("rushlight: duplicate key id\n", stderr);
                goto done;
            }
        }
    }
    cap = nkeys * 512 + 1;
    all = malloc(cap);
    if (!all) { fputs("rushlight: out of memory\n", stderr); goto done; }
    tm = gmtime(&now);
    strftime(date, sizeof date, "%Y-%m-%d", tm);
    for (i = 0; i < nkeys; i++) {
        int n;
        hex(keys[i].id, 8, idh);
        hex(keys[i].secret, 32, sech);
        if (keys[i].server[0])
            n = snprintf(all + used, cap - used, "key \"%s\" %s %s \"%s\"  # added %s\n",
                         keys[i].name, idh, sech, keys[i].server, date);
        else
            n = snprintf(all + used, cap - used, "key \"%s\" %s %s  # added %s\n",
                         keys[i].name, idh, sech, date);
        if (n < 0 || (size_t)n >= cap - used) { fputs("rushlight: key line too long\n", stderr); goto done; }
        used += (size_t)n;
    }
    if (rewrite(path, &old, missing ? NULL : &st, NULL, all) != 0) goto done;
    rc = 0;
done:
    if (all) { rush_wipe(all, cap); free(all); }
    keys_conf_free(&have);
    text_free(&old);
    rush_wipe(idh, sizeof idh);
    rush_wipe(sech, sizeof sech);
    close(lock);
    return rc;
}

int keys_new(const char *path, const char *name, const char *server)
{
    struct keys_conf_key k;
    char idh[17], sech[65];
    int rc = -1;

    if (!keys_conf_good_name(name)) {
        fputs("rushlight: the name of a key is 1 to 64 letters, digits, dots, dashes or underscores\n", stderr);
        return -1;
    }
    if (server && !keys_conf_good_server(server)) {
        fputs("rushlight: -s takes HOST:PORT\n", stderr);
        return -1;
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    memset(&k, 0, sizeof k);
    snprintf(k.name, sizeof k.name, "%s", name);
    if (rush_random_fill(k.id, sizeof k.id) != 0 || rush_random_fill(k.secret, sizeof k.secret) != 0) {
        fputs("rushlight: no random bytes\n", stderr);
        return -1;
    }
    if (add_keys(path, &k, 1) != 0) goto done;
    hex(k.id, 8, idh);
    hex(k.secret, 32, sech);
    printf("# the rushlight key \"%s\": keep it secret; on the other machine:  rushlight add-key FILE\n", name);
    if (server) printf("key \"%s\" %s %s \"%s\"\n", name, idh, sech, server);
    else printf("key \"%s\" %s %s\n", name, idh, sech);
    if (fflush(stdout) != 0) { fputs("rushlight: cannot write the copy of the key\n", stderr); goto done; }
    fprintf(stderr, "rushlight: the key \"%s\" is in %s\n", name, path);
    rc = 0;
done:
    rush_wipe(&k, sizeof k);
    rush_wipe(idh, sizeof idh);
    rush_wipe(sech, sizeof sech);
    return rc;
}

int keys_add(const char *path, const char *from)
{
    struct keys_conf in;
    struct text t = { NULL, 0, 0 };
    size_t i;
    int fd, rc = -1;

    keys_conf_init(&in);
    fd = strcmp(from, "-") ? open(from, O_RDONLY) : 0;
    if (fd < 0 || slurp(fd, &t) != 0) fprintf(stderr, "rushlight: %s: %s\n", from, strerror(errno));
    else if (keys_conf_parse_buf(t.p, t.len, fd ? from : "<stdin>", &in) != 0)
        fputs("rushlight: that is not a key file; nothing was added\n", stderr);
    else if (in.nkeys == 0) fputs("rushlight: there is no key in it\n", stderr);
    else if (add_keys(path, in.keys, in.nkeys) == 0) {
        for (i = 0; i < in.nkeys; i++) printf("the key \"%s\" is in %s\n", in.keys[i].name, path);
        rc = 0;
    }
    if (fd > 0) close(fd);
    text_free(&t);
    keys_conf_free(&in);
    return rc;
}

int keys_del(const char *path, const char *name)
{
    struct keys_conf have;
    struct text old = { NULL, 0, 0 };
    struct stat st;
    size_t i;
    int lock, rc = -1;

    if (!keys_conf_good_name(name)) {
        fputs("rushlight: the name of a key is 1 to 64 letters, digits, dots, dashes or underscores\n", stderr);
        return -1;
    }
    if (strlen(path) >= PATH_CAP) { fputs("rushlight: the name of the key file is too long\n", stderr); return -1; }
    keys_conf_init(&have);
    if ((lock = lock_keys(path)) < 0) { fprintf(stderr, "rushlight: %s: %s\n", path, strerror(errno)); return -1; }
    if (load(path, &old, &st, 0) != 0 || keys_conf_parse_buf(old.p, old.len, path, &have) != 0) goto done;
    for (i = 0; i < have.nkeys && strcmp(have.keys[i].name, name); i++) continue;
    if (i == have.nkeys) fprintf(stderr, "rushlight: no key named \"%s\" in %s\n", name, path);
    else if (rewrite(path, &old, &st, name, "") == 0) {
        fprintf(stderr, "rushlight: removed key \"%s\" from %s\n", name, path);
        rc = 0;
    }
done:
    text_free(&old);
    keys_conf_free(&have);
    close(lock);
    return rc;
}

static void c_bytes(const char *what, const char *size, const unsigned char *b, size_t n)
{
    size_t i;
    printf("static const unsigned char %s[%s] = {", what, size);
    for (i = 0; i < n; i++) printf("%s0x%02x,", i % 8 ? " " : "\n    ", b[i]);
    printf("\n};\n");
}

int keys_embed(const char *path, const char *name)
{
    struct keys_conf c;
    const struct keys_conf_key *k = NULL;
    size_t i;
    int rc = -1;
    setvbuf(stdout, NULL, _IONBF, 0);
    if (keys_read(path, &c) != 0) goto done;
    for (i = 0; i < c.nkeys && !k; i++)
        if (name ? !strcmp(c.keys[i].name, name) : c.nkeys == 1) k = &c.keys[i];
    if (!k) {
        if (name) fprintf(stderr, "rushlight: no key of that name in %s\n", path);
        else fprintf(stderr, "rushlight: %s must hold exactly one key, or choose one with -n\n", path);
        goto done;
    }
    if (k->server[0] && !keys_conf_good_server(k->server)) {
        fprintf(stderr, "rushlight: %s: the server address is not HOST:PORT\n", path);
        goto done;
    }
    printf("/* the rushlight key \"%s\", made by rushlight embed: keep this file, and every program built with it, secret */\n", k->name);
    printf("#ifndef RUSH_EMBEDDED_KEY_H\n#define RUSH_EMBEDDED_KEY_H\n\n");
    c_bytes("rush_key_id", "8", k->id, sizeof k->id);
    c_bytes("rush_key_seed", "32", k->secret, sizeof k->secret);
    if (k->server[0]) printf("static const char rush_key_server[] = \"%s\";\n", k->server);
    printf("\n#endif\n");
    if (fflush(stdout) != 0) { fputs("rushlight: cannot write the key\n", stderr); goto done; }
    rc = 0;
done:
    keys_conf_free(&c);
    return rc;
}
