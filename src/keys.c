/*
 * keys.c -- the key file: made, added to and replaced whole, never edited in place (rushlight-keys(5)).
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

enum { PATH_CAP = 1024 };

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

int keys_read(const char *path, struct keys_conf *c)
{
    keys_conf_init(c);
    if (access(path, F_OK) != 0 && errno == ENOENT) return 0;
    return keys_conf_parse(path, c);
}

static void hex(const unsigned char *b, size_t n, char *out) { size_t i; for (i = 0; i < n; i++) snprintf(out + 2 * i, 3, "%02x", b[i]); }

/* make the directories that path needs, private to the user */
static void make_parents(const char *path)
{
    char d[PATH_CAP];
    char *s;
    snprintf(d, sizeof d, "%s", path);
    for (s = strchr(d + 1, '/'); s; s = strchr(s + 1, '/')) {
        *s = 0;
        mkdir(d, 0700);
        *s = '/';
    }
}

/* the old text of path and then more, written to a new file beside it and renamed into place.  A file that is there keeps its owner and mode;
 * a new one is for its owner alone. */
static int append_replace(const char *path, const char *more)
{
    char tmp[PATH_CAP + 8], buf[4096], last = '\n';
    struct stat st;
    int have = stat(path, &st) == 0, in = -1, out = -1, ok = 0;
    ssize_t n;
    snprintf(tmp, sizeof tmp, "%s.XXXXXX", path);
    if ((out = mkstemp(tmp)) < 0) { fprintf(stderr, "rushlight: %s: %s\n", path, strerror(errno)); return -1; }
    if (have) {
        if ((in = open(path, O_RDONLY)) < 0) goto done;
        while ((n = read(in, buf, sizeof buf)) > 0) { if (write(out, buf, (size_t)n) != n) goto done; last = buf[n - 1]; }
        if (n < 0 || (last != '\n' && write(out, "\n", 1) != 1)) goto done;
        if (fchown(out, st.st_uid, st.st_gid) != 0 && errno != EPERM) goto done;
        if (fchmod(out, st.st_mode & 0777) != 0) goto done;
    } else if (fchmod(out, 0600) != 0) goto done;
    if (write(out, more, strlen(more)) != (ssize_t)strlen(more) || fsync(out) != 0) goto done;
    if (close(out) != 0) { out = -1; goto done; }
    out = -1;
    if (rename(tmp, path) != 0) goto done;
    ok = 1;
done:
    if (!ok) { fprintf(stderr, "rushlight: %s: %s\n", path, strerror(errno)); unlink(tmp); }
    if (in >= 0) close(in);
    if (out >= 0) close(out);
    rush_wipe(buf, sizeof buf);
    return ok ? 0 : -1;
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

/* server, when not NULL, is written too if the file names none */
static int add_keys(const char *path, const struct keys_conf_key *keys, size_t nkeys, const char *server)
{
    struct keys_conf have;
    char line[400], idh[17], sech[65], date[32];
    time_t now = time(NULL);
    size_t i, j;
    int lock, rc = -1;
    if (strlen(path) >= PATH_CAP) { fputs("rushlight: the name of the key file is too long\n", stderr); return -1; }
    make_parents(path);
    if ((lock = lock_keys(path)) < 0) { fprintf(stderr, "rushlight: %s: %s\n", path, strerror(errno)); return -1; }
    if (keys_read(path, &have) != 0) { fprintf(stderr, "rushlight: %s is not a good key file; nothing was added\n", path); goto done; }
    for (i = 0; i < nkeys; i++)
        for (j = 0; j < have.nkeys; j++) {
            if (!strcmp(have.keys[j].name, keys[i].name)) { fprintf(stderr, "rushlight: there is already a key named %s; delete its line in %s first\n", keys[i].name, path); goto done; }
            if (!memcmp(have.keys[j].id, keys[i].id, 8)) { fprintf(stderr, "rushlight: that key is already in %s\n", path); goto done; }
        }
    strftime(date, sizeof date, "%Y-%m-%d", gmtime(&now));
    for (i = 0; i < nkeys; i++) {
        hex(keys[i].id, 8, idh); hex(keys[i].secret, 32, sech);
        snprintf(line, sizeof line, "key \"%s\" %s %s  # added %s\n", keys[i].name, idh, sech, date);
        if (append_replace(path, line) != 0) goto done;
    }
    if (server && server[0] && !have.server[0]) {
        snprintf(line, sizeof line, "server \"%s\"\n", server);
        if (append_replace(path, line) != 0) goto done;
    }
    rc = 0;
done:
    keys_conf_free(&have); rush_wipe(line, sizeof line); rush_wipe(sech, sizeof sech);
    close(lock);
    return rc;
}

/* a host and port as they may stand between the quotes of a server line */
static int plain_server(const char *s)
{
    size_t n = strlen(s);
    return n > 0 && n < 200 && strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-:[]%") == n;
}

int keys_new(const char *path, const char *name, const char *server)
{
    struct keys_conf_key k;
    char idh[17], sech[65];
    int rc = -1;
    if (!keys_conf_good_name(name)) { fputs("rushlight: the name of a key is 1 to 64 letters, digits, dots, dashes or underscores\n", stderr); return -1; }
    if (server && !plain_server(server)) { fputs("rushlight: -s takes HOST:PORT\n", stderr); return -1; }
    memset(&k, 0, sizeof k);
    snprintf(k.name, sizeof k.name, "%s", name);
    if (random_fill(k.id, sizeof k.id) != 0 || random_fill(k.secret, sizeof k.secret) != 0) { fputs("rushlight: no random bytes\n", stderr); return -1; }
    if (add_keys(path, &k, 1, NULL) != 0) goto done;
    hex(k.id, 8, idh); hex(k.secret, 32, sech);
    printf("# the rushlight key \"%s\": keep it secret; on the other machine:  rushlight add-key FILE\n", name);
    printf("key \"%s\" %s %s\n", name, idh, sech);
    if (server) printf("server \"%s\"\n", server);
    if (fflush(stdout) != 0) { fputs("rushlight: cannot write the copy of the key\n", stderr); goto done; }
    fprintf(stderr, "rushlight: the key \"%s\" is in %s\n", name, path);
    rc = 0;
done:
    rush_wipe(&k, sizeof k); rush_wipe(sech, sizeof sech);
    return rc;
}

int keys_add(const char *path, const char *from)
{
    struct keys_conf in;
    size_t i;
    int rc = -1;
    keys_conf_init(&in);
    if (keys_conf_parse(strcmp(from, "-") ? from : "/dev/stdin", &in) != 0) fputs("rushlight: that is not a key file; nothing was added\n", stderr);
    else if (in.nkeys == 0) fputs("rushlight: there is no key in it\n", stderr);
    else if (add_keys(path, in.keys, in.nkeys, in.server) == 0) {
        for (i = 0; i < in.nkeys; i++) printf("the key \"%s\" is in %s\n", in.keys[i].name, path);
        rc = 0;
    }
    keys_conf_free(&in);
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
    if (keys_read(path, &c) != 0) goto done;
    for (i = 0; i < c.nkeys && !k; i++)
        if (name ? !strcmp(c.keys[i].name, name) : c.nkeys == 1) k = &c.keys[i];
    if (!k) {
        if (name) fprintf(stderr, "rushlight: no key of that name in %s\n", path);
        else fprintf(stderr, "rushlight: %s must hold exactly one key, or choose one with -n\n", path);
        goto done;
    }
    if (c.server[0] && !plain_server(c.server)) { fprintf(stderr, "rushlight: %s: the server line is not HOST:PORT\n", path); goto done; }
    printf("/* the rushlight key \"%s\", made by rushlight embed: keep this file, and every program built with it, secret */\n", k->name);
    printf("#ifndef RUSH_EMBEDDED_KEY_H\n#define RUSH_EMBEDDED_KEY_H\n\n");
    c_bytes("rush_key_id", "8", k->id, sizeof k->id);
    c_bytes("rush_key_seed", "32", k->secret, sizeof k->secret);
    if (c.server[0]) printf("static const char rush_key_server[] = \"%s\";\n", c.server);
    printf("\n#endif\n");
    if (fflush(stdout) != 0) { fputs("rushlight: cannot write the key\n", stderr); goto done; }
    rc = 0;
done:
    keys_conf_free(&c);
    return rc;
}
