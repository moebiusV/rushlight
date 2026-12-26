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

static int check_private(const char *path, const struct stat *st)
{
    if ((st->st_mode & 0077) != 0) {
        fprintf(stderr, "rushlight: %s: accessible by others (mode %04o); run chmod 600\n",
                path, (unsigned)(st->st_mode & 0777));
        return -1;
    }
    return 0;
}

/* open the key file and check the file that was opened, not the name, which may by then be another file.
 * NULL with errno ENOENT and nothing printed when there is none and missing_ok. */
static FILE *open_private(const char *path, struct stat *st, int missing_ok)
{
    FILE *f = fopen(path, "r");
    if (f && fstat(fileno(f), st) == 0) {
        if (check_private(path, st) == 0) return f;
        errno = EACCES;
    } else if (f || !(missing_ok && errno == ENOENT)) {
        fprintf(stderr, "rushlight: %s: %s\n", path, strerror(errno));
    }
    if (f) fclose(f);
    return NULL;
}

static int read_keys(const char *path, struct keys_conf *c, int missing_ok)
{
    struct stat st;
    FILE *f;
    int rc;
    keys_conf_init(c);
    if (!(f = open_private(path, &st, missing_ok))) return missing_ok && errno == ENOENT ? 0 : -1;
    rc = keys_conf_parse_stream(f, path, c);
    fclose(f);
    return rc;
}

int keys_read(const char *path, struct keys_conf *c) { return read_keys(path, c, 0); }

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

/* the old text of path and then more, written to a new 0600 file beside it and renamed into place. */
static int append_replace(const char *path, const char *more)
{
    char tmp[PATH_CAP + 8], buf[4096], last = '\n';
    struct stat st;
    FILE *old = open_private(path, &st, 1);
    int have = old != NULL, out = -1, ok = 0;
    size_t mlen = strlen(more);
    ssize_t n;

    if (!old && errno != ENOENT) return -1;
    snprintf(tmp, sizeof tmp, "%s.XXXXXX", path);
    if ((out = mkstemp(tmp)) < 0) {
        fprintf(stderr, "rushlight: %s: %s\n", path, strerror(errno));
        if (old) fclose(old);
        return -1;
    }
    if (fchmod(out, 0600) != 0) goto done;
    if (have) {
        while ((n = read(fileno(old), buf, sizeof buf)) > 0) {
            if (write(out, buf, (size_t)n) != n) goto done;
            last = buf[n - 1];
        }
        if (n < 0 || (last != '\n' && write(out, "\n", 1) != 1)) goto done;
        if (preserve_owner(out, &st) != 0) goto done;
    }
    if (mlen && write(out, more, mlen) != (ssize_t)mlen) goto done;
    if (fsync(out) != 0) goto done;
    if (close(out) != 0) { out = -1; goto done; }
    out = -1;
    if (rename(tmp, path) != 0) goto done;
    ok = 1;
done:
    if (!ok) { fprintf(stderr, "rushlight: %s: %s\n", path, strerror(errno)); unlink(tmp); }
    if (old) fclose(old);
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

static int add_keys(const char *path, const struct keys_conf_key *keys, size_t nkeys)
{
    struct keys_conf have;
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
    if (read_keys(path, &have, 1) != 0) {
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
    if (append_replace(path, all) != 0) goto done;
    rc = 0;
done:
    if (all) { rush_wipe(all, cap); free(all); }
    keys_conf_free(&have);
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
    memset(&k, 0, sizeof k);
    snprintf(k.name, sizeof k.name, "%s", name);
    if (random_fill(k.id, sizeof k.id) != 0 || random_fill(k.secret, sizeof k.secret) != 0) {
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
    size_t i;
    int ok, rc = -1;

    keys_conf_init(&in);
    if (!strcmp(from, "-")) ok = keys_conf_parse_stream(stdin, "<stdin>", &in) == 0;
    else ok = keys_conf_parse(from, &in) == 0;
    if (!ok) fputs("rushlight: that is not a key file; nothing was added\n", stderr);
    else if (in.nkeys == 0) fputs("rushlight: there is no key in it\n", stderr);
    else if (add_keys(path, in.keys, in.nkeys) == 0) {
        for (i = 0; i < in.nkeys; i++) printf("the key \"%s\" is in %s\n", in.keys[i].name, path);
        rc = 0;
    }
    keys_conf_free(&in);
    return rc;
}

int keys_del(const char *path, const char *name)
{
    struct keys_conf have;
    struct stat st;
    char tmp[PATH_CAP + 8], line[KEYS_CONF_LINE_MAX], lname[65];
    FILE *in = NULL;
    size_t i;
    int lock = -1, out = -1, found = 0, removed = 0, rc = -1;

    if (!keys_conf_good_name(name)) {
        fputs("rushlight: the name of a key is 1 to 64 letters, digits, dots, dashes or underscores\n", stderr);
        return -1;
    }
    if (strlen(path) >= PATH_CAP) { fputs("rushlight: the name of the key file is too long\n", stderr); return -1; }
    keys_conf_init(&have);
    if ((lock = lock_keys(path)) < 0) { fprintf(stderr, "rushlight: %s: %s\n", path, strerror(errno)); return -1; }
    if (!(in = open_private(path, &st, 0))) goto done;
    if (keys_conf_parse_stream(in, path, &have) != 0) goto done;
    rewind(in);
    for (i = 0; i < have.nkeys; i++)
        if (!strcmp(have.keys[i].name, name)) { found = 1; break; }
    if (!found) {
        fprintf(stderr, "rushlight: no key named \"%s\" in %s\n", name, path);
        goto done;
    }
    snprintf(tmp, sizeof tmp, "%s.XXXXXX", path);
    if ((out = mkstemp(tmp)) < 0) { fprintf(stderr, "rushlight: %s: %s\n", path, strerror(errno)); goto done; }
    if (fchmod(out, 0600) != 0) goto done;
    while (fgets(line, sizeof line, in)) {
        size_t len = strlen(line);
        if (keys_conf_line_key_name(line, lname, sizeof lname) && !strcmp(lname, name)) {
            removed++;
        } else if (len && write(out, line, len) != (ssize_t)len) {
            rush_wipe(line, sizeof line);
            goto done;
        }
        rush_wipe(line, sizeof line);
    }
    if (ferror(in) || !removed) goto done;
    if (preserve_owner(out, &st) != 0) goto done;
    if (fsync(out) != 0) goto done;
    if (close(out) != 0) { out = -1; goto done; }
    out = -1;
    fclose(in);
    in = NULL;
    if (rename(tmp, path) != 0) { fprintf(stderr, "rushlight: %s: %s\n", path, strerror(errno)); unlink(tmp); goto done; }
    fprintf(stderr, "rushlight: removed key \"%s\" from %s\n", name, path);
    rc = 0;
done:
    rush_wipe(line, sizeof line);
    rush_wipe(lname, sizeof lname);
    if (in) fclose(in);
    if (out >= 0) { close(out); unlink(tmp); }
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
