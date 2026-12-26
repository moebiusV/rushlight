/*
 * keys_conf.c -- streaming C99 parser for the rushlight key file (rushlight-keys(5)).
 *
 * Copyright (c) 2026 David Walther.  ISC licence: see COPYING.
 *
 * One directive per line:
 *     key <name> <id> <secret> [<server>]
 * Tokens are double-quoted strings (supporting \\ and \") or barewords.
 * `#` outside quotes starts a comment to end of line.
 * Every temporary line and token buffer is wiped after use, and error messages
 * never echo line contents or secret values.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "keys_conf.h"
#include "rushlight.h"

enum { MAX_TOKS = 5, TOK_CAP = 256 };

int keys_conf_good_name(const char *s)
{
    size_t n = strlen(s);
    return n >= 1 && n <= 64 &&
           strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") == n;
}

int keys_conf_good_server(const char *s)
{
    size_t n = strlen(s);
    return n > 0 && n < 200 &&
           strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-:[]%") == n;
}

void keys_conf_init(struct keys_conf *c)
{
    memset(c, 0, sizeof *c);
}

void keys_conf_free(struct keys_conf *c)
{
    if (c->keys && c->nkeys) rush_wipe(c->keys, c->nkeys * sizeof *c->keys);
    free(c->keys);
    keys_conf_init(c);
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int unhex(const char *s, unsigned char *out, size_t n)
{
    size_t i;
    if (strlen(s) != 2 * n) return -1;
    for (i = 0; i < n; i++) {
        int a = hexval(s[2 * i]), b = hexval(s[2 * i + 1]);
        if (a < 0 || b < 0) return -1;
        out[i] = (unsigned char)((a << 4) | b);
    }
    return 0;
}

static int is_ws(unsigned char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/* Split one NUL-terminated line into at most max_toks tokens.
 * Returns token count (0 for blank/comment lines), or -1 with *why set on syntax error. */
static int tokenize_line(const char *line, char toks[][TOK_CAP], int max_toks, const char **why)
{
    const char *p = line;
    int nt = 0;

    for (;;) {
        char *dst;
        size_t len = 0;

        while (*p && is_ws((unsigned char)*p)) p++;
        if (*p == '\0' || *p == '#') break;
        if (nt >= max_toks) { *why = "too many fields"; return -1; }
        dst = toks[nt++];

        if (*p == '"') {
            p++;
            for (;;) {
                if (*p == '\0' || *p == '\n' || *p == '\r') { *why = "unterminated string"; return -1; }
                if (*p == '"') { p++; break; }
                if (*p == '\\') {
                    p++;
                    if (*p != '\\' && *p != '"') { *why = "bad escape sequence"; return -1; }
                }
                if (len + 1 >= TOK_CAP) { *why = "field too long"; return -1; }
                dst[len++] = *p++;
            }
            if (*p != '\0' && !is_ws((unsigned char)*p) && *p != '#') { *why = "unexpected text after string"; return -1; }
        } else {
            while (*p && !is_ws((unsigned char)*p) && *p != '#') {
                if (*p == '"') { *why = "unexpected quote"; return -1; }
                if (len + 1 >= TOK_CAP) { *why = "field too long"; return -1; }
                dst[len++] = *p++;
            }
        }
        dst[len] = '\0';
    }
    return nt;
}

static void report(const char *label, size_t lineno, const char *msg)
{
    if (lineno) fprintf(stderr, "%s:%zu: %s\n", label, lineno, msg);
    else fprintf(stderr, "%s: %s\n", label, msg);
}

static int parse_line(const char *line, const char *label, size_t lineno, struct keys_conf *c)
{
    char toks[MAX_TOKS][TOK_CAP];
    struct keys_conf_key k, *p;
    const char *why = NULL;
    size_t i;
    int nt, rc = -1;

    memset(toks, 0, sizeof toks);
    memset(&k, 0, sizeof k);

    nt = tokenize_line(line, toks, MAX_TOKS, &why);
    if (nt < 0) { report(label, lineno, why); goto done; }
    if (nt == 0) { rc = 0; goto done; }
    if (strcmp(toks[0], "key") != 0) { report(label, lineno, "expected key directive"); goto done; }
    if (nt < 4) { report(label, lineno, "key line needs name, id and secret"); goto done; }
    if (!keys_conf_good_name(toks[1])) {
        report(label, lineno, "a key's name is 1 to 64 letters, digits, dots, dashes or underscores");
        goto done;
    }
    if (unhex(toks[2], k.id, sizeof k.id) != 0) { report(label, lineno, "a key id is 16 hexadecimal digits"); goto done; }
    if (unhex(toks[3], k.secret, sizeof k.secret) != 0) { report(label, lineno, "a secret is 64 hexadecimal digits"); goto done; }
    if (nt == 5) {
        if (!keys_conf_good_server(toks[4])) { report(label, lineno, "server must be HOST:PORT"); goto done; }
        memcpy(k.server, toks[4], strlen(toks[4]) + 1);
    }
    for (i = 0; i < c->nkeys; i++) {
        if (strcmp(c->keys[i].name, toks[1]) == 0) { report(label, lineno, "duplicate key name"); goto done; }
        if (memcmp(c->keys[i].id, k.id, sizeof k.id) == 0) { report(label, lineno, "duplicate key id"); goto done; }
    }
    memcpy(k.name, toks[1], strlen(toks[1]) + 1);
    p = realloc(c->keys, (c->nkeys + 1) * sizeof *p);
    if (!p) { report(label, lineno, "out of memory"); goto done; }
    c->keys = p;
    c->keys[c->nkeys++] = k;
    rc = 0;
done:
    rush_wipe(toks, sizeof toks);
    rush_wipe(&k, sizeof k);
    return rc;
}

int keys_conf_parse_stream(FILE *f, const char *label, struct keys_conf *c)
{
    char line[KEYS_CONF_LINE_MAX];
    size_t lineno = 0, len = 0;
    int ch, rc = 0;

    if (!label) label = "keys";
    while ((ch = fgetc(f)) != EOF) {
        if (ch == '\0') {
            report(label, lineno + 1, "embedded NUL byte");
            rc = -1;
            break;
        }
        if (ch == '\n') {
            lineno++;
            line[len] = '\0';
            if (parse_line(line, label, lineno, c) != 0) { rc = -1; break; }
            rush_wipe(line, sizeof line);
            len = 0;
            continue;
        }
        if (len + 1 >= sizeof line) {
            report(label, lineno + 1, "line too long");
            rc = -1;
            break;
        }
        line[len++] = (char)ch;
    }
    if (rc == 0 && ferror(f)) {
        report(label, lineno + 1, "read error");
        rc = -1;
    }
    if (rc == 0 && len > 0) {
        lineno++;
        line[len] = '\0';
        if (parse_line(line, label, lineno, c) != 0) rc = -1;
    }
    rush_wipe(line, sizeof line);
    if (rc != 0) keys_conf_free(c);
    return rc;
}

int keys_conf_parse_buf(const char *buf, size_t len, const char *label, struct keys_conf *c)
{
    char line[KEYS_CONF_LINE_MAX];
    size_t lineno = 0, i, llen = 0;
    int rc = 0;

    if (!label) label = "keys";
    for (i = 0; i < len; i++) {
        char ch = buf[i];
        if (ch == '\0') {
            report(label, lineno + 1, "embedded NUL byte");
            rc = -1;
            break;
        }
        if (ch == '\n') {
            lineno++;
            line[llen] = '\0';
            if (parse_line(line, label, lineno, c) != 0) { rc = -1; break; }
            rush_wipe(line, sizeof line);
            llen = 0;
            continue;
        }
        if (llen + 1 >= sizeof line) {
            report(label, lineno + 1, "line too long");
            rc = -1;
            break;
        }
        line[llen++] = ch;
    }
    if (rc == 0 && llen > 0) {
        lineno++;
        line[llen] = '\0';
        if (parse_line(line, label, lineno, c) != 0) rc = -1;
    }
    rush_wipe(line, sizeof line);
    if (rc != 0) keys_conf_free(c);
    return rc;
}

int keys_conf_parse(const char *path, struct keys_conf *c)
{
    FILE *f = fopen(path, "r");
    int rc;
    if (!f) {
        fprintf(stderr, "rushlight: %s: %s\n", path, strerror(errno));
        return -1;
    }
    rc = keys_conf_parse_stream(f, path, c);
    fclose(f);
    return rc;
}

int keys_conf_line_key_name(const char *line, char *out, size_t cap)
{
    char toks[MAX_TOKS][TOK_CAP];
    const char *why = NULL;
    int nt, found = 0;
    size_t n;

    memset(toks, 0, sizeof toks);
    nt = tokenize_line(line, toks, MAX_TOKS, &why);
    if (nt >= 2 && strcmp(toks[0], "key") == 0) {
        n = strlen(toks[1]);
        if (n < cap) { memcpy(out, toks[1], n + 1); found = 1; }
    }
    rush_wipe(toks, sizeof toks);
    return found;
}
