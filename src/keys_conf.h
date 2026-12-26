/*
 * keys_conf.h -- the key file of rushlight: what rushlight-keys(5) says.
 */
#ifndef KEYS_CONF_H
#define KEYS_CONF_H

#include <stddef.h>
#include <stdio.h>

enum { KEYS_CONF_LINE_MAX = 1024 };

struct keys_conf_key {
    char name[65];
    unsigned char id[8], secret[32];
    char server[256];                  /* "" when this key names no server */
};

struct keys_conf {
    struct keys_conf_key *keys;
    size_t nkeys;
};

void keys_conf_init(struct keys_conf *c);
void keys_conf_free(struct keys_conf *c);             /* wipes the secrets */

/* 1 if s can be a key's name */
int keys_conf_good_name(const char *s);

/* 1 if s can be a key's server (HOST:PORT) */
int keys_conf_good_server(const char *s);

/* Parse a key file, stream, or memory buffer into *c (initialized by keys_conf_init).
 * Returns 0, or -1 after printing errors as "label:line: message" (never quoting secrets).
 * On error, *c is wiped and freed so a bad file grants nothing. */
int keys_conf_parse(const char *path, struct keys_conf *c);
int keys_conf_parse_stream(FILE *f, const char *label, struct keys_conf *c);
int keys_conf_parse_buf(const char *buf, size_t len, const char *label, struct keys_conf *c);

/* If line is a `key <name> ...` entry, copy <name> into out and return 1; else return 0. */
int keys_conf_line_key_name(const char *line, char *out, size_t cap);

#endif /* KEYS_CONF_H */
