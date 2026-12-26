/*
 * keys.h -- where the key file is, making, adding, removing and finding keys.
 */
#ifndef KEYS_H
#define KEYS_H

#include "keys_conf.h"

/* the file used without -k: $XDG_CONFIG_HOME/rushlight/keys, else $HOME/.config/rushlight/keys; 0, or -1 */
int keys_default_path(char *out, size_t cap);

/* read path; path must exist and have no group/other permissions ((mode & 0077) == 0).  0, or -1 after printing errors */
int keys_read(const char *path, struct keys_conf *c);

/* rushlight new-key, add-key and del-key: 0, or -1 with a message */
int keys_new(const char *path, const char *name, const char *server);
int keys_add(const char *path, const char *from);
int keys_del(const char *path, const char *name);

/* rushlight embed: the key of that name (NULL: the only key) as C, on standard output: 0, or -1 with a message */
int keys_embed(const char *path, const char *name);

#endif
