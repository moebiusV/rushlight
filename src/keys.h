/*
 * keys.h -- where the key file is, making and adding keys, finding one.
 */
#ifndef KEYS_H
#define KEYS_H

#include "keys_conf.h"

/* the file used without -k: $XDG_CONFIG_HOME/rushlight/keys, else $HOME/.config/rushlight/keys; 0, or -1 */
int keys_default_path(char *out, size_t cap);

/* read path; a file that is not there holds no keys.  0, or -1 after the errors have been printed */
int keys_read(const char *path, struct keys_conf *c);

/* rushlight new-key and rushlight add-key: 0, or -1 with a message */
int keys_new(const char *path, const char *name, const char *server);
int keys_add(const char *path, const char *from);

/* rushlight embed: the key of that name (NULL: the only key) as C, on standard output: 0, or -1 with a message */
int keys_embed(const char *path, const char *name);

#endif
