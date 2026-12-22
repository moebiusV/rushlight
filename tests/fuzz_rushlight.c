/*
 * fuzz_rushlight.c -- libFuzzer target for what comes from the network and from a key file:  make fuzz  (needs clang).
 * The first byte chooses: the hello, the reply, a record, or the text of a key file.
 */
#include "rushlight.h"
#include "keys_conf.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const uint8_t seed[32] = { 1 }, rnd[32] = { 2 };
    uint8_t reply[RUSH_REPLY], hello[RUSH_HELLO];
    RushSession s;
    if (size < 1) return 0;
    int what = data[0] % 4;
    data++; size--;
    if (what == 0 && size >= RUSH_HELLO) {
        rush_server(data, seed, 1800000000, rnd, reply, &s);
    } else if (what == 1 && size >= RUSH_REPLY) {
        RushClient c; uint8_t id[RUSH_ID] = { 0 }; long long off;
        rush_client_hello(&c, id, seed, 1800000000, rnd, hello);
        rush_client_finish(&c, data, &s, &off);
    } else if (what == 2 && size >= RUSH_LEN + RUSH_TAG) {
        long n = rush_record_len(data);
        if (n >= 0 && (size_t)n == size - RUSH_LEN - RUSH_TAG) {
            uint8_t *rec = (uint8_t *)malloc(size);
            RushDir d = { { 3 }, 0 };
            memcpy(rec, data, size);
            rush_open(&d, rec, (size_t)n);
            free(rec);
        }
    } else if (what == 3) {
        char path[] = "/tmp/fuzz_rushlight.XXXXXX";
        struct keys_conf k;
        int fd = mkstemp(path);
        if (fd < 0) return 0;
        if (write(fd, data, size) == (ssize_t)size) { keys_conf_init(&k); keys_conf_parse(path, &k); keys_conf_free(&k); }
        close(fd); unlink(path);
    }
    return 0;
}
