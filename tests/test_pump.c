/*
 * test_pump.c -- a plain side that stops taking data must not hold its connection for ever.
 *
 * Copyright (c) 2026 David Walther.  ISC licence: see COPYING.
 */
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include "pump.h"

int main(void)
{
    static unsigned char rec[RUSH_LEN + RUSH_MAX_RECORD + RUSH_TAG], fill[4096];
    int plain[2], wire[2], rc, i;
    RushSession us, them;
    long long t;
    pid_t pid;

    signal(SIGPIPE, SIG_IGN);
    memset(&us, 0, sizeof us);
    memset(&them, 0, sizeof them);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, plain) != 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, wire) != 0) return 2;
    pid = fork();
    if (pid < 0) return 2;
    if (pid == 0) {                                    /* the far end: records for as long as they are taken */
        close(wire[0]);
        for (i = 0; i < 4096; i++) {
            rec[RUSH_LEN] = RUSH_REC_DATA;
            memcpy(rec + RUSH_LEN + 1, fill, sizeof fill);
            if (rush_seal(&them.send, rec, 1 + sizeof fill) != 0) break;
            if (write(wire[1], rec, RUSH_LEN + 1 + sizeof fill + RUSH_TAG) <= 0) break;
        }
        sleep(10);
        _exit(0);
    }
    close(wire[1]);
    alarm(30);
    t = pump_now_ms();
    rc = pump(plain[0], wire[0], &us, 1000, NULL, NULL);    /* nothing ever reads plain[1] */
    t = pump_now_ms() - t;
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    printf("2 checks, %d failed\n", (rc != -1) + (t < 1000 || t > 8000));
    return rc != -1 || t < 1000 || t > 8000;
}
