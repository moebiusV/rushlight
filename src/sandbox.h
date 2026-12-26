/*
 * sandbox.h -- give up what the process no longer needs.  configure picks one of sandbox_*.c.
 */
#ifndef SANDBOX_H
#define SANDBOX_H

/* pledge(2): from here on only these promises.  0, or -1 with errno; 0 where there is no pledge. */
int sandbox_pledge(const char *promises);

/* unveil(2): path is all of the file system that is left; NULL, NULL: no more.  0, or -1 with errno; 0 where there is no unveil. */
int sandbox_unveil(const char *path, const char *permissions);

#endif
