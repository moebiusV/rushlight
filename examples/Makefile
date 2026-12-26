# The example client and server, with a key built in (rushlight-examples(7)).
#     make                          the only key of your key file
#     make KEYARGS="-n laptop"      the key of that name
# In the source tree:  make RUSHLIGHT=../rushlight includedir=../src
CC = cc
CFLAGS = -std=c99 -D_DEFAULT_SOURCE -O2 -Wall
includedir = /usr/local/include
RUSHLIGHT = rushlight
KEYARGS =

all: client server

# holds the secret: written for you alone, and made only when it is not there
key.h:
	umask 077 && $(RUSHLIGHT) embed $(KEYARGS) > key.h.tmp && mv key.h.tmp key.h

client: client.c record.h key.h
	umask 077 && $(CC) $(CFLAGS) -I. -I$(includedir) -o client client.c
server: server.c record.h key.h
	umask 077 && $(CC) $(CFLAGS) -I. -I$(includedir) -o server server.c

clean:
	rm -f client server key.h.tmp
distclean: clean
	rm -f key.h
