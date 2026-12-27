<div align="center">

# rushlight

*a small light for old boxes*

**A lightweight encrypted, authenticated TCP tunnel: good enough for simple jobs that need some security.**<br>
It is for machines that cannot build a modern TLS stack. A C99 compiler, `make` and `sh`. No library but libc. A rushlight was the candle of a house that could not afford a better one.

[![License: ISC](https://img.shields.io/badge/license-ISC-blue.svg)](COPYING)
[![CI](https://github.com/moebiusV/rushlight/actions/workflows/ci.yml/badge.svg)](https://github.com/moebiusV/rushlight/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/moebiusV/rushlight?display_name=tag)](https://github.com/moebiusV/rushlight/releases/latest)
![C99](https://img.shields.io/badge/C-99-555)

<img src="docs/img/tunnel.svg" alt="a program talks to rushlight connect on its own machine; the traffic crosses the network encrypted to rushlight serve on the old box, which passes it to the service" width="900">

</div>

**rushlight lets you incorporate secure tunnels into your program as a single header file, about 700 lines of code:
a complete lightweight encryption, handshake and key exchange for basic use cases.**  Adding it to your C program is
one `#include` line, with nothing to link.  See [The header](#the-header).

## Do you need it?

| the old machine… | use |
|---|---|
| runs `sshd`, and you can log in | **ssh**: `ssh -L` or `-R` carries any port, and there is nothing to install |
| can build or install a current TLS library | **TLS** (stunnel, or your server's own) |
| has a C compiler but neither of those, or you cannot run `sshd` there | **rushlight** |

**How lightweight?**  1,000 times smaller than OpenSSL, which stunnel needs.

## Quick start

On the old machine, in front of a service that listens on `127.0.0.1:80`:

```sh
./configure && make && sudo make install
rushlight new-key laptop -s old.example.org:7000 > laptop.key
rushlight serve -l '*:7000' -t 127.0.0.1:80
```

Copy `laptop.key` to your machine over a channel you trust, then there:

```sh
rushlight add-key laptop.key && rm laptop.key
rushlight connect -l 127.0.0.1:8080
```

`http://127.0.0.1:8080` is now the old machine's service. `connect` is one tunnel: it carries one connection at a
time, and the next one waits. It can listen on a Unix socket only you can open (`-l ~/box.sock`). `add-key` took the server's address from the key file,
so there is nothing else to type.

## What you get

- **Any TCP protocol**, whichever end speaks first; each direction can end on its own.
- **A key for each client.** Run `rushlight del-key NAME` on the server and its open connections are cut within a few seconds.
- **A cut transfer cannot pass for a whole one**: a broken connection is reset, never closed cleanly.
- **Nothing for a stranger.** The service is not contacted until the client has proven that it holds a key.
- **Recorded traffic stays closed** even if a key is stolen later.
- **Small.** One program, one process per connection, no threads, no daemon framework, no configuration but the
  key file.

## rushlight and stunnel

| | stunnel | rushlight |
|---|---|---|
| protocol | TLS: the other end can be any TLS client or server (a browser, a mail client, curl) | its own: the other end must be rushlight |
| needs | OpenSSL, and a system that can build a current one | a C99 compiler and libc |
| who is let in | X.509 certificates, or pre-shared keys | a 256-bit shared key for each client, one line in a file |
| ciphers | negotiated from many | one fixed set, nothing to negotiate |
| configuration | `stunnel.conf`, many options | the command line and the key file |
| in your own program | no: it is a program, and to build TLS in you link a TLS library | one header, about 700 lines |

**Is the header better than stunnel?**  For building a tunnel into your own program, yes: stunnel is a separate
program on top of OpenSSL, and the header is about 700 lines that compile into yours.  Between two machines that can
build OpenSSL, no: use stunnel.

## How it works

<p align="center"><img src="docs/img/handshake.svg" alt="the client sends its key id, a fresh public key and a tag; the server replies with its own and a tag; the client's first record shows that its hello was not a repeat" width="900"></p>

| | |
|---|---|
| key exchange | X25519, new for every connection (RFC 7748) |
| handshake | `Noise_NNpsk0_25519_ChaChaPoly_SHA256` of the [Noise framework](https://noiseprotocol.org), with a 256-bit shared secret |
| key derivation | HKDF-SHA256 (RFC 5869), as Noise uses it: bound to everything sent in the clear |
| records | ChaCha20-Poly1305 (RFC 8439), a counter for a nonce |

The whole protocol is written down in [rushlight-protocol(7)](man/rushlight-protocol.7).

## The header

For whole tunnels there is also a library, `librushlight`: each tunnel is an object with a non-blocking step, so one
program can run as many as it likes (`pkg-config --cflags --libs rushlight`, [rushlight-link.h(3)](man/rushlight-link.h.3)).

[`src/rushlight.h`](src/rushlight.h) is all of the cryptography and the protocol in one file, for a program that
wants to build it in. It does no input or output and reads no clock and no random source: you give it the random bytes.
Both ends of a handshake and one record, in memory:

```c
#include <stdio.h>
#include <string.h>
#include <rushlight.h>

int main(void)
{
    /* in a real program the seed comes from a key file and the random bytes from the system */
    uint8_t id[RUSH_ID] = { 1 }, seed[RUSH_KEY] = { 2 }, r1[32] = { 3 }, r2[32] = { 4 };
    uint8_t hello[RUSH_HELLO], reply[RUSH_REPLY], rec[RUSH_LEN + 1 + 5 + RUSH_TAG];
    RushClient c;
    RushSession client, server;

    rush_client_hello(&c, id, seed, r1, hello);                           /* client sends hello  */
    if (rush_server(hello, seed, r2, reply, &server) != 0) return 1;      /* server sends reply  */
    if (rush_client_finish(&c, reply, &client) != 0) return 1;            /* both have the keys  */

    rec[RUSH_LEN] = RUSH_REC_PING;                                        /* first record proves client */
    if (rush_seal(&client.send, rec, 1) != 0) return 1;
    if (rush_open(&server.recv, rec, 1) != 0) return 1;

    rec[RUSH_LEN] = RUSH_REC_DATA;
    memcpy(rec + RUSH_LEN + 1, "hello", 5);
    if (rush_seal(&client.send, rec, 1 + 5) != 0) return 1;               /* rec goes on the wire */
    if (rush_open(&server.recv, rec, 1 + 5) != 0) return 1;
    printf("%.5s\n", (char *)rec + RUSH_LEN + 1);
    return 0;
}
```

The key can be built in too, so that the program reads no key file:

```sh
(umask 077; rushlight embed -n laptop > key.h)
```

[`examples/client.c`](examples/client.c) and [`examples/server.c`](examples/server.c) are a minimal client and server
built this way. They talk to each other, or to `rushlight serve` and `rushlight connect`. `make install` puts them,
with a Makefile, under `share/doc/rushlight/examples`; see [rushlight-examples(7)](man/rushlight-examples.7).
Anyone who can read such a program has its key.

See [rushlight.h(3)](man/rushlight.h.3).

## How it is tested

- The primitives against the RFCs' examples, and against OpenSSL on random input.
- The handshake and records, good and spoiled: flipped bits, repeats, reordering, wrong keys, bounds and counter limits.
- A real tunnel end to end: megabytes both ways, multi-key routing, a wrong key, unproven connection cap, a key removed while in use, a server that goes away.
- AddressSanitizer, UndefinedBehaviorSanitizer and libFuzzer.
- CI on glibc, musl (static PIE) and OpenBSD; built by hand with gcc 4.2.1 on OpenBSD 5.5.

`make check` also passes on 32-bit x86 and on big-endian s390x, under Alpine Linux.

## Limits

- 64 connections at once, 16 of them not yet proven (at most 2 per address; an IPv6 /64 counts as one). `serve` gives a connection a process only after a good hello.
- A key is as safe as the machine that holds it: the file must be mode 0600, not encrypted.
- The service sees every connection come from `rushlight`, not from the client's address.
- The key id goes in the clear, so an observer can tell which key is connecting.

## Documentation

[INSTALL](INSTALL) · [rushlight(1)](man/rushlight.1) · [rushlight-keys(5)](man/rushlight-keys.5) ·
[rushlight-protocol(7)](man/rushlight-protocol.7) · [rushlight.h(3)](man/rushlight.h.3) · [HACKING](HACKING) ·
[NEWS](NEWS)

It began as the "light link" of [wincan](https://github.com/moebiusV/wincan). ISC licence: see [COPYING](COPYING).
