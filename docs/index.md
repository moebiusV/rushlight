---
title: rushlight
description: "A lightweight encrypted TCP tunnel: good enough for simple jobs that need some security"
---

<div align="center">

# rushlight

*a small light for old boxes*

**A lightweight encrypted, authenticated TCP tunnel: good enough for simple jobs that need some security.**<br>
It is for machines that cannot build a modern TLS stack. A C99 compiler, `make` and `sh`. No library but libc. A rushlight was the candle of a house that could not afford a better one.

[![License: ISC](https://img.shields.io/badge/license-ISC-blue.svg)](https://github.com/moebiusV/rushlight/blob/main/COPYING)
[![CI](https://github.com/moebiusV/rushlight/actions/workflows/ci.yml/badge.svg)](https://github.com/moebiusV/rushlight/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/moebiusV/rushlight?display_name=tag)](https://github.com/moebiusV/rushlight/releases/latest)
![C99](https://img.shields.io/badge/C-99-555)

<img src="img/tunnel.svg" alt="a program talks to rushlight connect on its own machine; the traffic crosses the network encrypted to rushlight serve on the old box, which passes it to the service" width="900">

</div>

**rushlight lets you incorporate secure tunnels into your program as a single header file, about 500 lines of code:
a complete lightweight encryption, handshake and key exchange for basic use cases.**  See [The header](#the-header).

## Do you need it?

| the old machine… | use |
|---|---|
| runs `sshd`, and you can log in | **ssh**: `ssh -L` or `-R` carries any port, and there is nothing to install |
| can build or install a current TLS library | **TLS** (stunnel, or your server's own) |
| has a C compiler but neither of those, or you cannot run `sshd` there | **rushlight** |

**Why not stunnel?**  stunnel is TLS, and TLS means OpenSSL, which the old box may not be able to build;
rushlight needs only a C compiler, and in return it talks only to another rushlight.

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

`http://127.0.0.1:8080` is now the old machine's service. `add-key` took the server's address from the key file,
so there is nothing else to type.

## What you get

- **Any TCP protocol**, whichever end speaks first; each direction can end on its own.
- **A key for each client.** Delete its line on the server and its open connections are cut within a few seconds.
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
| clocks | matter for certificate dates | must agree to within 30 to 60 seconds |
| in your own program | no: it is a program, and to build TLS in you link a TLS library | one header, about 500 lines |

**Is the header better than stunnel?**  Not in general; it does a different job.  stunnel is not something you
compile into a program, so the header's real rival is a TLS library.  The header is the better choice when both
ends are yours and you cannot have, or do not want, that library: it is one file that a person can read in an
evening, with no dependency and no build system.  TLS is the better choice whenever the other end is not yours,
or you need certificates.

## How it works

<p align="center"><img src="img/handshake.svg" alt="the client sends its key id, time step and a fresh public key; the server replies with its own and a tag; the client's first record proves it holds the key" width="900"></p>

| | |
|---|---|
| key exchange | X25519, new for every connection (RFC 7748) |
| authentication | a 256-bit shared secret, through HMAC of the half minute (a TOTP at full width) |
| key derivation | HKDF-SHA256 (RFC 5869), bound to everything sent in the clear |
| records | ChaCha20-Poly1305 (RFC 8439), a counter for a nonce, the length authenticated |

The whole protocol is written down in [rushlight-protocol(7)](https://github.com/moebiusV/rushlight/blob/main/man/rushlight-protocol.7).

## The header

[`src/rushlight.h`](https://github.com/moebiusV/rushlight/blob/main/src/rushlight.h) is all of the cryptography and the protocol in one file, for a program that
wants to build it in. It does no input or output and reads no clock and no random source: you give it the time and
random bytes. Both ends of a handshake and one record, in memory:

```c
#include <stdio.h>
#include <string.h>
#include <rushlight.h>

int main(void)
{
    /* in a real program the seed comes from a key file and the random bytes from the system */
    uint8_t id[RUSH_ID] = { 1 }, seed[RUSH_KEY] = { 2 }, r1[32] = { 3 }, r2[32] = { 4 };
    uint8_t hello[RUSH_HELLO], reply[RUSH_REPLY], rec[RUSH_LEN + 5 + RUSH_TAG];
    RushClient c;
    RushSession client, server;
    uint64_t now = 1800000000;

    rush_client_hello(&c, id, seed, now, r1, hello);                  /* client sends hello  */
    if (rush_server(hello, seed, now, r2, reply, &server) != 0) return 1;  /* server sends reply */
    if (rush_client_finish(&c, reply, &client, NULL) != 0) return 1;  /* both have the keys  */

    memcpy(rec + RUSH_LEN, "hello", 5);
    rush_seal(&client.send, rec, 5);                                  /* rec goes on the wire */
    if (rush_open(&server.recv, rec, 5) != 0) return 1;
    printf("%.5s\n", (char *)rec + RUSH_LEN);
    return 0;
}
```

See [rushlight.h(3)](https://github.com/moebiusV/rushlight/blob/main/man/rushlight.h.3).

## How it is tested

- The primitives against the RFCs' examples, and against OpenSSL on random input.
- The handshake and records, good and spoiled: flipped bits, repeats, reordering, wrong keys, wrong clocks.
- A real tunnel end to end: megabytes both ways, a wrong key, a key removed while in use, a server that goes away.
- AddressSanitizer, UndefinedBehaviorSanitizer and libFuzzer.
- CI on glibc, musl (static PIE) and OpenBSD; built by hand with gcc 4.2.1 on OpenBSD 5.5.

Not tested on big-endian or 32-bit hosts.

## Limits

- 64 connections at once, 8 of them not yet proven.
- Both clocks must agree to within 30 to 60 seconds.
- A key is as safe as the machine that holds it: the file is mode 0600, not encrypted.
- The service sees every connection come from `rushlight`, not from the client's address.
- The key id goes in the clear, so an observer can tell which key is connecting.

## Documentation

[INSTALL](https://github.com/moebiusV/rushlight/blob/main/INSTALL) · [rushlight(1)](https://github.com/moebiusV/rushlight/blob/main/man/rushlight.1) · [rushlight-keys(5)](https://github.com/moebiusV/rushlight/blob/main/man/rushlight-keys.5) ·
[rushlight-protocol(7)](https://github.com/moebiusV/rushlight/blob/main/man/rushlight-protocol.7) · [rushlight.h(3)](https://github.com/moebiusV/rushlight/blob/main/man/rushlight.h.3) · [HACKING](https://github.com/moebiusV/rushlight/blob/main/HACKING) ·
[NEWS](https://github.com/moebiusV/rushlight/blob/main/NEWS)

It began as the "light link" of [wincan](https://github.com/moebiusV/wincan). ISC licence: see [COPYING](https://github.com/moebiusV/rushlight/blob/main/COPYING).
