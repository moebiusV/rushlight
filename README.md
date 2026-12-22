# rushlight

An encrypted, authenticated TCP tunnel for machines that cannot build a modern TLS stack.  It needs a C compiler
(C99 is enough), `make` and `sh`, and no library but libc.  It has been built and tested with gcc 4.2.1 on
OpenBSD 5.5 and with a current gcc on Debian.

A rushlight was the candle of a house that could not afford a better one.

> **The cryptography is implemented here and has not been independently audited.**  It uses standard primitives
> (X25519, ChaCha20-Poly1305, HKDF-SHA256), is checked against the RFCs' examples and against OpenSSL, and is
> fuzzed.  That is not an audit.  Where you can have TLS or ssh, use them.

## Use

On the old machine, in front of a service that listens on 127.0.0.1:80:

    rushlight new-key laptop -s old.example.org:7000 > laptop.key
    rushlight serve -l '*:7000' -t 127.0.0.1:80

Copy `laptop.key` to the other machine over a channel you trust (`scp`), then there:

    rushlight add-key laptop.key && rm laptop.key
    rushlight connect -l 127.0.0.1:8080

A connection to 127.0.0.1:8080 now reaches the service, encrypted between the two machines.  Removing the key's
line on the server cuts its connections within a few seconds.

## Install

    ./configure && make && make check && sudo make install

See [INSTALL](INSTALL), and the manual pages rushlight(1), rushlight-keys(5), rushlight-protocol(7) and
rushlight.h(3).

## The header

`src/rushlight.h` is the whole of the cryptography and the protocol in one file, for a program that wants to build
it in.  It does no input or output and reads no clock and no random source.  See rushlight.h(3).

## Limits

- Each connection is a process; 64 at once, 8 not yet proven.
- Both clocks must agree within 30 to 60 seconds.
- A key is as good as the machine that holds it: the file is mode 0600, not encrypted.
- Not tested on big-endian or 32-bit hosts.

ISC licence: see [COPYING](COPYING).
