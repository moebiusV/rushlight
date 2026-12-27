# rushlight redesign

**Historical.**  This was a proposal made against 0.3.0 and is not a description of 0.4.0.  The three fixes under "First, fix"
were made.  Protocol 3 as released is Noise_NNpsk0, not the exchange drawn here: see [rushlight-protocol(7)](man/rushlight-protocol.7).

A proposal, not yet accepted.  It starts from rushlight 0.3.0 and gets there one step at a time, with `make check` passing after every step.

## The goal

One small program and one header that a person can read in an evening, building on a machine nobody has updated in fifteen years.

Three rules, in order:

1. **The handshake is plain.**  Someone who knows C, and not this code, can check it line by line.
2. **Nothing to install.**  A C99 compiler and libc.
3. **Small.**  Delete before adding.  Speed comes after size, except where old hardware makes a connection slow to start.

## Where it is now

About 2,100 lines of source and examples.  Built with `-Os` for x86-64 and stripped: 42 KB of code.

| file | lines | what |
|---|---|---|
| `rushlight.h` | 542 | ciphers, key exchange, handshake, records |
| `main.c` | 474 | commands, listening, both ends of the handshake |
| `keys.c`, `keys_conf.c` | 641 | the key file |
| `pump.c` | 169 | moving bytes both ways |

The shape is right and stays: no threads, a process per connection, no negotiation, a header that does no input or output.  The key file is now larger than the cryptography.  That is where the fat is.

## First, fix (no wire change)

**1. Random numbers.**  `configure` prefers `arc4random_buf`.  On some older BSD and macOS releases, which are the machines rushlight is for, `arc4random` is built on RC4.  Prefer `getentropy`, then `/dev/urandom`.  Use `arc4random` only where it is known not to be RC4.

**2. Lockout over IPv6.**  A client may hold 2 unproven connections per address, 16 in all.  One IPv6 customer usually has a whole /64, so eight addresses fill every slot.  Count IPv6 by /64.

**3. The key file check.**  `stat` then `fopen` checks one file and may read another.  Open once, then `fstat` what was opened.

## Protocol version 3

One change: the client proves it holds a key in its first message.

Today anyone who sends 45 bytes gets an X25519 operation and a reply, and the key id crosses the network in the clear.

```
now   client   "RUSH" | 2 | key id (8) | e_c (32)                45 bytes
      server   e_s (32) | tag (16)

v3    client   "RUSH" | 3 | e_c (32) | mac (16)                  53 bytes
      server   e_s (32) | tag (16)                               unchanged

hk  = HMAC-SHA256(seed, "rushlight v3 hello")
mac = first 16 bytes of HMAC-SHA256(hk, "RUSH" | 3 | e_c)
```

The server tries each key in its file until a `mac` matches.  If none does, it closes: no reply and no X25519.

| | |
|---|---|
| gained | a stranger cannot make the server do public-key work or get a byte out of it |
| gained | no key id on the wire, so an observer cannot link a client's connections by it |
| gained | no random secret to invent for unknown keys, and no id to look up |
| cost | 8 bytes, and a few hashes for each key in the file |
| not fixed | a **recorded** hello can be replayed and will be answered.  The replayer still cannot finish: it lacks `e_c`'s private half |

Stopping replay needs a clock or a memory of past hellos.  0.3.0 removed the clock on purpose, and old machines have bad ones, so replay stays.

The HKDF label becomes `rushlight v3`, so it matches the version byte.  Key exchange, records and nonces do not change.

The whole server check, as it should read:

```c
/* 0 if this hello was made by someone holding seed */
int rush_hello_check(const uint8_t hello[RUSH_HELLO], const uint8_t seed[32])
{
    uint8_t mac[32];
    if (memcmp(hello, "RUSH", 4) != 0 || hello[4] != RUSH_VERSION) return -1;
    rush_hello_mac(seed, hello, mac);              /* over the first 37 bytes */
    return rush_equal(mac, hello + 37, 16) ? 0 : -1;
}
```

Version 2 and 3 do not interoperate: upgrade both ends together.  `rush_hello_id` gives way to `rush_hello_check`, an API break that needs the author's yes.  Old key lines still load, the id ignored.

## Make it smaller

**The key file.**
- `append_replace` and `keys_del` each write a temporary file and rename it.  Make one function: copy the old file, leaving out one name, adding some text.
- `keys_conf_parse_stream` and `keys_conf_parse_buf` are the same loop twice.  Keep one.
- The parser is written by hand.  Project policy is a parser generated from an hbnf grammar, but 0.3.0 removed the generated one on purpose, so this is the author's call.

**main.c.**  `listen_on` has two `if` statements whose branches both just `continue`.  Delete them.

**One-file build.**  Ship `rushlight-all.c` in the tarball, made by joining the sources, so that a machine with a broken `make` can run:

```sh
cc -Os -o rushlight rushlight-all.c
```

It reads `/dev/urandom`.  The `configure` build stays the normal one.

## Keep, though it looks tempting to change

- **The slow, small X25519.**  Sixteen 16-bit limbs is short and checkable.  A faster one is several times the code.  Measure a handshake on the slowest real target before touching it.
- **C99.**  The targets have old compilers.
- **One cipher suite.**  Nothing to negotiate means nothing to downgrade.
- **The clear handshake code.**  Do not golf `rush_keys`, `rush_server` or `rush_client_finish`.

## Not doing

- **A single binary for every system** (Cosmopolitan style).  It targets 64-bit x86 and ARM, and the machines that need rushlight are often neither, or too old.  Portable source is the better tool here.
- **Server names in the handshake, clocks, a config file, threads.**

## Security review of this design

Read as an attacker.

| attack | result |
|---|---|
| stranger connects | closed at the `mac`; costs the server a file read and some hashes |
| stranger floods connections | can still fill the 16 unproven slots from enough networks; holds them up to 5 seconds each |
| replayed hello | answered; cannot send a valid first record |
| downgrade to v2 | a v3 server rejects version 2 outright |
| key stolen later | recorded sessions stay closed |
| key stolen now | the thief can pose as either end; `del-key` cuts them off the server |
| same key on two services | a client can be steered from one to the other; use a key per service (as now) |
| changed, repeated or cut records | connection dies and is reset, not closed cleanly |

Two limits to state in the manual:

- **Timing on old CPUs.**  The X25519 code has no secret-dependent branches or table lookups, but some old processors multiply in a time that depends on the values.  The key exchange secrets are used once, which limits what this leaks.
- **Log noise.**  Every stranger can cause a line in the log.  Count them and report once a minute.

This review is by the author of the design.  Before version 3 is released it needs a reader who did not write it.

## Testing

Add to what exists:

- run `test_vectors` and the tunnel test on a 32-bit and a big-endian system under QEMU (neither is tested today);
- fuzz `rush_hello_check`;
- a test that a wrong `mac` gets no bytes back;
- a test on the oldest system claimed, before each release.

## Order of work

1. Random source order, IPv6 /64, `fstat`.  Release 0.3.1.
2. Merge the duplicated key file code.
3. Big-endian and 32-bit tests.
4. Protocol 3: header, `main.c`, the examples, `rushlight-protocol(7)`, `rushlight.h(3)`.  Release 0.4.0.
5. One-file build.
