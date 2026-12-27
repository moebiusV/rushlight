/*
 * rushlight.h -- an encrypted, authenticated connection that needs no library (rushlight.h(3)).
 *
 * Copyright (c) 2026 David Walther.  ISC licence: see COPYING.
 *
 * SHA-256, HMAC and HKDF (RFC 6234, 2104, 5869), ChaCha20-Poly1305 (RFC 8439), X25519 (RFC 7748), the handshake and the records, for two ends
 * that hold the same 32-byte seed.  It does no input or output and reads no clock and no random source: the caller gives it 32 random bytes,
 * so the same code runs on every system and the tests are repeatable.  It compiles as C99 and as C17, old compilers included.
 * The protocol is in rushlight-protocol(7).
 *
 * By default every function is static inline (single-header, nothing to link).
 * For multi-file programs, define RUSH_DECL in headers/callers and RUSH_IMPL in exactly one .c file.
 */
#ifndef RUSH_H
#define RUSH_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(RUSH_DECL) && !defined(RUSH_IMPL)
#define RUSH_API extern
#define RUSH_INTERNAL static inline
#define RUSH_DECL_ONLY 1
#elif defined(RUSH_IMPL)
#define RUSH_API
#define RUSH_INTERNAL static
#define RUSH_DECL_ONLY 0
#else
#define RUSH_API static inline
#define RUSH_INTERNAL static inline
#define RUSH_DECL_ONLY 0
#endif

#ifdef __cplusplus
extern "C" {
#endif

enum {
    RUSH_KEY = 32, RUSH_ID = 8, RUSH_TAG = 16,
    RUSH_HELLO = 4 + 1 + RUSH_ID + 32 + 16,           /* the client's hello: its public key and its proof */
    RUSH_REPLY = 32 + RUSH_TAG,                       /* the server's reply */
    RUSH_LEN = 4,                                     /* the length in front of a record */
    RUSH_MAX_DATA = 16384,                            /* the most data in one record */
    RUSH_MAX_RECORD = RUSH_MAX_DATA + 1,              /* and its type byte in front */
    RUSH_REC_DATA = 0, RUSH_REC_EOF = 1, RUSH_REC_PING = 2,
    RUSH_VERSION = 3
};

typedef struct { uint8_t key[32]; uint64_t n; } RushDir;              /* one direction: its key and the next record's number */
typedef struct { RushDir send, recv; } RushSession;

typedef struct { uint8_t ck[32], h[32], k[32]; uint64_t n; } RushNoise;  /* the state of a Noise handshake */

typedef struct {                                                       /* what the client keeps between its hello and the reply */
    RushNoise noise;
    uint8_t secret[32];
} RushClient;

/* overwrite a secret so that the compiler cannot drop the writes */
static inline void rush_wipe(void *p, size_t n) { volatile uint8_t *v = (volatile uint8_t *)p; while (n--) *v++ = 0; }

/* wipe both directions of a session */
static inline void rush_session_wipe(RushSession *s) { rush_wipe(s, sizeof *s); }

/* 1 if equal, in a time that does not depend on where they differ */
static inline int rush_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    volatile unsigned d = 0;                          /* volatile: every byte is looked at, whatever the compiler knows */
    for (size_t i = 0; i < n; i++) d = d | (unsigned)(a[i] ^ b[i]);
    return d == 0;
}

#if RUSH_DECL_ONLY

RUSH_API void rush_client_hello(RushClient *c, const uint8_t id[RUSH_ID], const uint8_t seed[32],
                                const uint8_t random[32], uint8_t hello[RUSH_HELLO]);
RUSH_API int  rush_client_finish(RushClient *c, const uint8_t reply[RUSH_REPLY], RushSession *s);
RUSH_API int  rush_hello_id(const uint8_t hello[RUSH_HELLO], uint8_t id[RUSH_ID]);
RUSH_API int  rush_hello_check(const uint8_t hello[RUSH_HELLO], const uint8_t seed[32]);
RUSH_API int  rush_server(const uint8_t hello[RUSH_HELLO], const uint8_t seed[32],
                          const uint8_t random[32], uint8_t reply[RUSH_REPLY], RushSession *s);
RUSH_API int  rush_seal(RushDir *d, uint8_t *rec, size_t n);
RUSH_API long rush_record_len(const uint8_t len[RUSH_LEN]);
RUSH_API int  rush_open(RushDir *d, uint8_t *rec, size_t n);

#else /* !RUSH_DECL_ONLY */

RUSH_INTERNAL uint32_t rush_le32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }
RUSH_INTERNAL void rush_put_le32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
RUSH_INTERNAL void rush_put_le64(uint8_t *p, uint64_t v) { rush_put_le32(p, (uint32_t)v); rush_put_le32(p + 4, (uint32_t)(v >> 32)); }
RUSH_INTERNAL uint32_t rush_be32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3]; }
RUSH_INTERNAL void rush_put_be32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
RUSH_INTERNAL void rush_put_be64(uint8_t *p, uint64_t v) { rush_put_be32(p, (uint32_t)(v >> 32)); rush_put_be32(p + 4, (uint32_t)v); }

/* ------------------------------------------------------------------ SHA-256, HMAC, HKDF */

typedef struct { uint32_t h[8]; uint64_t n; uint8_t buf[64]; size_t fill; } RushSha;

RUSH_INTERNAL uint32_t rush_ror(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

RUSH_INTERNAL void rush_sha_block(uint32_t h[8], const uint8_t *p)
{
    static const uint32_t k[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };
    uint32_t w[64], v[8];
    for (int i = 0; i < 16; i++) w[i] = rush_be32(p + 4 * i);
    for (int i = 16; i < 64; i++) {
        uint32_t a = w[i - 15], b = w[i - 2];
        w[i] = w[i - 16] + (rush_ror(a, 7) ^ rush_ror(a, 18) ^ (a >> 3)) + w[i - 7] + (rush_ror(b, 17) ^ rush_ror(b, 19) ^ (b >> 10));
    }
    memcpy(v, h, sizeof v);
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = v[7] + (rush_ror(v[4], 6) ^ rush_ror(v[4], 11) ^ rush_ror(v[4], 25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) + k[i] + w[i];
        uint32_t t2 = (rush_ror(v[0], 2) ^ rush_ror(v[0], 13) ^ rush_ror(v[0], 22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        v[7] = v[6]; v[6] = v[5]; v[5] = v[4]; v[4] = v[3] + t1; v[3] = v[2]; v[2] = v[1]; v[1] = v[0]; v[0] = t1 + t2;
    }
    for (int i = 0; i < 8; i++) h[i] += v[i];
    rush_wipe(w, sizeof w); rush_wipe(v, sizeof v);
}

RUSH_INTERNAL void rush_sha_init(RushSha *s)
{
    static const uint32_t h0[8] = { 0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19 };
    memcpy(s->h, h0, sizeof h0); s->n = 0; s->fill = 0;
}

RUSH_INTERNAL void rush_sha_update(RushSha *s, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    s->n += len;
    while (len) {
        size_t take = 64 - s->fill; if (take > len) take = len;
        memcpy(s->buf + s->fill, p, take); s->fill += take; p += take; len -= take;
        if (s->fill == 64) { rush_sha_block(s->h, s->buf); s->fill = 0; }
    }
}

RUSH_INTERNAL void rush_sha_final(RushSha *s, uint8_t out[32])
{
    uint64_t bits = s->n * 8;
    uint8_t pad[72] = { 0x80 };
    size_t npad = (s->fill < 56 ? 56 : 120) - s->fill;
    rush_put_be64(pad + npad, bits);
    rush_sha_update(s, pad, npad + 8);
    for (int i = 0; i < 8; i++) rush_put_be32(out + 4 * i, s->h[i]);
    rush_wipe(s, sizeof *s);
}

RUSH_INTERNAL void rush_sha256(const void *data, size_t len, uint8_t out[32]) { RushSha s; rush_sha_init(&s); rush_sha_update(&s, data, len); rush_sha_final(&s, out); }

/* HMAC-SHA256 of the two pieces m1 and m2 (either may be empty) */
RUSH_INTERNAL void rush_hmac(const uint8_t *key, size_t klen, const void *m1, size_t n1, const void *m2, size_t n2, uint8_t out[32])
{
    uint8_t k[64] = { 0 }, pad[64], inner[32];
    RushSha s;
    if (klen > 64) rush_sha256(key, klen, k); else if (klen) memcpy(k, key, klen);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    rush_sha_init(&s); rush_sha_update(&s, pad, 64); if (n1) rush_sha_update(&s, m1, n1); if (n2) rush_sha_update(&s, m2, n2); rush_sha_final(&s, inner);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    rush_sha_init(&s); rush_sha_update(&s, pad, 64); rush_sha_update(&s, inner, 32); rush_sha_final(&s, out);
    rush_wipe(k, sizeof k); rush_wipe(pad, sizeof pad); rush_wipe(inner, sizeof inner);
}

RUSH_INTERNAL void rush_hkdf_extract(const uint8_t *salt, size_t slen, const uint8_t *ikm, size_t ilen, uint8_t prk[32])
{
    rush_hmac(salt, slen, ikm, ilen, NULL, 0, prk);
}

/* HKDF-Expand with SHA-256; n at most 255 * 32, info at most 128 bytes */
RUSH_INTERNAL int rush_hkdf_expand(const uint8_t prk[32], const void *info, size_t ilen, uint8_t *out, size_t n)
{
    uint8_t t[32], msg[129];
    size_t tl = 0;
    if (ilen > 128 || n > 255 * 32) return -1;
    if (ilen) memcpy(msg, info, ilen);
    for (uint8_t i = 1; n; i++) {
        size_t take = n < 32 ? n : 32;
        msg[ilen] = i;
        rush_hmac(prk, 32, t, tl, msg, ilen + 1, t);
        tl = 32;
        memcpy(out, t, take); out += take; n -= take;
    }
    rush_wipe(t, sizeof t); rush_wipe(msg, sizeof msg);
    return 0;
}

/* ------------------------------------------------------------------ ChaCha20 (RFC 8439): the keyed XOR pad */

RUSH_INTERNAL uint32_t rush_rol(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

RUSH_INTERNAL void rush_quarter(uint32_t *x, int a, int b, int c, int d)
{
    x[a] += x[b]; x[d] = rush_rol(x[d] ^ x[a], 16); x[c] += x[d]; x[b] = rush_rol(x[b] ^ x[c], 12);
    x[a] += x[b]; x[d] = rush_rol(x[d] ^ x[a], 8);  x[c] += x[d]; x[b] = rush_rol(x[b] ^ x[c], 7);
}

RUSH_INTERNAL void rush_chacha_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64])
{
    uint32_t in[16], x[16];
    in[0] = 0x61707865; in[1] = 0x3320646e; in[2] = 0x79622d32; in[3] = 0x6b206574;
    for (int i = 0; i < 8; i++) in[4 + i] = rush_le32(key + 4 * i);
    in[12] = counter;
    for (int i = 0; i < 3; i++) in[13 + i] = rush_le32(nonce + 4 * i);
    memcpy(x, in, sizeof x);
    for (int i = 0; i < 10; i++) {
        rush_quarter(x, 0, 4, 8, 12); rush_quarter(x, 1, 5, 9, 13); rush_quarter(x, 2, 6, 10, 14); rush_quarter(x, 3, 7, 11, 15);
        rush_quarter(x, 0, 5, 10, 15); rush_quarter(x, 1, 6, 11, 12); rush_quarter(x, 2, 7, 8, 13); rush_quarter(x, 3, 4, 9, 14);
    }
    for (int i = 0; i < 16; i++) rush_put_le32(out + 4 * i, x[i] + in[i]);
    rush_wipe(in, sizeof in); rush_wipe(x, sizeof x);
}

RUSH_INTERNAL void rush_chacha_xor(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t *data, size_t n)
{
    uint8_t block[64];
    while (n) {
        size_t take = n < 64 ? n : 64;
        rush_chacha_block(key, counter++, nonce, block);
        for (size_t i = 0; i < take; i++) data[i] ^= block[i];
        data += take; n -= take;
    }
    rush_wipe(block, sizeof block);
}

/* ------------------------------------------------------------------ Poly1305, five 26-bit limbs */

typedef struct { uint32_t r[5], h[5], pad[4]; uint8_t buf[16]; size_t fill; } RushPoly;

RUSH_INTERNAL void rush_poly_init(RushPoly *p, const uint8_t key[32])
{
    p->r[0] = rush_le32(key) & 0x3ffffff;
    p->r[1] = (rush_le32(key + 3) >> 2) & 0x3ffff03;
    p->r[2] = (rush_le32(key + 6) >> 4) & 0x3ffc0ff;
    p->r[3] = (rush_le32(key + 9) >> 6) & 0x3f03fff;
    p->r[4] = (rush_le32(key + 12) >> 8) & 0x00fffff;
    for (int i = 0; i < 5; i++) p->h[i] = 0;
    for (int i = 0; i < 4; i++) p->pad[i] = rush_le32(key + 16 + 4 * i);
    p->fill = 0;
}

RUSH_INTERNAL void rush_poly_block(RushPoly *p, const uint8_t m[16], uint32_t hibit)
{
    const uint32_t r0 = p->r[0], r1 = p->r[1], r2 = p->r[2], r3 = p->r[3], r4 = p->r[4], s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2], h3 = p->h[3], h4 = p->h[4], c;
    h0 += rush_le32(m) & 0x3ffffff;
    h1 += (rush_le32(m + 3) >> 2) & 0x3ffffff;
    h2 += (rush_le32(m + 6) >> 4) & 0x3ffffff;
    h3 += (rush_le32(m + 9) >> 6) & 0x3ffffff;
    h4 += (rush_le32(m + 12) >> 8) | hibit;
    uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
    uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
    uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
    uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
    uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;
    c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff;
    d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff;
    d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff;
    d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff;
    d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;
    p->h[0] = h0; p->h[1] = h1; p->h[2] = h2; p->h[3] = h3; p->h[4] = h4;
}

RUSH_INTERNAL void rush_poly_update(RushPoly *p, const uint8_t *m, size_t n)
{
    while (n) {
        size_t take = 16 - p->fill; if (take > n) take = n;
        memcpy(p->buf + p->fill, m, take); p->fill += take; m += take; n -= take;
        if (p->fill == 16) { rush_poly_block(p, p->buf, 1u << 24); p->fill = 0; }
    }
}

RUSH_INTERNAL void rush_poly_final(RushPoly *p, uint8_t tag[16])
{
    if (p->fill) {
        p->buf[p->fill] = 1;
        memset(p->buf + p->fill + 1, 0, 15 - p->fill);
        rush_poly_block(p, p->buf, 0);
    }
    uint32_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2], h3 = p->h[3], h4 = p->h[4], c, g0, g1, g2, g3, g4, mask;
    c = h1 >> 26; h1 &= 0x3ffffff;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffff;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffff;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffff;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
    h1 += c;
    g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
    g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    g4 = h4 + c - (1u << 26);
    mask = (g4 >> 31) - 1;                              /* all ones if h >= 2^130 - 5: then take g */
    h0 = (h0 & ~mask) | (g0 & mask); h1 = (h1 & ~mask) | (g1 & mask); h2 = (h2 & ~mask) | (g2 & mask);
    h3 = (h3 & ~mask) | (g3 & mask); h4 = (h4 & ~mask) | (g4 & mask);
    uint32_t w0 = h0 | (h1 << 26), w1 = (h1 >> 6) | (h2 << 20), w2 = (h2 >> 12) | (h3 << 14), w3 = (h3 >> 18) | (h4 << 8);
    uint64_t f;
    f = (uint64_t)w0 + p->pad[0];              rush_put_le32(tag, (uint32_t)f);
    f = (uint64_t)w1 + p->pad[1] + (f >> 32);  rush_put_le32(tag + 4, (uint32_t)f);
    f = (uint64_t)w2 + p->pad[2] + (f >> 32);  rush_put_le32(tag + 8, (uint32_t)f);
    f = (uint64_t)w3 + p->pad[3] + (f >> 32);  rush_put_le32(tag + 12, (uint32_t)f);
    rush_wipe(p, sizeof *p);
}

/* ------------------------------------------------------------------ ChaCha20-Poly1305, the AEAD */

RUSH_INTERNAL void rush_tag(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t an, const uint8_t *ct, size_t n, uint8_t tag[16])
{
    static const uint8_t zero[16] = { 0 };
    uint8_t block[64], lens[16];
    RushPoly p;
    rush_chacha_block(key, 0, nonce, block);
    rush_poly_init(&p, block);
    if (an) rush_poly_update(&p, aad, an);
    rush_poly_update(&p, zero, (16 - an % 16) % 16);
    if (n) rush_poly_update(&p, ct, n);
    rush_poly_update(&p, zero, (16 - n % 16) % 16);
    rush_put_le64(lens, an); rush_put_le64(lens + 8, n);
    rush_poly_update(&p, lens, 16);
    rush_poly_final(&p, tag);
    rush_wipe(block, sizeof block);
}

/* encrypt data in place and give its tag */
RUSH_INTERNAL void rush_aead_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t an, uint8_t *data, size_t n, uint8_t tag[16])
{
    rush_chacha_xor(key, 1, nonce, data, n);
    rush_tag(key, nonce, aad, an, data, n, tag);
}

/* check the tag, then decrypt in place; 0, or -1 with the data untouched */
RUSH_INTERNAL int rush_aead_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t an, uint8_t *data, size_t n, const uint8_t tag[16])
{
    uint8_t want[16];
    int ok;
    rush_tag(key, nonce, aad, an, data, n, want);
    ok = rush_equal(want, tag, 16);
    rush_wipe(want, sizeof want);
    if (!ok) return -1;
    rush_chacha_xor(key, 1, nonce, data, n);
    return 0;
}

/* ------------------------------------------------------------------ X25519 (RFC 7748), sixteen 16-bit limbs, constant time (after TweetNaCl) */

typedef int64_t RushFe[16];

RUSH_INTERNAL void rush_fe_carry(RushFe o)
{
    for (int i = 0; i < 16; i++) {
        o[i] += (int64_t)1 << 16;
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c * 65536;
    }
}

RUSH_INTERNAL void rush_fe_swap(RushFe p, RushFe q, int b)
{
    volatile int64_t v = b;                           /* volatile: the compiler cannot know that b is 0 or 1, and branch on it */
    int64_t c = ~(v - 1);
    for (int i = 0; i < 16; i++) { int64_t t = c & (p[i] ^ q[i]); p[i] ^= t; q[i] ^= t; }
}

RUSH_INTERNAL void rush_fe_add(RushFe o, const RushFe a, const RushFe b) { for (int i = 0; i < 16; i++) o[i] = a[i] + b[i]; }
RUSH_INTERNAL void rush_fe_sub(RushFe o, const RushFe a, const RushFe b) { for (int i = 0; i < 16; i++) o[i] = a[i] - b[i]; }

RUSH_INTERNAL void rush_fe_mul(RushFe o, const RushFe a, const RushFe b)
{
    int64_t t[31] = { 0 };
    for (int i = 0; i < 16; i++) for (int j = 0; j < 16; j++) t[i + j] += a[i] * b[j];
    for (int i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; i++) o[i] = t[i];
    rush_fe_carry(o); rush_fe_carry(o);
    rush_wipe(t, sizeof t);
}

RUSH_INTERNAL void rush_fe_pack(uint8_t out[32], const RushFe n)
{
    RushFe t, m;
    memcpy(t, n, sizeof t);
    rush_fe_carry(t); rush_fe_carry(t); rush_fe_carry(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) { m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1); m[i - 1] &= 0xffff; }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        rush_fe_swap(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) { out[2 * i] = (uint8_t)t[i]; out[2 * i + 1] = (uint8_t)(t[i] >> 8); }
    rush_wipe(t, sizeof t); rush_wipe(m, sizeof m);
}

/* out = scalar * point */
RUSH_INTERNAL void rush_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32])
{
    static const RushFe a24 = { 0xdb41, 1 };
    uint8_t z[32];
    RushFe x, a = { 1 }, b, c = { 0 }, d = { 1 }, e, f;
    memcpy(z, scalar, 32);
    z[31] = (uint8_t)((z[31] & 127) | 64); z[0] &= 248;
    for (int i = 0; i < 16; i++) x[i] = point[2 * i] + ((int64_t)point[2 * i + 1] << 8);
    x[15] &= 0x7fff;
    memcpy(b, x, sizeof b);
    for (int i = 254; i >= 0; i--) {
        int r = (z[i >> 3] >> (i & 7)) & 1;
        rush_fe_swap(a, b, r); rush_fe_swap(c, d, r);
        rush_fe_add(e, a, c); rush_fe_sub(a, a, c); rush_fe_add(c, b, d); rush_fe_sub(b, b, d);
        rush_fe_mul(d, e, e); rush_fe_mul(f, a, a); rush_fe_mul(a, c, a); rush_fe_mul(c, b, e);
        rush_fe_add(e, a, c); rush_fe_sub(a, a, c); rush_fe_mul(b, a, a); rush_fe_sub(c, d, f);
        rush_fe_mul(a, c, a24); rush_fe_add(a, a, d); rush_fe_mul(c, c, a); rush_fe_mul(a, d, f);
        rush_fe_mul(d, b, x); rush_fe_mul(b, e, e);
        rush_fe_swap(a, b, r); rush_fe_swap(c, d, r);
    }
    /* c = 1 / c, by Fermat */
    memcpy(e, c, sizeof e);
    for (int i = 253; i >= 0; i--) { rush_fe_mul(e, e, e); if (i != 2 && i != 4) rush_fe_mul(e, e, c); }
    rush_fe_mul(a, a, e);
    rush_fe_pack(out, a);
    rush_wipe(z, sizeof z);
    rush_wipe(x, sizeof x); rush_wipe(a, sizeof a); rush_wipe(b, sizeof b);
    rush_wipe(c, sizeof c); rush_wipe(d, sizeof d); rush_wipe(e, sizeof e); rush_wipe(f, sizeof f);
}

RUSH_INTERNAL void rush_x25519_base(uint8_t out[32], const uint8_t scalar[32])
{
    static const uint8_t nine[32] = { 9 };
    rush_x25519(out, scalar, nine);
}

/* ------------------------------------------------------------------ the handshake: Noise_NNpsk0_25519_ChaChaPoly_SHA256 */

/*   -> psk, e          the client's public key, and a tag that only a holder of the seed can make
 *   <- e, ee           the server's public key, and its own tag
 * The names below are those of the Noise specification (noiseprotocol.org). */

RUSH_INTERNAL void rush_nonce(uint64_t n, uint8_t nonce[12]) { memset(nonce, 0, 4); rush_put_le64(nonce + 4, n); }

RUSH_INTERNAL void rush_mix_hash(RushNoise *ns, const uint8_t *data, size_t n)
{
    RushSha s;
    rush_sha_init(&s); rush_sha_update(&s, ns->h, 32); if (n) rush_sha_update(&s, data, n); rush_sha_final(&s, ns->h);
}

/* HKDF(ck, ikm) with 2 or 3 outputs of 32 bytes; the first is the new ck */
RUSH_INTERNAL void rush_noise_kdf(const uint8_t ck[32], const uint8_t *ikm, size_t ilen, uint8_t *out, size_t n)
{
    uint8_t prk[32];
    rush_hkdf_extract(ck, 32, ikm, ilen, prk);
    (void)rush_hkdf_expand(prk, NULL, 0, out, n);
    rush_wipe(prk, sizeof prk);
}

RUSH_INTERNAL void rush_mix_key(RushNoise *ns, const uint8_t ikm[32])
{
    uint8_t out[64];
    rush_noise_kdf(ns->ck, ikm, 32, out, sizeof out);
    memcpy(ns->ck, out, 32); memcpy(ns->k, out + 32, 32); ns->n = 0;
    rush_wipe(out, sizeof out);
}

RUSH_INTERNAL void rush_mix_key_and_hash(RushNoise *ns, const uint8_t psk[32])
{
    uint8_t out[96];
    rush_noise_kdf(ns->ck, psk, 32, out, sizeof out);
    memcpy(ns->ck, out, 32); rush_mix_hash(ns, out + 32, 32); memcpy(ns->k, out + 64, 32); ns->n = 0;
    rush_wipe(out, sizeof out);
}

/* buf holds n bytes of payload and room for the tag */
RUSH_INTERNAL void rush_encrypt_and_hash(RushNoise *ns, uint8_t *buf, size_t n)
{
    uint8_t nonce[12];
    rush_nonce(ns->n++, nonce);
    rush_aead_seal(ns->k, nonce, ns->h, 32, buf, n, buf + n);
    rush_mix_hash(ns, buf, n + RUSH_TAG);
}

/* buf holds n bytes and their tag; 0 and the payload in place, or -1 */
RUSH_INTERNAL int rush_decrypt_and_hash(RushNoise *ns, uint8_t *buf, size_t n)
{
    RushNoise next = *ns;
    uint8_t nonce[12];
    int rc;
    rush_mix_hash(&next, buf, n + RUSH_TAG);             /* over the ciphertext, before it is decrypted in place */
    rush_nonce(ns->n, nonce);
    rc = rush_aead_open(ns->k, nonce, ns->h, 32, buf, n, buf + n);
    if (rc == 0) { memcpy(ns->h, next.h, 32); ns->n++; }
    rush_wipe(&next, sizeof next);
    return rc;
}

RUSH_INTERNAL void rush_noise_start(RushNoise *ns, const uint8_t *prologue, size_t n)
{
    static const char name[] = "Noise_NNpsk0_25519_ChaChaPoly_SHA256";
    memset(ns, 0, sizeof *ns);
    rush_sha256((const uint8_t *)name, sizeof name - 1, ns->h);     /* longer than 32 bytes, so hashed */
    memcpy(ns->ck, ns->h, 32);
    rush_mix_hash(ns, prologue, n);
}

/* in a pre-shared key handshake a public key is mixed into the keys too */
RUSH_INTERNAL void rush_mix_e(RushNoise *ns, const uint8_t e[32]) { rush_mix_hash(ns, e, 32); rush_mix_key(ns, e); }

/* message 1, "psk, e": msg is 32 + n + 16 bytes */
RUSH_INTERNAL void rush_write1(RushNoise *ns, const uint8_t psk[32], const uint8_t secret[32], const uint8_t *payload, size_t n, uint8_t *msg)
{
    rush_mix_key_and_hash(ns, psk);
    rush_x25519_base(msg, secret);
    rush_mix_e(ns, msg);
    if (n) memcpy(msg + 32, payload, n);
    rush_encrypt_and_hash(ns, msg + 32, n);
}

/* msg is changed: the payload is left at msg + 32 */
RUSH_INTERNAL int rush_read1(RushNoise *ns, const uint8_t psk[32], uint8_t *msg, size_t n)
{
    rush_mix_key_and_hash(ns, psk);
    rush_mix_e(ns, msg);
    return rush_decrypt_and_hash(ns, msg + 32, n);
}

/* "ee".  -1 if the other end's public key gives an all-zero shared secret */
RUSH_INTERNAL int rush_mix_dh(RushNoise *ns, const uint8_t secret[32], const uint8_t peer[32])
{
    static const uint8_t zero[32] = { 0 };
    uint8_t dh[32];
    int rc = -1;
    rush_x25519(dh, secret, peer);
    if (!rush_equal(dh, zero, 32)) { rush_mix_key(ns, dh); rc = 0; }
    rush_wipe(dh, sizeof dh);
    return rc;
}

/* message 2, "e, ee": re is the client's public key */
RUSH_INTERNAL int rush_write2(RushNoise *ns, const uint8_t secret[32], const uint8_t re[32], const uint8_t *payload, size_t n, uint8_t *msg)
{
    rush_x25519_base(msg, secret);
    rush_mix_e(ns, msg);
    if (rush_mix_dh(ns, secret, re) != 0) return -1;
    if (n) memcpy(msg + 32, payload, n);
    rush_encrypt_and_hash(ns, msg + 32, n);
    return 0;
}

RUSH_INTERNAL int rush_read2(RushNoise *ns, const uint8_t secret[32], uint8_t *msg, size_t n)
{
    rush_mix_e(ns, msg);
    if (rush_mix_dh(ns, secret, msg) != 0) return -1;
    return rush_decrypt_and_hash(ns, msg + 32, n);
}

/* "Split": the keys of the two directions, the client's first */
RUSH_INTERNAL void rush_split(const RushNoise *ns, uint8_t c2s[32], uint8_t s2c[32])
{
    uint8_t out[64];
    rush_noise_kdf(ns->ck, NULL, 0, out, sizeof out);
    memcpy(c2s, out, 32); memcpy(s2c, out + 32, 32);
    rush_wipe(out, sizeof out);
}

/* make the hello; random is 32 bytes from the system's random source, used for this connection only */
RUSH_API void rush_client_hello(RushClient *c, const uint8_t id[RUSH_ID], const uint8_t seed[32],
                                const uint8_t random[32], uint8_t hello[RUSH_HELLO])
{
    memcpy(hello, "RUSH", 4);
    hello[4] = RUSH_VERSION;
    memcpy(hello + 5, id, RUSH_ID);
    memcpy(c->secret, random, 32);
    rush_noise_start(&c->noise, hello, 5 + RUSH_ID);      /* the prologue: what goes in the clear in front */
    rush_write1(&c->noise, seed, c->secret, NULL, 0, hello + 5 + RUSH_ID);
}

/* The server's reply proves that it holds the seed.  0: the session is ready.  -1: not our server (or the wrong key), with *s wiped.
 * The client's state is always wiped. */
RUSH_API int rush_client_finish(RushClient *c, const uint8_t reply[RUSH_REPLY], RushSession *s)
{
    uint8_t msg[RUSH_REPLY];
    int rc = -1;
    memcpy(msg, reply, sizeof msg);
    if (rush_read2(&c->noise, c->secret, msg, 0) == 0) {
        rush_split(&c->noise, s->send.key, s->recv.key);
        s->send.n = s->recv.n = 0;
        rc = 0;
    } else {
        rush_wipe(s, sizeof *s);
    }
    rush_wipe(c, sizeof *c);
    return rc;
}

/* the key id of a hello, or -1 if it is not one */
RUSH_API int rush_hello_id(const uint8_t hello[RUSH_HELLO], uint8_t id[RUSH_ID])
{
    if (memcmp(hello, "RUSH", 4) != 0 || hello[4] != RUSH_VERSION) return -1;
    memcpy(id, hello + 5, RUSH_ID);
    return 0;
}

/* read a hello into a handshake state; 0 if it was made with this seed */
RUSH_INTERNAL int rush_take_hello(RushNoise *ns, const uint8_t hello[RUSH_HELLO], const uint8_t seed[32])
{
    uint8_t id[RUSH_ID], msg[32 + RUSH_TAG];
    if (rush_hello_id(hello, id) != 0) return -1;
    rush_noise_start(ns, hello, 5 + RUSH_ID);
    memcpy(msg, hello + 5 + RUSH_ID, sizeof msg);
    return rush_read1(ns, seed, msg, 0);
}

/* 0 if the hello was made by a holder of this seed.  It costs only hashing, so a server can do it before anything dearer.  It does not show
 * that the hello is new: the client's first record does that. */
RUSH_API int rush_hello_check(const uint8_t hello[RUSH_HELLO], const uint8_t seed[32])
{
    RushNoise ns;
    int rc = rush_take_hello(&ns, hello, seed);
    rush_wipe(&ns, sizeof ns);
    return rc;
}

RUSH_API int rush_server(const uint8_t hello[RUSH_HELLO], const uint8_t seed[32], const uint8_t random[32],
                         uint8_t reply[RUSH_REPLY], RushSession *s)
{
    RushNoise ns;
    int rc = -1;
    if (rush_take_hello(&ns, hello, seed) == 0 && rush_write2(&ns, random, hello + 5 + RUSH_ID, NULL, 0, reply) == 0) {
        rush_split(&ns, s->recv.key, s->send.key);
        s->send.n = s->recv.n = 0;
        rc = 0;
    } else {
        rush_wipe(s, sizeof *s);
    }
    rush_wipe(&ns, sizeof ns);
    return rc;
}

/* ------------------------------------------------------------------ the records */

/* rec is RUSH_LEN bytes of room, the n bytes of plaintext, RUSH_TAG bytes of room; it becomes the record to send.
 * 0, or -1 if n exceeds RUSH_MAX_RECORD or the record counter is exhausted (leaving d and rec untouched). */
RUSH_API int rush_seal(RushDir *d, uint8_t *rec, size_t n)
{
    uint8_t nonce[12];
    if (n > (size_t)RUSH_MAX_RECORD || d->n == UINT64_MAX) return -1;
    rush_put_be32(rec, (uint32_t)n);
    rush_nonce(d->n++, nonce);
    rush_aead_seal(d->key, nonce, NULL, 0, rec + RUSH_LEN, n, rec + RUSH_LEN + n);
    return 0;
}

/* the length of the plaintext of the record that starts with these bytes, or -1 if it is too long to be one */
RUSH_API long rush_record_len(const uint8_t len[RUSH_LEN])
{
    uint32_t n = rush_be32(len);
    return n > (uint32_t)RUSH_MAX_RECORD ? -1L : (long)n;
}

/* open a whole record in place: the plaintext is at rec + RUSH_LEN.
 * 0, or -1 (too long, counter exhausted, changed, out of order, repeated, another session): close */
RUSH_API int rush_open(RushDir *d, uint8_t *rec, size_t n)
{
    uint8_t nonce[12];
    if (n > (size_t)RUSH_MAX_RECORD || d->n == UINT64_MAX) return -1;
    rush_nonce(d->n, nonce);
    if (rush_aead_open(d->key, nonce, NULL, 0, rec + RUSH_LEN, n, rec + RUSH_LEN + n) != 0) return -1;
    d->n++;
    return 0;
}

#endif /* !RUSH_DECL_ONLY */

#ifdef __cplusplus
}
#endif

#endif /* RUSH_H */
