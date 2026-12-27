/*
 * test_vectors.c -- src/rushlight.h against the examples of the RFCs, then the handshake and the records, good and spoiled.  No library.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "random.h"
#include "rushlight.h"

static int fails, checks;
static void check(int ok, const char *what) { checks++; if (!ok) { fails++; printf("FAIL: %s\n", what); } }
static void unhex(const char *h, uint8_t *out, size_t n) { size_t i; for (i = 0; i < n; i++) { unsigned v = 0; sscanf(h + 2 * i, "%2x", &v); out[i] = (uint8_t)v; } }
static int is_hex(const uint8_t *p, const char *h, size_t n) { uint8_t w[128]; unhex(h, w, n); return memcmp(p, w, n) == 0; }
static int is_zero(const void *p, size_t n) { const uint8_t *b = (const uint8_t *)p; size_t i; for (i = 0; i < n; i++) if (b[i]) return 0; return 1; }
static void rnd(void *p, size_t n) { if (rush_random_fill(p, n) != 0) exit(99); }

static void primitives(void)
{
    {   /* RFC 7748, 5.2: the iterated test, 1000 times; 6.1: a key pair */
        uint8_t k[32] = { 9 }, u[32] = { 9 }, r[32];
        for (int i = 1; i <= 1000; i++) {
            rush_x25519(r, k, u); memcpy(u, k, 32); memcpy(k, r, 32);
            if (i == 1) check(is_hex(k, "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079", 32), "RFC 7748 once");
        }
        check(is_hex(k, "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51", 32), "RFC 7748 a thousand times");
        unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", k, 32); rush_x25519_base(r, k);
        check(is_hex(r, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", 32), "RFC 7748 public key");
    }
    {   /* RFC 5869, test case 1 */
        uint8_t ikm[22], salt[13], info[10], prk[32], okm[42];
        memset(ikm, 0x0b, sizeof ikm); unhex("000102030405060708090a0b0c", salt, 13); unhex("f0f1f2f3f4f5f6f7f8f9", info, 10);
        rush_hkdf_extract(salt, 13, ikm, 22, prk); rush_hkdf_expand(prk, info, 10, okm, 42);
        check(is_hex(prk, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", 32), "RFC 5869 prk");
        check(is_hex(okm, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", 42), "RFC 5869 okm");
    }
    {   /* RFC 8439, 2.8.2 */
        uint8_t key[32], nonce[12], aad[12], tag[16], want[114];
        uint8_t data[115] = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", key, 32);
        unhex("070000004041424344454647", nonce, 12); unhex("50515253c0c1c2c3c4c5c6c7", aad, 12);
        unhex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
              "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116", want, 114);
        rush_aead_seal(key, nonce, aad, 12, data, 114, tag);
        check(!memcmp(data, want, 114), "RFC 8439 ciphertext");
        check(is_hex(tag, "1ae10b594f09e26a7e902ecbd0600691", 16), "RFC 8439 tag");
        check(rush_aead_open(key, nonce, aad, 12, data, 114, tag) == 0 && !memcmp(data, "Ladies", 6), "RFC 8439 opens");
    }
    {   /* FIPS 180-4 "abc" and RFC 4231 test case 2 */
        uint8_t h[32];
        rush_sha256("abc", 3, h); check(is_hex(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 32), "sha256 of abc");
        rush_hmac((const uint8_t *)"Jefe", 4, "what do ya want ", 16, "for nothing?", 12, h);
        check(is_hex(h, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", 32), "RFC 4231 case 2");
    }
}

/* one handshake; 0 or what failed */
static int shake(const uint8_t *cseed, const uint8_t *sseed, RushSession *c, RushSession *s, int *src)
{
    RushClient lc; uint8_t id[RUSH_ID] = { 1, 2, 3, 4, 5, 6, 7, 8 }, got[RUSH_ID], hello[RUSH_HELLO], reply[RUSH_REPLY], r1[32], r2[32];
    rnd(r1, 32); rnd(r2, 32);
    rush_client_hello(&lc, id, cseed, r1, hello);
    if (rush_hello_id(hello, got) != 0 || memcmp(got, id, RUSH_ID)) return -2;
    *src = rush_server(hello, sseed, r2, reply, s);
    if (*src < 0) return -3;
    return rush_client_finish(&lc, reply, c);
}

/* seal msg from one end and open it at the other */
static int pass(RushSession *from, RushSession *to, const char *msg)
{
    uint8_t rec[RUSH_LEN + 256 + RUSH_TAG]; size_t n = strlen(msg);
    memcpy(rec + RUSH_LEN, msg, n);
    if (rush_seal(&from->send, rec, n) != 0) return -1;
    if (rush_record_len(rec) != (long)n) return -1;
    if (rush_open(&to->recv, rec, n) != 0) return -1;
    return memcmp(rec + RUSH_LEN, msg, n) != 0;
}

/* Noise_NNpsk0_25519_ChaChaPoly_SHA256 against the published vector (cacophony, as carried by the snow library) */
static void noise_vector(void)
{
    static const uint8_t prologue[9] = { 0x4a,0x6f,0x68,0x6e,0x20,0x47,0x61,0x6c,0x74 };
    static const uint8_t psk[32] = { 0x54,0x68,0x69,0x73,0x20,0x69,0x73,0x20,0x6d,0x79,0x20,0x41,0x75,0x73,0x74,0x72,0x69,0x61,0x6e,0x20,0x70,0x65,0x72,0x73,0x70,0x65,0x63,0x74,0x69,0x76,0x65,0x21 };
    static const uint8_t ei[32] = { 0x89,0x3e,0x28,0xb9,0xdc,0x6c,0xa8,0xd6,0x11,0xab,0x66,0x47,0x54,0xb8,0xce,0xb7,0xba,0xc5,0x11,0x73,0x49,0xa4,0x43,0x9a,0x6b,0x05,0x69,0xda,0x97,0x7c,0x46,0x4a };
    static const uint8_t er[32] = { 0xbb,0xdb,0x4c,0xdb,0xd3,0x09,0xf1,0xa1,0xf2,0xe1,0x45,0x69,0x67,0xfe,0x28,0x8c,0xad,0xd6,0xf7,0x12,0xd6,0x5d,0xc7,0xb7,0x79,0x3d,0x5e,0x63,0xda,0x6b,0x37,0x5b };
    static const uint8_t hh[32] = { 0xf4,0xd0,0x3d,0xc3,0x44,0x95,0xc9,0x57,0x29,0xea,0x6d,0xe9,0xe1,0xb5,0x90,0x04,0xb5,0x97,0x33,0x10,0x24,0x88,0xb3,0xe2,0x4b,0xc4,0x41,0xe0,0xbe,0x20,0x8e,0xaf };
    static const uint8_t p0[16] = { 0x4c,0x75,0x64,0x77,0x69,0x67,0x20,0x76,0x6f,0x6e,0x20,0x4d,0x69,0x73,0x65,0x73 };
    static const uint8_t m0[64] = { 0xca,0x35,0xde,0xf5,0xae,0x56,0xce,0xc3,0x3d,0xc2,0x03,0x67,0x31,0xab,0x14,0x89,0x6b,0xc4,0xc7,0x5d,0xbb,0x07,0xa6,0x1f,0x87,0x9f,0x8e,0x3a,0xfa,0x4c,0x79,0x44,0x79,0xb9,0x62,0xb8,0xaf,0xf8,0x48,0x57,0x42,0xac,0x32,0xf9,0x05,0xba,0x45,0x36,0x9e,0x24,0x65,0xfb,0x59,0xe1,0x38,0xa9,0x3d,0x67,0xa0,0xd1,0x26,0x6b,0x6a,0x54 };
    static const uint8_t p1[15] = { 0x4d,0x75,0x72,0x72,0x61,0x79,0x20,0x52,0x6f,0x74,0x68,0x62,0x61,0x72,0x64 };
    static const uint8_t m1[63] = { 0x95,0xeb,0xc6,0x0d,0x2b,0x1f,0xa6,0x72,0xc1,0xf4,0x6a,0x8a,0xa2,0x65,0xef,0x51,0xbf,0xe3,0x8e,0x7c,0xcb,0x39,0xec,0x5b,0xe3,0x40,0x69,0xf1,0x44,0x80,0x88,0x43,0xd6,0x06,0x27,0x04,0xd5,0xa9,0xc4,0x22,0xa8,0xe8,0x34,0x42,0x3f,0x8c,0x1f,0xea,0xda,0x7e,0x8d,0x0d,0x91,0x0a,0x1a,0x2c,0xd0,0x30,0xfb,0x58,0x42,0x21,0xe3 };
    static const uint8_t p2[11] = { 0x46,0x2e,0x20,0x41,0x2e,0x20,0x48,0x61,0x79,0x65,0x6b };
    static const uint8_t m2[27] = { 0xe6,0x32,0xc3,0x76,0x3d,0x76,0x69,0x06,0x73,0x83,0x43,0x31,0x97,0xa3,0xba,0xdd,0xf1,0x46,0xe9,0xe7,0x0a,0xd4,0xb4,0xe9,0xe5,0x9e,0x0f };
    static const uint8_t p3[11] = { 0x43,0x61,0x72,0x6c,0x20,0x4d,0x65,0x6e,0x67,0x65,0x72 };
    static const uint8_t m3[27] = { 0x64,0xc6,0xbe,0xe3,0x2e,0xa9,0x1c,0x84,0x74,0xbb,0x4c,0x21,0xd7,0xa7,0x00,0x10,0x9a,0xd4,0x5a,0xf7,0x7b,0x29,0x76,0x4b,0xa5,0xeb,0x1e };
    static const uint8_t p4[17] = { 0x4a,0x65,0x61,0x6e,0x2d,0x42,0x61,0x70,0x74,0x69,0x73,0x74,0x65,0x20,0x53,0x61,0x79 };
    static const uint8_t m4[33] = { 0xe2,0xfa,0x0b,0xed,0x06,0x03,0xb6,0x2d,0x3c,0xca,0xc2,0xec,0xab,0xbf,0x3f,0xe3,0x3f,0x3e,0x86,0x51,0x49,0x09,0xb3,0x23,0x36,0x16,0x26,0x26,0x6c,0xb2,0x47,0x1c,0xc8 };
    static const uint8_t p5[21] = { 0x45,0x75,0x67,0x65,0x6e,0x20,0x42,0xf6,0x68,0x6d,0x20,0x76,0x6f,0x6e,0x20,0x42,0x61,0x77,0x65,0x72,0x6b };
    static const uint8_t m5[37] = { 0x0c,0x01,0xdc,0x9c,0xec,0x1f,0xe4,0xdd,0xd6,0x92,0xe8,0xdd,0x32,0x18,0x8a,0xa3,0x51,0x08,0x8d,0xc9,0x11,0x83,0x63,0x9a,0x53,0xb5,0x7a,0xa4,0x69,0x2b,0x5e,0xbd,0xef,0x8b,0x8c,0xa1,0x11 };
    RushNoise a, b;
    RushSession c, s;
    uint8_t buf[128], c2s[32], s2c[32], nonce[12];

    rush_noise_start(&a, prologue, sizeof prologue);
    rush_noise_start(&b, prologue, sizeof prologue);
    rush_write1(&a, psk, ei, p0, sizeof p0, buf);
    check(!memcmp(buf, m0, sizeof m0), "noise: message 1");
    check(rush_read1(&b, psk, buf, sizeof p0) == 0 && !memcmp(buf + 32, p0, sizeof p0), "noise: message 1 read");
    check(rush_write2(&b, er, m0, p1, sizeof p1, buf) == 0 && !memcmp(buf, m1, sizeof m1), "noise: message 2");
    check(rush_read2(&a, ei, buf, sizeof p1) == 0 && !memcmp(buf + 32, p1, sizeof p1), "noise: message 2 read");
    check(!memcmp(a.h, hh, 32) && !memcmp(b.h, hh, 32), "noise: handshake hash");
    rush_split(&a, c2s, s2c);
    memcpy(c.send.key, c2s, 32); memcpy(c.recv.key, s2c, 32); c.send.n = c.recv.n = 0;
    memcpy(s.send.key, s2c, 32); memcpy(s.recv.key, c2s, 32); s.send.n = s.recv.n = 0;
    (void)nonce;
    memcpy(buf, p2, sizeof p2);
    rush_nonce(c.send.n++, nonce);
    rush_aead_seal(c.send.key, nonce, NULL, 0, buf, sizeof p2, buf + sizeof p2);
    check(!memcmp(buf, m2, sizeof m2), "noise: transport message 3");
    memcpy(buf, p3, sizeof p3);
    rush_nonce(s.send.n++, nonce);
    rush_aead_seal(s.send.key, nonce, NULL, 0, buf, sizeof p3, buf + sizeof p3);
    check(!memcmp(buf, m3, sizeof m3), "noise: transport message 4");
    memcpy(buf, p4, sizeof p4);
    rush_nonce(c.send.n++, nonce);
    rush_aead_seal(c.send.key, nonce, NULL, 0, buf, sizeof p4, buf + sizeof p4);
    check(!memcmp(buf, m4, sizeof m4), "noise: transport message 5");
    memcpy(buf, p5, sizeof p5);
    rush_nonce(s.send.n++, nonce);
    rush_aead_seal(s.send.key, nonce, NULL, 0, buf, sizeof p5, buf + sizeof p5);
    check(!memcmp(buf, m5, sizeof m5), "noise: transport message 6");
}

static void handshake(void)
{
    uint8_t seed[32], other[32], rec[2][RUSH_LEN + 3 + RUSH_TAG], copy[sizeof rec[0]];
    RushSession c, s; int src = 0;
    rnd(seed, 32); rnd(other, 32);

    check(RUSH_REC_DATA == 0 && RUSH_REC_EOF == 1 && RUSH_REC_PING == 2, "record type constants");
    check(shake(seed, seed, &c, &s, &src) == 0 && src == 0, "a good handshake");
    check(pass(&c, &s, "up") == 0 && pass(&s, &c, "down") == 0 && pass(&c, &s, "") == 0 && pass(&s, &c, "again") == 0, "records both ways");
    rush_session_wipe(&c);
    check(is_zero(&c, sizeof c), "rush_session_wipe zeroes session");

    memset(&s, 0xaa, sizeof s);
    check(shake(seed, other, &c, &s, &src) == -3 && src == -1 && is_zero(&s, sizeof s), "a server with another seed refuses the hello and wipes");
    {   /* a server that does not hold the seed cannot answer the client; every bit of a hello is covered */
        RushClient lc, fc;
        uint8_t id[RUSH_ID] = { 9 }, hello[RUSH_HELLO], theirs[RUSH_HELLO], reply[RUSH_REPLY], r1[32], r2[32];
        size_t bit, taken = 0;
        rnd(r1, 32); rnd(r2, 32);
        rush_client_hello(&lc, id, seed, r1, hello);
        rush_client_hello(&fc, id, other, r1, theirs);
        check(rush_server(theirs, other, r2, reply, &s) == 0, "another pair agrees");
        memset(&c, 0xaa, sizeof c);
        check(rush_client_finish(&lc, reply, &c) == -1 && is_zero(&c, sizeof c), "a reply made with another seed is refused and session wiped");
        check(rush_hello_check(hello, seed) == 0 && rush_hello_check(hello, other) == -1, "a hello is checked against its seed");
        for (bit = 0; bit < sizeof hello * 8; bit++) {
            memcpy(theirs, hello, sizeof hello); theirs[bit / 8] ^= (uint8_t)(1 << bit % 8);
            /* the top bit of a public key is ignored by X25519 but not by the hash, so it is covered too */
            if (rush_hello_check(theirs, seed) == 0) taken++;
        }
        check(taken == 0, "a hello with any bit changed is refused");
    }
    {   /* and the client with another seed cannot make a record the server opens */
        RushSession c2, s2; shake(seed, seed, &c2, &s2, &src);
        shake(seed, seed, &c, &s, &src);
        check(pass(&c2, &s, "forged") != 0, "a record from another session is refused");
    }

    shake(seed, seed, &c, &s, &src);
    for (int i = 0; i < 2; i++) { memcpy(rec[i] + RUSH_LEN, "buy", 3); check(rush_seal(&c.send, rec[i], 3) == 0, "rush_seal ok"); }
    memcpy(copy, rec[1], sizeof copy);
    check(rush_open(&s.recv, copy, 3) != 0, "a record out of order is refused");
    memcpy(copy, rec[0], sizeof copy);
    check(rush_open(&s.recv, copy, 3) == 0, "the first record opens");
    memcpy(copy, rec[0], sizeof copy);
    check(rush_open(&s.recv, copy, 3) != 0, "a repeated record is refused");
    for (size_t bit = 0; bit < sizeof copy * 8; bit++) {
        memcpy(copy, rec[1], sizeof copy); copy[bit / 8] ^= (uint8_t)(1 << bit % 8);
        if (rush_record_len(copy) != 3) continue;                     /* a changed length: the reader waits for a record that does not come */
        if (rush_open(&s.recv, copy, 3) == 0) { check(0, "a flipped bit is refused"); break; }
    }
    memcpy(copy, rec[1], sizeof copy);
    check(rush_open(&s.recv, copy, 3) == 0 && !memcmp(copy + RUSH_LEN, "buy", 3), "the second record still opens unchanged");
    { uint8_t big[4] = { 0xff, 0xff, 0xff, 0xff }; check(rush_record_len(big) == -1, "an absurd length is refused"); }
    {   /* bounds and counter-exhaustion checks */
        RushDir d = { { 1 }, 7 };
        uint8_t tiny[RUSH_LEN + 1 + RUSH_TAG] = { 0 };
        check(rush_seal(&d, tiny, RUSH_MAX_RECORD + 1) == -1 && d.n == 7, "rush_seal rejects oversize record without incrementing counter");
        check(rush_open(&d, tiny, RUSH_MAX_RECORD + 1) == -1 && d.n == 7, "rush_open rejects oversize record");
        d.n = UINT64_MAX;
        check(rush_seal(&d, tiny, 1) == -1 && d.n == UINT64_MAX, "rush_seal rejects exhausted counter");
        check(rush_open(&d, tiny, 1) == -1 && d.n == UINT64_MAX, "rush_open rejects exhausted counter");
    }
    {   /* a public key of small order gives an all-zero secret; wrong version refused; session wiped on failure */
        uint8_t hello[RUSH_HELLO] = "RUSH", reply[RUSH_REPLY], r[32];
        RushNoise ns;
        rnd(r, 32); hello[4] = RUSH_VERSION;
        rush_noise_start(&ns, hello, 5 + RUSH_ID);               /* a hello that is rightly made, around a zero public key */
        rush_mix_key_and_hash(&ns, seed);
        rush_mix_e(&ns, hello + 5 + RUSH_ID);
        rush_encrypt_and_hash(&ns, hello + 5 + RUSH_ID + 32, 0);
        check(rush_hello_check(hello, seed) == 0, "its tag is good");
        memset(&s, 0xaa, sizeof s);
        check(rush_server(hello, seed, r, reply, &s) == -1 && is_zero(&s, sizeof s), "an all-zero public key is refused and session wiped");
        hello[4] = 1;
        memset(&s, 0xaa, sizeof s);
        check(rush_server(hello, seed, r, reply, &s) == -1 && is_zero(&s, sizeof s), "another version is refused and session wiped");
    }
}

int main(void)
{
    primitives();
    noise_vector();
    handshake();
    printf("%d checks, %d failed\n", checks, fails);
    return fails != 0;
}
