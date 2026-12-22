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
static void rnd(void *p, size_t n) { if (random_fill(p, n) != 0) exit(99); }

static void primitives(void)
{
    uint8_t h1[32];
    (void)h1;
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

/* one handshake with the client's clock at tc and the server's at ts; 0 or what failed */
static int shake(const uint8_t *cseed, const uint8_t *sseed, uint64_t tc, uint64_t ts, RushSession *c, RushSession *s, long long *off, int *src)
{
    RushClient lc; uint8_t id[RUSH_ID] = { 1, 2, 3, 4, 5, 6, 7, 8 }, got[RUSH_ID], hello[RUSH_HELLO], reply[RUSH_REPLY], r1[32], r2[32];
    rnd(r1, 32); rnd(r2, 32);
    rush_client_hello(&lc, id, cseed, tc, r1, hello);
    if (rush_hello_id(hello, got) != 0 || memcmp(got, id, RUSH_ID)) return -2;
    *src = rush_server(hello, sseed, ts, r2, reply, s);
    if (*src < 0) return -3;
    return rush_client_finish(&lc, reply, c, off);
}

/* seal msg from one end and open it at the other */
static int pass(RushSession *from, RushSession *to, const char *msg)
{
    uint8_t rec[RUSH_LEN + 256 + RUSH_TAG]; size_t n = strlen(msg);
    memcpy(rec + RUSH_LEN, msg, n); rush_seal(&from->send, rec, n);
    if (rush_record_len(rec) != (long)n) return -1;
    if (rush_open(&to->recv, rec, n) != 0) return -1;
    return memcmp(rec + RUSH_LEN, msg, n) != 0;
}

static void handshake(void)
{
    uint8_t seed[32], other[32], rec[2][RUSH_LEN + 3 + RUSH_TAG], copy[sizeof rec[0]];
    RushSession c, s; long long off = 0; int src = 0; uint64_t now = 1800000000;
    rnd(seed, 32); rnd(other, 32);

    check(shake(seed, seed, now, now, &c, &s, &off, &src) == 0 && src == 0 && off == 0, "a good handshake");
    check(pass(&c, &s, "up") == 0 && pass(&s, &c, "down") == 0 && pass(&c, &s, "") == 0 && pass(&s, &c, "again") == 0, "records both ways");
    check(shake(seed, other, now, now, &c, &s, &off, &src) == -1, "a server with another seed is refused by the client");
    {   /* and the client with another seed cannot make a record the server opens */
        RushSession c2, s2; shake(seed, seed, now, now, &c2, &s2, &off, &src);
        shake(seed, other, now, now, &c, &s, &off, &src);
        check(pass(&c2, &s, "forged") != 0, "a record from another session is refused");
    }
    check(shake(seed, seed, now, now + RUSH_STEP_S, &c, &s, &off, &src) == 0 && src == 0, "a clock one step off is accepted");
    check(shake(seed, seed, now + RUSH_STEP_S, now, &c, &s, &off, &src) == 0 && src == 0, "and one step the other way");
    check(shake(seed, seed, now, now + 5 * RUSH_STEP_S, &c, &s, &off, &src) == 1 && src == 1 && off == 5 * RUSH_STEP_S, "a slow clock is refused and the difference told");
    check(shake(seed, seed, now + 600, now, &c, &s, &off, &src) == 1 && src == 1 && off == -600, "a fast clock likewise");

    shake(seed, seed, now, now, &c, &s, &off, &src);
    for (int i = 0; i < 2; i++) { memcpy(rec[i] + RUSH_LEN, "buy", 3); rush_seal(&c.send, rec[i], 3); }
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
    {   /* a public key of small order gives an all-zero secret */
        uint8_t hello[RUSH_HELLO] = "RUSH", reply[RUSH_REPLY], r[32];
        rnd(r, 32); hello[4] = RUSH_VERSION;
        check(rush_server(hello, seed, now, r, reply, &s) == -1, "an all-zero public key is refused");
        hello[4] = 2; check(rush_server(hello, seed, now, r, reply, &s) == -1, "another version is refused");
    }
}

int main(void)
{
    primitives();
    handshake();
    printf("%d checks, %d failed\n", checks, fails);
    return fails != 0;
}
