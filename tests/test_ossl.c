/*
 * test_ossl.c -- src/rushlight.h against OpenSSL on random input.  Built when configure finds an OpenSSL.
 */
#include "rushlight.h"
#include <stdio.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

static int fails, checks;
static void check(int ok, const char *what) { checks++; if (!ok) { fails++; printf("FAIL: %s\n", what); } }

static void rnd(void *p, size_t n) { if (n && RAND_bytes(p, (int)n) != 1) exit(99); }

static void ossl_aead(const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t an, const uint8_t *pt, size_t n, uint8_t *ct, uint8_t *tag)
{
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l = 0;
    EVP_EncryptInit_ex(c, EVP_chacha20_poly1305(), NULL, key, nonce);
    if (an) EVP_EncryptUpdate(c, NULL, &l, aad, (int)an);
    if (n) EVP_EncryptUpdate(c, ct, &l, pt, (int)n);
    EVP_EncryptFinal_ex(c, ct + n, &l);
    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(c);
}

static void ossl_x25519(const uint8_t *scalar, const uint8_t *point, uint8_t *out)
{
    EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, scalar, 32), *p = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, point, 32);
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(k, NULL); size_t n = 32;
    EVP_PKEY_derive_init(c); EVP_PKEY_derive_set_peer(c, p);
    if (EVP_PKEY_derive(c, out, &n) != 1) memset(out, 0, 32);
    EVP_PKEY_CTX_free(c); EVP_PKEY_free(k); EVP_PKEY_free(p);
}

static void primitives(void)
{
    static uint8_t a[5000], b[5000], c[5000];
    uint8_t h1[32], h2[64], key[200], nonce[12], aad[64], t1[16], t2[16];

    for (size_t n = 0; n <= 300; n++) {
        rnd(a, n); rnd(key, sizeof key);
        rush_sha256(a, n, h1); SHA256(a, n, h2); check(!memcmp(h1, h2, 32), "sha256 as OpenSSL");
        { RushSha s; size_t cut = n / 3; rush_sha_init(&s); rush_sha_update(&s, a, cut); rush_sha_update(&s, a + cut, n - cut); rush_sha_final(&s, h1); check(!memcmp(h1, h2, 32), "sha256 in two pieces"); }
        size_t kl = n % sizeof key + 1; unsigned int hl = 0;
        rush_hmac(key, kl, a, n / 2, a + n / 2, n - n / 2, h1);
        HMAC(EVP_sha256(), key, (int)kl, a, n, h2, &hl); check(!memcmp(h1, h2, 32), "hmac as OpenSSL");

        size_t an = n % sizeof aad;
        rnd(nonce, sizeof nonce); rnd(aad, sizeof aad);
        memcpy(b, a, n);
        rush_aead_seal(key, nonce, aad, an, b, n, t1);
        ossl_aead(key, nonce, aad, an, a, n, c, t2);
        check(!memcmp(b, c, n) && !memcmp(t1, t2, 16), "chacha20-poly1305 as OpenSSL");
        check(rush_aead_open(key, nonce, aad, an, b, n, t1) == 0 && !memcmp(a, b, n), "chacha20-poly1305 opens");
    }
    /* carries in Poly1305 are rare with random data: long records of 0xff */
    memset(a, 0xff, sizeof a); memset(key, 0xff, 32); memset(nonce, 0xff, 12);
    memcpy(b, a, sizeof a); rush_aead_seal(key, nonce, NULL, 0, b, sizeof b, t1); ossl_aead(key, nonce, NULL, 0, a, sizeof a, c, t2);
    check(!memcmp(b, c, sizeof b) && !memcmp(t1, t2, 16), "chacha20-poly1305 of 0xff as OpenSSL");

    for (int i = 0; i < 200; i++) {
        uint8_t sc[32], pt[32];
        rnd(sc, 32); rnd(pt, 32);
        if (i == 0) memset(pt, 0xff, 32);
        rush_x25519(h1, sc, pt); ossl_x25519(sc, pt, h2); check(!memcmp(h1, h2, 32), "x25519 as OpenSSL");
    }
}

int main(void)
{
    primitives();
    printf("%d checks, %d failed\n", checks, fails);
    return fails != 0;
}
