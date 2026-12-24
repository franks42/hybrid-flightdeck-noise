/*
 * The reference for the libsodium binding in tests/clj/hfn/sodium_test.clj: calls libsodium
 * natively. Secrets are shown as their SHA-256, because the binding keeps them in guarded
 * memory. "refused" means that the function returned an error.
 */
#include <sodium.h>

#include "driver.h"

static void print_result(int ret, const uint8_t *p, size_t n)
{
    if (ret == 0) {
        print_hex(p, n);
    } else {
        printf("refused");
    }
}

static void print_secret(int ret, const uint8_t *p, size_t n)
{
    uint8_t h[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(h, p, n);
    print_result(ret, h, sizeof h);
}

static bytes sized_arg(size_t n)
{
    bytes b = hex_arg();
    if (b.n != n) {
        die("wrong size");
    }
    return b;
}

int main(void)
{
    static char line[1 << 17];

    if (sodium_init() < 0) {
        die("sodium_init");
    }
    while (fgets(line, sizeof line, stdin) != NULL) { /* a test tool: buffers aren't freed */
        const char *op = strtok(line, " \n");

        if (op == NULL) {
            die("empty line");
        } else if (strcmp(op, "sha-256") == 0) {
            bytes   m = hex_arg();
            uint8_t h[crypto_hash_sha256_BYTES];
            print_result(crypto_hash_sha256(h, m.p, m.n), h, sizeof h);
        } else if (strcmp(op, "aead-encrypt") == 0) {
            bytes k = sized_arg(crypto_aead_chacha20poly1305_ietf_KEYBYTES);
            bytes n = sized_arg(crypto_aead_chacha20poly1305_ietf_NPUBBYTES);
            bytes m = hex_arg(), ad = hex_arg();
            uint8_t           *c = buffer(m.n + crypto_aead_chacha20poly1305_ietf_ABYTES);
            unsigned long long c_len;
            int ret = crypto_aead_chacha20poly1305_ietf_encrypt(c, &c_len, m.p, m.n, ad.p, ad.n,
                                                                NULL, n.p, k.p);
            /* and back, into a buffer of exactly the plaintext's size */
            uint8_t           *back = buffer(m.n), *c2 = buffer(c_len);
            unsigned long long back_len;
            if (m.n + crypto_aead_chacha20poly1305_ietf_ABYTES != c_len) {
                die("unexpected ciphertext length");
            }
            memcpy(c2, c, c_len);
            if (crypto_aead_chacha20poly1305_ietf_decrypt(back, &back_len, NULL, c2, c_len, ad.p,
                                                          ad.n, n.p, k.p) != 0 ||
                back_len != m.n || (m.n > 0 && memcmp(back, m.p, m.n) != 0)) {
                die("decryption failed");
            }
            print_result(ret, c, c_len);
        } else if (strcmp(op, "x25519") == 0) {
            bytes   sk = sized_arg(crypto_scalarmult_curve25519_SCALARBYTES);
            bytes   pk = sized_arg(crypto_scalarmult_curve25519_BYTES);
            uint8_t q[crypto_scalarmult_curve25519_BYTES];
            int     ret = crypto_scalarmult_curve25519(q, sk.p, pk.p);
            print_secret(ret, q, sizeof q);
        } else if (strcmp(op, "hkdf-expand") == 0) {
            bytes    prk = sized_arg(crypto_kdf_hkdf_sha256_KEYBYTES), ctx = hex_arg();
            size_t   n   = int_arg();
            uint8_t *out = buffer(n);
            int ret = crypto_kdf_hkdf_sha256_expand(out, n, (const char *) ctx.p, ctx.n, prk.p);
            print_result(ret, out, n);
        } else if (strcmp(op, "sign") == 0) { /* public key and signature, as test data */
            bytes   seed = sized_arg(crypto_sign_SEEDBYTES), m = hex_arg();
            uint8_t pk[crypto_sign_PUBLICKEYBYTES], sk[crypto_sign_SECRETKEYBYTES];
            uint8_t sig[crypto_sign_BYTES];
            crypto_sign_seed_keypair(pk, sk, seed.p);
            crypto_sign_detached(sig, NULL, m.p, m.n, sk);
            if (crypto_sign_verify_detached(sig, m.p, m.n, pk) != 0) {
                die("verification failed");
            }
            print_hex(pk, sizeof pk);
            putchar(' ');
            print_hex(sig, sizeof sig);
        } else if (strcmp(op, "xwing-keypair") == 0) {
            bytes   seed = sized_arg(crypto_kem_xwing_SEEDBYTES);
            uint8_t pk[crypto_kem_xwing_PUBLICKEYBYTES], sk[crypto_kem_xwing_SECRETKEYBYTES];
            uint8_t ct[crypto_kem_xwing_CIPHERTEXTBYTES], ss[2][crypto_kem_xwing_SHAREDSECRETBYTES];
            int     ret = crypto_kem_xwing_seed_keypair(pk, sk, seed.p);
            if (crypto_kem_xwing_enc(ct, ss[0], pk) != 0 || crypto_kem_xwing_dec(ss[1], ct, sk) != 0 ||
                memcmp(ss[0], ss[1], sizeof ss[0]) != 0) {
                die("encapsulation failed");
            }
            print_result(ret, pk, sizeof pk);
            putchar(' ');
            print_secret(ret, sk, sizeof sk);
        } else if (strcmp(op, "xwing-decapsulate") == 0) {
            bytes   sk = sized_arg(crypto_kem_xwing_SECRETKEYBYTES);
            bytes   ct = sized_arg(crypto_kem_xwing_CIPHERTEXTBYTES);
            uint8_t ss[crypto_kem_xwing_SHAREDSECRETBYTES];
            int     ret = crypto_kem_xwing_dec(ss, ct.p, sk.p);
            print_secret(ret, ss, sizeof ss);
        } else if (strcmp(op, "hash-parts") == 0) { /* count, then the parts */
            crypto_hash_sha256_state st;
            uint8_t                  h[crypto_hash_sha256_BYTES];
            crypto_hash_sha256_init(&st);
            for (size_t i = int_arg(); i > 0; i--) {
                bytes part = hex_arg();
                crypto_hash_sha256_update(&st, part.p, part.n);
            }
            print_result(crypto_hash_sha256_final(&st, h), h, sizeof h);
        } else if (strcmp(op, "stream-write") == 0) { /* key, count, then message, ad, tag */
            crypto_secretstream_xchacha20poly1305_state *st = (void *) buffer(sizeof *st);
            uint8_t *header = buffer(crypto_secretstream_xchacha20poly1305_HEADERBYTES);
            bytes    k      = sized_arg(crypto_secretstream_xchacha20poly1305_KEYBYTES);
            crypto_secretstream_xchacha20poly1305_init_push(st, header, k.p);
            print_hex(header, crypto_secretstream_xchacha20poly1305_HEADERBYTES);
            for (size_t i = int_arg(); i > 0; i--) {
                bytes              m = hex_arg(), ad = hex_arg();
                uint8_t           *c = buffer(m.n + crypto_secretstream_xchacha20poly1305_ABYTES);
                unsigned long long c_len;
                int ret = crypto_secretstream_xchacha20poly1305_push(
                    st, c, &c_len, m.p, m.n, ad.p, ad.n, (unsigned char) int_arg());
                putchar(' ');
                print_result(ret, c, c_len);
            }
        } else if (strcmp(op, "stream-read") == 0) { /* key, header, count, then ciphertext, ad */
            crypto_secretstream_xchacha20poly1305_state *st = (void *) buffer(sizeof *st);
            bytes k = sized_arg(crypto_secretstream_xchacha20poly1305_KEYBYTES);
            bytes h = sized_arg(crypto_secretstream_xchacha20poly1305_HEADERBYTES);
            crypto_secretstream_xchacha20poly1305_init_pull(st, h.p, k.p);
            for (size_t i = int_arg(); i > 0; i--) {
                bytes              c = hex_arg(), ad = hex_arg();
                uint8_t           *m = buffer(c.n - crypto_secretstream_xchacha20poly1305_ABYTES);
                unsigned long long m_len;
                unsigned char      tag;
                int ret = crypto_secretstream_xchacha20poly1305_pull(st, m, &m_len, &tag, c.p, c.n,
                                                                     ad.p, ad.n);
                print_result(ret, m, m_len);
                printf(":%d ", ret == 0 ? tag : -1);
            }
        } else {
            die("unknown command");
        }
        putchar('\n');
        fflush(stdout);
    }
    return 0;
}
