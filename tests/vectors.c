/*
 * Deterministic test vectors, so that a port (Babashka, JVM, ...) can check itself byte for byte.
 * Fixed seeds stand in for every random choice. Never use test seeds outside tests.
 *
 * Writes JSON to stdout.
 */
#include <stdio.h>
#include <string.h>

#include "hfn.h"

static void hex(const char *key, const uint8_t *p, size_t n, int last)
{
    printf("  \"%s\": \"", key);
    for (size_t i = 0; i < n; i++) {
        printf("%02x", p[i]);
    }
    printf("\"%s\n", last ? "" : ",");
}

int main(void)
{
    uint8_t seed[32];
    uint8_t a_pk[HFN_PK_BYTES], a_sk[HFN_SK_BYTES], b_pk[HFN_PK_BYTES], b_sk[HFN_SK_BYTES];
    uint8_t a_seed[32], b_seed[32], test_seed[32];
    uint8_t m1[4096], m2[4096], got[256], h[32], t1[256], t2[256];
    size_t  m1_len, m2_len, got_len;
    hfn_handshake a, b;
    hfn_session   sa, sb;
    const char   *p1 = "payload 1", *p2 = "payload 2", *q1 = "transport i2r", *q2 = "transport r2i";

    if (sodium_init() < 0) {
        return 2;
    }
    for (int i = 0; i < 32; i++) {
        a_seed[i]    = (uint8_t) i;
        b_seed[i]    = (uint8_t) (0x40 + i);
        test_seed[i] = (uint8_t) (0x80 + i);
    }
    (void) seed;
    crypto_kem_xwing_seed_keypair(a_pk, a_sk, a_seed);
    crypto_kem_xwing_seed_keypair(b_pk, b_sk, b_seed);

    hfn_init(&a, HFN_INITIATOR, a_pk, a_sk, b_pk);
    hfn_init(&b, HFN_RESPONDER, b_pk, b_sk, a_pk);
    a.test_seed = test_seed;
    b.test_seed = test_seed;

    if (hfn_write_message1(&a, m1, sizeof m1, &m1_len, (const uint8_t *) p1, strlen(p1)) ||
        hfn_read_message1(&b, got, sizeof got, &got_len, m1, m1_len) ||
        hfn_write_message2(&b, m2, sizeof m2, &m2_len, (const uint8_t *) p2, strlen(p2)) ||
        hfn_read_message2(&a, got, sizeof got, &got_len, m2, m2_len)) {
        fprintf(stderr, "handshake failed\n");
        return 1;
    }
    hfn_handshake_hash(&a, h);
    if (hfn_split(&a, &sa) || hfn_split(&b, &sb)) {
        return 1;
    }
    hfn_session_encrypt(&sa, t1, (const uint8_t *) q1, strlen(q1));
    hfn_session_encrypt(&sb, t2, (const uint8_t *) q2, strlen(q2));

    printf("{\n");
    printf("  \"protocol\": \"%s\",\n", HFN_PROTOCOL_NAME);
    printf("  \"note\": \"static keys from crypto_kem_xwing_seed_keypair(seed); all other randomness "
           "from test_seed, see test_randomness() in src/hfn.c\",\n");
    hex("initiator_static_seed", a_seed, 32, 0);
    hex("responder_static_seed", b_seed, 32, 0);
    hex("test_seed", test_seed, 32, 0);
    printf("  \"payload1\": \"%s\",\n  \"payload2\": \"%s\",\n", p1, p2);
    printf("  \"transport_i2r_plaintext\": \"%s\",\n  \"transport_r2i_plaintext\": \"%s\",\n", q1, q2);
    hex("message1", m1, m1_len, 0);
    hex("message2", m2, m2_len, 0);
    hex("handshake_hash", h, 32, 0);
    hex("transport_i2r", t1, strlen(q1) + HFN_TAG_BYTES, 0);
    hex("transport_r2i", t2, strlen(q2) + HFN_TAG_BYTES, 1);
    printf("}\n");
    return 0;
}
