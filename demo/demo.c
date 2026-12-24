/*
 * The learning experiments, as a narrated demo that also checks its own expectations.
 * Exits with status 1 if any expectation fails, so `make test` runs it too.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hfn.h"

static int failures;

#define EXPECT(cond, what)                                              \
    do {                                                                \
        if (cond) {                                                     \
            printf("    ok:   %s\n", what);                             \
        } else {                                                        \
            printf("    FAIL: %s\n", what);                             \
            failures++;                                                 \
        }                                                               \
    } while (0)

typedef struct party {
    uint8_t pk[HFN_PK_BYTES], sk[HFN_SK_BYTES];
} party;

static party alice, bob, mallory; /* initiator, responder, attacker */

static uint8_t msg1[8192], msg2[8192];
static size_t  msg1_len, msg2_len;

static const char *p1 = "hello from Alice (0-RTT: encrypted, NOT yet authenticated)";
static const char *p2 = "hello from Bob";

/* Runs the two messages. Returns 0 if both sides accepted everything. */
static int handshake(hfn_handshake *a, hfn_handshake *b, uint8_t *got1, size_t *got1_len,
                     uint8_t *got2, size_t *got2_len)
{
    hfn_init(a, HFN_INITIATOR, alice.pk, alice.sk, bob.pk);
    hfn_init(b, HFN_RESPONDER, bob.pk, bob.sk, alice.pk);
    if (hfn_write_message1(a, msg1, sizeof msg1, &msg1_len, (const uint8_t *) p1, strlen(p1)) ||
        hfn_read_message1(b, got1, 256, got1_len, msg1, msg1_len) ||
        hfn_write_message2(b, msg2, sizeof msg2, &msg2_len, (const uint8_t *) p2, strlen(p2)) ||
        hfn_read_message2(a, got2, 256, got2_len, msg2, msg2_len)) {
        return -1;
    }
    return 0;
}

static void scenario_normal(void)
{
    hfn_handshake a, b;
    hfn_session   sa, sb;
    uint8_t       got1[256], got2[256], h_a[32], h_b[32], c[256], m[256];
    size_t        got1_len, got2_len;
    const char   *t = "first transport message from Alice";

    printf("\n1. Normal handshake\n");
    EXPECT(handshake(&a, &b, got1, &got1_len, got2, &got2_len) == 0, "both messages accepted");
    printf("    message 1: %zu bytes (payload %zu), message 2: %zu bytes (payload %zu)\n",
           msg1_len, strlen(p1), msg2_len, strlen(p2));
    EXPECT(got1_len == strlen(p1) && memcmp(got1, p1, got1_len) == 0, "Bob got Alice's payload");
    EXPECT(got2_len == strlen(p2) && memcmp(got2, p2, got2_len) == 0, "Alice got Bob's payload");
    hfn_handshake_hash(&a, h_a);
    hfn_handshake_hash(&b, h_b);
    EXPECT(memcmp(h_a, h_b, 32) == 0, "both sides end with the same handshake hash");

    EXPECT(hfn_split(&a, &sa) == 0 && hfn_split(&b, &sb) == 0, "split into transport sessions");
    EXPECT(hfn_split(&a, &sa) != 0, "a second split on the wiped handshake fails");

    hfn_session_encrypt(&sa, c, (const uint8_t *) t, strlen(t));
    EXPECT(hfn_session_decrypt(&sb, m, c, strlen(t) + HFN_TAG_BYTES) == 0 &&
               memcmp(m, t, strlen(t)) == 0,
           "Bob decrypts Alice's first transport message: only now is Alice authenticated");
    hfn_session_encrypt(&sb, c, (const uint8_t *) "reply", 5);
    EXPECT(hfn_session_decrypt(&sa, m, c, 5 + HFN_TAG_BYTES) == 0, "Alice decrypts Bob's reply");
    EXPECT(hfn_session_decrypt(&sa, m, c, 5 + HFN_TAG_BYTES) != 0,
           "replaying a transport message fails: the session has moved on");
    hfn_session_wipe(&sa);
    hfn_session_wipe(&sb);
}

static void scenario_tamper(void)
{
    /* One byte flipped in each region of each message. */
    static const struct { int msg; size_t off; const char *region; } spots[] = {
        { 1, 10, "message 1, ephemeral key e" },
        { 1, HFN_PK_BYTES + 10, "message 1, skem ciphertext" },
        { 1, HFN_PK_BYTES + HFN_CT_BYTES + 2, "message 1, payload" },
        { 2, 10, "message 2, ekem ciphertext" },
        { 2, HFN_CT_BYTES + 10, "message 2, encrypted skem ciphertext" },
        { 2, 2 * HFN_CT_BYTES + HFN_TAG_BYTES + 2, "message 2, payload" },
    };
    printf("\n2. Tampering: flip one byte, see who notices\n");
    for (size_t i = 0; i < sizeof spots / sizeof spots[0]; i++) {
        hfn_handshake a, b;
        uint8_t       got[256];
        size_t        got_len;
        int           r;
        char          what[160];

        hfn_init(&a, HFN_INITIATOR, alice.pk, alice.sk, bob.pk);
        hfn_init(&b, HFN_RESPONDER, bob.pk, bob.sk, alice.pk);
        hfn_write_message1(&a, msg1, sizeof msg1, &msg1_len, (const uint8_t *) p1, strlen(p1));
        if (spots[i].msg == 1) {
            msg1[spots[i].off] ^= 1;
            r = hfn_read_message1(&b, got, sizeof got, &got_len, msg1, msg1_len);
            snprintf(what, sizeof what, "%s: Bob rejects message 1", spots[i].region);
        } else {
            hfn_read_message1(&b, got, sizeof got, &got_len, msg1, msg1_len);
            hfn_write_message2(&b, msg2, sizeof msg2, &msg2_len, (const uint8_t *) p2,
                               strlen(p2));
            msg2[spots[i].off] ^= 1;
            r = hfn_read_message2(&a, got, sizeof got, &got_len, msg2, msg2_len);
            snprintf(what, sizeof what, "%s: Alice rejects message 2", spots[i].region);
        }
        EXPECT(r != 0, what);
    }
    printf("    (a bad KEM ciphertext isn't caught by the KEM itself, which returns a\n"
           "     pseudorandom secret: the next tag is what fails)\n");
}

static void scenario_replay(void)
{
    hfn_handshake a, b, b2;
    uint8_t       got[256];
    size_t        got_len;

    printf("\n3. Replay: Mallory records message 1 and sends it to Bob again\n");
    hfn_init(&a, HFN_INITIATOR, alice.pk, alice.sk, bob.pk);
    hfn_init(&b, HFN_RESPONDER, bob.pk, bob.sk, alice.pk);
    hfn_write_message1(&a, msg1, sizeof msg1, &msg1_len, (const uint8_t *) p1, strlen(p1));
    hfn_read_message1(&b, got, sizeof got, &got_len, msg1, msg1_len);

    hfn_init(&b2, HFN_RESPONDER, bob.pk, bob.sk, alice.pk);
    EXPECT(hfn_read_message1(&b2, got, sizeof got, &got_len, msg1, msg1_len) == 0,
           "Bob ACCEPTS the replayed message 1 and gets the payload a second time");
    printf("    -> nothing in message 1 is fresh for Bob. This is NOT caused by dropping ss:\n"
           "       classic Noise KK's message 1 replays the same way (WireGuard adds a\n"
           "       timestamp for that reason). What dropping ss costs is shown in 4.\n");
}

static void scenario_forgery(void)
{
    hfn_handshake m, b;
    hfn_session   sm;
    uint8_t       got[256], fake_sk[HFN_SK_BYTES] = { 0 };
    size_t        got_len;
    const char   *forged = "Alice says: transfer 1000 to Mallory";

    printf("\n4. Forgery: Mallory knows only the PUBLIC keys and writes message 1 as \"Alice\"\n");
    /* Mallory doesn't have Alice's secret key; message 1 never uses it. */
    hfn_init(&m, HFN_INITIATOR, alice.pk, fake_sk, bob.pk);
    hfn_init(&b, HFN_RESPONDER, bob.pk, bob.sk, alice.pk);
    hfn_write_message1(&m, msg1, sizeof msg1, &msg1_len, (const uint8_t *) forged,
                       strlen(forged));
    EXPECT(hfn_read_message1(&b, got, sizeof got, &got_len, msg1, msg1_len) == 0,
           "Bob ACCEPTS Mallory's forged message 1 and its payload");
    hfn_write_message2(&b, msg2, sizeof msg2, &msg2_len, (const uint8_t *) p2, strlen(p2));
    EXPECT(hfn_read_message2(&m, got, sizeof got, &got_len, msg2, msg2_len) != 0,
           "but Mallory can't read message 2: she can't decapsulate to Alice's static key");
    EXPECT(hfn_split(&m, &sm) != 0, "so she never gets transport keys, and can't send the "
                                    "first transport message that would authenticate her");
    printf("    -> the rule from the post: don't act on the message 1 payload until the\n"
           "       initiator's first transport message has decrypted.\n");
}

static void scenario_wrong_key(void)
{
    hfn_handshake a, b;
    uint8_t       got[256];
    size_t        got_len;

    printf("\n5. Wrong peer key: Bob expects Mallory, but Alice connects\n");
    hfn_init(&a, HFN_INITIATOR, alice.pk, alice.sk, bob.pk);
    hfn_init(&b, HFN_RESPONDER, bob.pk, bob.sk, mallory.pk);
    hfn_write_message1(&a, msg1, sizeof msg1, &msg1_len, (const uint8_t *) p1, strlen(p1));
    EXPECT(hfn_read_message1(&b, got, sizeof got, &got_len, msg1, msg1_len) != 0,
           "Bob rejects message 1: the pre-message keys are in h, the payload's associated data");
    printf("    -> pre-messages bind who each side THINKS the peer is, even before\n"
           "       any key exchange step involves that key. (Forgery still works when\n"
           "       Mallory names the key Bob expects, as in 4.)\n");

    hfn_init(&a, HFN_INITIATOR, alice.pk, alice.sk, mallory.pk);
    hfn_init(&b, HFN_RESPONDER, bob.pk, bob.sk, alice.pk);
    hfn_write_message1(&a, msg1, sizeof msg1, &msg1_len, (const uint8_t *) p1, strlen(p1));
    EXPECT(hfn_read_message1(&b, got, sizeof got, &got_len, msg1, msg1_len) != 0,
           "Alice encapsulated to the wrong responder key: Bob can't decrypt");
}

static void scenario_misuse(void)
{
    hfn_handshake a;
    uint8_t       got[256];
    size_t        got_len;

    printf("\n6. API misuse is refused\n");
    hfn_init(&a, HFN_INITIATOR, alice.pk, alice.sk, bob.pk);
    EXPECT(hfn_read_message1(&a, got, sizeof got, &got_len, msg1, msg1_len) != 0,
           "an initiator can't read message 1");
    hfn_init(&a, HFN_INITIATOR, alice.pk, alice.sk, bob.pk);
    EXPECT(hfn_write_message1(&a, msg1, 100, &msg1_len, NULL, 0) != 0,
           "an output buffer that is too small is refused");
}

int main(void)
{
    if (sodium_init() < 0) {
        return 2;
    }
    printf("hybrid-flightdeck-noise demo: %s\n", HFN_PROTOCOL_NAME);
    printf("libsodium %s, FlightDeck backend %s\n", sodium_version_string(),
           flightdeck_implementation());
    hfn_keypair(alice.pk, alice.sk);
    hfn_keypair(bob.pk, bob.sk);
    hfn_keypair(mallory.pk, mallory.sk);

    scenario_normal();
    scenario_tamper();
    scenario_replay();
    scenario_forgery();
    scenario_wrong_key();
    scenario_misuse();

    printf("\n%s (%d failed)\n", failures ? "SOME EXPECTATIONS FAILED" : "all expectations met",
           failures);
    return failures ? 1 : 0;
}
