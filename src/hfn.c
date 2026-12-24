/*
 * hybrid-flightdeck-noise: see hfn.h and DESIGN.md. A learning POC, NOT for real data.
 */
#include <string.h>

#include "hfn.h"

#define V FLIGHTDECK_TURBOSHAKE128

/*
 * FlightDeck trailers: a few bits of domain separation on every absorbed string.
 * Any value from 1 to 31 is a distinct trailer.
 */
enum {
    TR_PROTOCOL = 3,  /* the protocol name, absorbed first into h */
    TR_PREMSG   = 5,  /* the pre-message static keys */
    TR_MSG      = 7,  /* bytes sent on the wire during the handshake */
    TR_MIXKEY   = 9,  /* a shared secret, absorbed under the chaining key */
    TR_HASH     = 11, /* reading h out of the transcript */
    TR_SPLIT    = 13, /* deriving the transport keys */
    TR_TEST     = 15  /* deriving test randomness from test_seed (HFN_TEST_VECTORS only) */
};

/* ---------- SymmetricState ---------- */

static void sym_mix_hash(hfn_symmetric *sym, const uint8_t *data, size_t len, unsigned tr)
{
    flightdeck_duplex(&sym->transcript, NULL, 0, data, len, tr);
}

static void sym_get_hash(const hfn_symmetric *sym, uint8_t h[HFN_HASH_BYTES])
{
    flightdeck copy = sym->transcript; /* copying the structure clones it */
    flightdeck_duplex(&copy, h, HFN_HASH_BYTES, NULL, 0, TR_HASH);
    sodium_memzero(&copy, sizeof copy);
}

static void sym_init(hfn_symmetric *sym)
{
    static const char name[] = HFN_PROTOCOL_NAME;

    memset(sym, 0, sizeof *sym);
    flightdeck_init(&sym->transcript, V, NULL, 0);
    sym_mix_hash(sym, (const uint8_t *) name, sizeof name - 1, TR_PROTOCOL);
    sym_get_hash(sym, sym->ck); /* ck starts as h, as in Noise */
}

/* MixKey: (ck, k) = FlightDeck(key = ck, input = shared secret). */
static void sym_mix_key(hfn_symmetric *sym, const uint8_t ss[HFN_SS_BYTES])
{
    flightdeck deck;
    uint8_t    out[2 * HFN_KEY_BYTES];

    flightdeck_init(&deck, V, sym->ck, sizeof sym->ck);
    flightdeck_duplex(&deck, out, sizeof out, ss, HFN_SS_BYTES, TR_MIXKEY);
    memcpy(sym->ck, out, HFN_KEY_BYTES);
    memcpy(sym->k, out + HFN_KEY_BYTES, HFN_KEY_BYTES);
    sym->has_k = 1;
    sodium_memzero(&deck, sizeof deck);
    sodium_memzero(out, sizeof out);
}

/* EncryptAndHash: Deck-BO under k, with h as associated data. Returns the output length. */
static size_t sym_encrypt_and_hash(hfn_symmetric *sym, uint8_t *out, const uint8_t *pt,
                                   size_t len)
{
    if (sym->has_k) {
        flightdeck_bo bo;
        uint8_t       h[HFN_HASH_BYTES];

        sym_get_hash(sym, h);
        flightdeck_bo_init(&bo, V, HFN_TAG_BYTES, sym->k, sizeof sym->k);
        flightdeck_bo_encrypt(&bo, out, out + len, pt, len, h, sizeof h);
        sodium_memzero(&bo, sizeof bo);
        len += HFN_TAG_BYTES;
    } else if (len > 0) {
        memmove(out, pt, len);
    }
    sym_mix_hash(sym, out, len, TR_MSG);
    return len;
}

/* DecryptAndHash. Returns 0, or -1 without changing the state if the tag doesn't match. */
static int sym_decrypt_and_hash(hfn_symmetric *sym, uint8_t *pt, const uint8_t *in,
                                size_t in_len)
{
    if (sym->has_k) {
        flightdeck_bo bo;
        uint8_t       h[HFN_HASH_BYTES];
        size_t        len;
        int           ret;

        if (in_len < HFN_TAG_BYTES) {
            return -1;
        }
        len = in_len - HFN_TAG_BYTES;
        sym_get_hash(sym, h);
        flightdeck_bo_init(&bo, V, HFN_TAG_BYTES, sym->k, sizeof sym->k);
        ret = flightdeck_bo_decrypt(&bo, pt, in, len, in + len, h, sizeof h);
        sodium_memzero(&bo, sizeof bo);
        if (ret != 0) {
            return -1;
        }
    } else if (in_len > 0) {
        memmove(pt, in, in_len);
    }
    sym_mix_hash(sym, in, in_len, TR_MSG);
    return 0;
}

/* ---------- randomness and KEM wrappers ---------- */

#ifdef HFN_TEST_VECTORS
static void test_randomness(const hfn_handshake *hs, const char *label, uint8_t *out,
                            size_t out_len)
{
    flightdeck deck;
    size_t     label_len = strlen(label);

    flightdeck_init(&deck, V, hs->test_seed, 32);
    flightdeck_duplex(&deck, out, out_len, (const uint8_t *) label, label_len, TR_TEST);
    sodium_memzero(&deck, sizeof deck);
}
#endif

/* The initiator's ephemeral key pair. */
static int ephemeral_keypair(hfn_handshake *hs)
{
#ifdef HFN_TEST_VECTORS
    if (hs->test_seed != NULL) {
        uint8_t seed[crypto_kem_xwing_SEEDBYTES];
        int     ret;

        test_randomness(hs, "initiator e", seed, sizeof seed);
        ret = crypto_kem_xwing_seed_keypair(hs->e_pk, hs->e_sk, seed);
        sodium_memzero(seed, sizeof seed);
        return ret;
    }
#endif
    return crypto_kem_xwing_keypair(hs->e_pk, hs->e_sk);
}

/* `label` names the encapsulation for the test vectors. */
static int kem_encaps(const hfn_handshake *hs, const char *label, uint8_t ct[HFN_CT_BYTES],
                      uint8_t ss[HFN_SS_BYTES], const uint8_t pk[HFN_PK_BYTES])
{
#ifdef HFN_TEST_VECTORS
    if (hs->test_seed != NULL) {
        uint8_t seed[64];
        int     ret;

        test_randomness(hs, label, seed, sizeof seed);
        ret = crypto_kem_xwing_enc_deterministic(ct, ss, pk, seed);
        sodium_memzero(seed, sizeof seed);
        return ret;
    }
#else
    (void) hs;
    (void) label;
#endif
    return crypto_kem_xwing_enc(ct, ss, pk);
}

int hfn_keypair(uint8_t pk[HFN_PK_BYTES], uint8_t sk[HFN_SK_BYTES])
{
    return crypto_kem_xwing_keypair(pk, sk);
}

/* ---------- handshake ---------- */

void hfn_init(hfn_handshake *hs, hfn_role role, const uint8_t s_pk[HFN_PK_BYTES],
              const uint8_t s_sk[HFN_SK_BYTES], const uint8_t rs_pk[HFN_PK_BYTES])
{
    const uint8_t *initiator_pk = role == HFN_INITIATOR ? s_pk : rs_pk;
    const uint8_t *responder_pk = role == HFN_INITIATOR ? rs_pk : s_pk;

    memset(hs, 0, sizeof *hs);
    hs->role = role;
    memcpy(hs->s_pk, s_pk, HFN_PK_BYTES);
    memcpy(hs->s_sk, s_sk, HFN_SK_BYTES);
    memcpy(hs->rs_pk, rs_pk, HFN_PK_BYTES);
    sym_init(&hs->sym);

    /* Pre-messages: -> s, <- s. The initiator's key first, as in Noise. */
    sym_mix_hash(&hs->sym, initiator_pk, HFN_PK_BYTES, TR_PREMSG);
    sym_mix_hash(&hs->sym, responder_pk, HFN_PK_BYTES, TR_PREMSG);
}

static int fail(hfn_handshake *hs)
{
    hs->step = -1;
    return -1;
}

/* -> e, skem */
int hfn_write_message1(hfn_handshake *hs, uint8_t *out, size_t out_max, size_t *out_len,
                       const uint8_t *payload, size_t payload_len)
{
    uint8_t ss[HFN_SS_BYTES];
    uint8_t *p = out;

    if (hs->role != HFN_INITIATOR || hs->step != 0 ||
        out_max < HFN_MSG1_OVERHEAD + payload_len) {
        return fail(hs);
    }
    /* e: a fresh ephemeral key pair, sent in the clear and mixed into h. */
    if (ephemeral_keypair(hs) != 0) {
        return fail(hs);
    }
    memcpy(p, hs->e_pk, HFN_PK_BYTES);
    sym_mix_hash(&hs->sym, p, HFN_PK_BYTES, TR_MSG);
    p += HFN_PK_BYTES;

    /* skem: encapsulate to the responder's static key. No key yet, so ct goes in the clear. */
    if (kem_encaps(hs, "initiator skem", p, ss, hs->rs_pk) != 0) {
        return fail(hs);
    }
    p += sym_encrypt_and_hash(&hs->sym, p, p, HFN_CT_BYTES);
    sym_mix_key(&hs->sym, ss);
    sodium_memzero(ss, sizeof ss);

    /* payload: encrypted under a key only the responder can derive. */
    p += sym_encrypt_and_hash(&hs->sym, p, payload, payload_len);

    *out_len = (size_t) (p - out);
    hs->step = 1;
    return 0;
}

int hfn_read_message1(hfn_handshake *hs, uint8_t *payload, size_t payload_max,
                      size_t *payload_len, const uint8_t *msg, size_t msg_len)
{
    uint8_t        ss[HFN_SS_BYTES];
    uint8_t        ct[HFN_CT_BYTES];
    const uint8_t *p = msg;
    size_t         plen;

    if (hs->role != HFN_RESPONDER || hs->step != 0 || msg_len < HFN_MSG1_OVERHEAD) {
        return fail(hs);
    }
    plen = msg_len - HFN_MSG1_OVERHEAD;
    if (payload_max < plen) {
        return fail(hs);
    }
    /* e */
    memcpy(hs->re_pk, p, HFN_PK_BYTES);
    sym_mix_hash(&hs->sym, p, HFN_PK_BYTES, TR_MSG);
    p += HFN_PK_BYTES;

    /* skem: decapsulate with our static key. */
    if (sym_decrypt_and_hash(&hs->sym, ct, p, HFN_CT_BYTES) != 0 ||
        crypto_kem_xwing_dec(ss, ct, hs->s_sk) != 0) {
        return fail(hs);
    }
    p += HFN_CT_BYTES;
    sym_mix_key(&hs->sym, ss);
    sodium_memzero(ss, sizeof ss);

    /* payload */
    if (sym_decrypt_and_hash(&hs->sym, payload, p, plen + HFN_TAG_BYTES) != 0) {
        return fail(hs);
    }
    *payload_len = plen;
    hs->step = 1;
    return 0;
}

/* <- ekem, skem */
int hfn_write_message2(hfn_handshake *hs, uint8_t *out, size_t out_max, size_t *out_len,
                       const uint8_t *payload, size_t payload_len)
{
    uint8_t  ss[HFN_SS_BYTES];
    uint8_t  ct[HFN_CT_BYTES];
    uint8_t *p = out;

    if (hs->role != HFN_RESPONDER || hs->step != 1 ||
        out_max < HFN_MSG2_OVERHEAD + payload_len) {
        return fail(hs);
    }
    /* ekem: encapsulate to the initiator's ephemeral key. Sent in the clear, mixed into h. */
    if (kem_encaps(hs, "responder ekem", p, ss, hs->re_pk) != 0) {
        return fail(hs);
    }
    sym_mix_hash(&hs->sym, p, HFN_CT_BYTES, TR_MSG);
    p += HFN_CT_BYTES;
    sym_mix_key(&hs->sym, ss);

    /* skem: encapsulate to the initiator's static key. Now there's a key, so ct is encrypted. */
    if (kem_encaps(hs, "responder skem", ct, ss, hs->rs_pk) != 0) {
        return fail(hs);
    }
    p += sym_encrypt_and_hash(&hs->sym, p, ct, HFN_CT_BYTES);
    sym_mix_key(&hs->sym, ss);
    sodium_memzero(ss, sizeof ss);

    /* payload */
    p += sym_encrypt_and_hash(&hs->sym, p, payload, payload_len);

    *out_len = (size_t) (p - out);
    hs->step = 2;
    return 0;
}

int hfn_read_message2(hfn_handshake *hs, uint8_t *payload, size_t payload_max,
                      size_t *payload_len, const uint8_t *msg, size_t msg_len)
{
    uint8_t        ss[HFN_SS_BYTES];
    uint8_t        ct[HFN_CT_BYTES];
    const uint8_t *p = msg;
    size_t         plen;

    if (hs->role != HFN_INITIATOR || hs->step != 1 || msg_len < HFN_MSG2_OVERHEAD) {
        return fail(hs);
    }
    plen = msg_len - HFN_MSG2_OVERHEAD;
    if (payload_max < plen) {
        return fail(hs);
    }
    /* ekem: decapsulate with our ephemeral key. */
    sym_mix_hash(&hs->sym, p, HFN_CT_BYTES, TR_MSG);
    if (crypto_kem_xwing_dec(ss, p, hs->e_sk) != 0) {
        return fail(hs);
    }
    p += HFN_CT_BYTES;
    sym_mix_key(&hs->sym, ss);

    /* skem: decrypt the ciphertext, then decapsulate with our static key. */
    if (sym_decrypt_and_hash(&hs->sym, ct, p, HFN_CT_BYTES + HFN_TAG_BYTES) != 0 ||
        crypto_kem_xwing_dec(ss, ct, hs->s_sk) != 0) {
        sodium_memzero(ss, sizeof ss);
        return fail(hs);
    }
    p += HFN_CT_BYTES + HFN_TAG_BYTES;
    sym_mix_key(&hs->sym, ss);
    sodium_memzero(ss, sizeof ss);

    /* payload: decrypting it proves the responder holds its static secret key. */
    if (sym_decrypt_and_hash(&hs->sym, payload, p, plen + HFN_TAG_BYTES) != 0) {
        return fail(hs);
    }
    *payload_len = plen;
    hs->step = 2;
    return 0;
}

int hfn_split(hfn_handshake *hs, hfn_session *session)
{
    flightdeck deck;
    uint8_t    keys[2 * HFN_KEY_BYTES];
    uint8_t   *i2r = keys, *r2i = keys + HFN_KEY_BYTES;

    if (hs->step != 2) {
        return -1;
    }
    flightdeck_init(&deck, V, hs->sym.ck, sizeof hs->sym.ck);
    flightdeck_duplex(&deck, keys, sizeof keys, NULL, 0, TR_SPLIT);
    sym_get_hash(&hs->sym, session->h);

    flightdeck_bo_init(&session->send, V, HFN_TAG_BYTES,
                       hs->role == HFN_INITIATOR ? i2r : r2i, HFN_KEY_BYTES);
    flightdeck_bo_init(&session->recv, V, HFN_TAG_BYTES,
                       hs->role == HFN_INITIATOR ? r2i : i2r, HFN_KEY_BYTES);
    /* Bind the whole handshake transcript to both transport sessions. */
    flightdeck_bo_absorb(&session->send, session->h, sizeof session->h);
    flightdeck_bo_absorb(&session->recv, session->h, sizeof session->h);

    sodium_memzero(&deck, sizeof deck);
    sodium_memzero(keys, sizeof keys);
    hfn_handshake_wipe(hs);
    return 0;
}

int hfn_session_encrypt(hfn_session *s, uint8_t *out, const uint8_t *m, size_t m_len)
{
    flightdeck_bo_encrypt(&s->send, out, out + m_len, m, m_len, NULL, 0);
    return 0;
}

int hfn_session_decrypt(hfn_session *s, uint8_t *m, const uint8_t *c, size_t c_len)
{
    if (c_len < HFN_TAG_BYTES) {
        return -1;
    }
    return flightdeck_bo_decrypt(&s->recv, m, c, c_len - HFN_TAG_BYTES,
                                 c + c_len - HFN_TAG_BYTES, NULL, 0);
}

/* After a wipe, every call on the handshake fails, including a second hfn_split(). */
void hfn_handshake_wipe(hfn_handshake *hs)
{
    sodium_memzero(hs, sizeof *hs);
    hs->step = -1;
}

void hfn_session_wipe(hfn_session *s)
{
    sodium_memzero(s, sizeof *s);
}

void hfn_handshake_hash(const hfn_handshake *hs, uint8_t h[HFN_HASH_BYTES])
{
    sym_get_hash(&hs->sym, h);
}

size_t hfn_handshake_size(void)
{
    return sizeof(hfn_handshake);
}

size_t hfn_session_size(void)
{
    return sizeof(hfn_session);
}

#ifdef HFN_TEST_VECTORS
void hfn_set_test_seed(hfn_handshake *hs, const uint8_t *seed)
{
    hs->test_seed = seed;
}
#endif
