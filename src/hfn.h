/*
 * hybrid-flightdeck-noise (hfn): a learning POC, NOT for real data.
 *
 * A two-message KKnoss handshake, following the structure of Trevor Perrin's draft
 * "mlkem" modifier for Noise, with:
 *   - X-Wing (ML-KEM-768 + X25519) from libsodium as the hybrid KEM, and
 *   - FlightDeck/Deck-BO (TurboSHAKE128) from c-flightdeck in place of Noise's
 *     hash, HKDF and AEAD.
 *
 *   KKnoss:
 *     -> s
 *     <- s
 *     ...
 *     -> e, skem
 *     <- ekem, skem
 *
 * It is Noise-pattern-inspired but NOT Noise-compatible on the wire.
 * See DESIGN.md for the full description and the open questions.
 */
#ifndef HFN_H
#define HFN_H

#include <stddef.h>
#include <stdint.h>

#include <sodium.h>
#include "flightdeck.h"

#define HFN_PROTOCOL_NAME "HFN_KKnoss_XWing_FlightDeck_TurboSHAKE128_v0"

#define HFN_PK_BYTES  crypto_kem_xwing_PUBLICKEYBYTES  /* 1216 */
#define HFN_SK_BYTES  crypto_kem_xwing_SECRETKEYBYTES  /* 32 */
#define HFN_CT_BYTES  crypto_kem_xwing_CIPHERTEXTBYTES /* 1120 */
#define HFN_SS_BYTES  crypto_kem_xwing_SHAREDSECRETBYTES /* 32 */
#define HFN_KEY_BYTES 32
#define HFN_TAG_BYTES 32 /* twice the security level, so tags also commit */
#define HFN_HASH_BYTES 32

/* Bytes a message adds to its payload. */
#define HFN_MSG1_OVERHEAD (HFN_PK_BYTES + HFN_CT_BYTES + HFN_TAG_BYTES)
#define HFN_MSG2_OVERHEAD (HFN_CT_BYTES + HFN_CT_BYTES + HFN_TAG_BYTES + HFN_TAG_BYTES)
#define HFN_TRANSPORT_OVERHEAD HFN_TAG_BYTES

typedef enum { HFN_INITIATOR = 1, HFN_RESPONDER = 2 } hfn_role;

/* Noise's SymmetricState, rebuilt on FlightDeck. Don't touch the fields. */
typedef struct hfn_symmetric {
    flightdeck transcript;      /* the running hash h, as an unkeyed deck cipher */
    uint8_t    ck[HFN_KEY_BYTES]; /* chaining key */
    uint8_t    k[HFN_KEY_BYTES];  /* key for EncryptAndHash */
    int        has_k;
} hfn_symmetric;

typedef struct hfn_handshake {
    hfn_role      role;
    int           step; /* 0 = start, 1 = message 1 done, 2 = handshake done, -1 = failed */
    hfn_symmetric sym;
    uint8_t       s_pk[HFN_PK_BYTES], s_sk[HFN_SK_BYTES]; /* own static key */
    uint8_t       rs_pk[HFN_PK_BYTES];                    /* peer's static key, known in advance */
    uint8_t       e_pk[HFN_PK_BYTES], e_sk[HFN_SK_BYTES]; /* initiator's ephemeral key */
    uint8_t       re_pk[HFN_PK_BYTES];                    /* responder's copy of it */
#ifdef HFN_TEST_VECTORS
    const uint8_t *test_seed; /* 32 bytes that replace all randomness, or NULL */
#endif
} hfn_handshake;

/* The transport session: one Deck-BO session per direction. */
typedef struct hfn_session {
    flightdeck_bo send;
    flightdeck_bo recv;
    uint8_t       h[HFN_HASH_BYTES]; /* the final handshake hash, for channel binding */
} hfn_session;

int hfn_keypair(uint8_t pk[HFN_PK_BYTES], uint8_t sk[HFN_SK_BYTES]);

/* Both sides know their own static key pair and the peer's static public key. */
void hfn_init(hfn_handshake *hs, hfn_role role, const uint8_t s_pk[HFN_PK_BYTES],
              const uint8_t s_sk[HFN_SK_BYTES], const uint8_t rs_pk[HFN_PK_BYTES]);

/*
 * Message 1, initiator to responder: -> e, skem, payload.
 * The payload is encrypted, but NOT authenticated as coming from the initiator,
 * and message 1 can be replayed. Don't act on it until the initiator's first
 * transport message has been decrypted.
 */
int hfn_write_message1(hfn_handshake *hs, uint8_t *out, size_t out_max, size_t *out_len,
                       const uint8_t *payload, size_t payload_len);
int hfn_read_message1(hfn_handshake *hs, uint8_t *payload, size_t payload_max,
                      size_t *payload_len, const uint8_t *msg, size_t msg_len);

/* Message 2, responder to initiator: <- ekem, skem, payload. */
int hfn_write_message2(hfn_handshake *hs, uint8_t *out, size_t out_max, size_t *out_len,
                       const uint8_t *payload, size_t payload_len);
int hfn_read_message2(hfn_handshake *hs, uint8_t *payload, size_t payload_max,
                      size_t *payload_len, const uint8_t *msg, size_t msg_len);

/* After message 2: derive the transport session and wipe the handshake state. */
int hfn_split(hfn_handshake *hs, hfn_session *session);

/* `out` gets m_len + HFN_TAG_BYTES bytes; `m` gets c_len - HFN_TAG_BYTES bytes. */
int hfn_session_encrypt(hfn_session *s, uint8_t *out, const uint8_t *m, size_t m_len);
int hfn_session_decrypt(hfn_session *s, uint8_t *m, const uint8_t *c, size_t c_len);

void hfn_handshake_wipe(hfn_handshake *hs);
void hfn_session_wipe(hfn_session *s);

/* For tests and demos: the current handshake hash h. */
void hfn_handshake_hash(const hfn_handshake *hs, uint8_t h[HFN_HASH_BYTES]);

/*
 * For FFI callers (Babashka, the JVM), so they never need the struct layouts:
 * allocate this many bytes (ideally with sodium_malloc) and pass the pointer.
 */
size_t hfn_handshake_size(void);
size_t hfn_session_size(void);

/*
 * Only in builds with -DHFN_TEST_VECTORS, which exist to produce and check the vectors.
 * Two handshakes with the same seed reuse the KEM's randomness, which breaks it.
 * Call after hfn_init(). `seed` (32 bytes) must outlive the handshake. The macro changes
 * the structure: everything that includes this header must be compiled with the same setting.
 */
#ifdef HFN_TEST_VECTORS
void hfn_set_test_seed(hfn_handshake *hs, const uint8_t *seed);
#endif

#endif
