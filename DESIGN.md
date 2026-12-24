# Design

**A learning POC. Not reviewed, not for real data.** This file is the specification that
`src/hfn.c` implements and that a port must follow byte for byte. `vectors/vectors.json`
checks a port.

## What it is

The `KKnoss` handshake from Trevor Perrin's [draft `mlkem` modifier for Noise](https://github.com/noiseprotocol/noise_update/blob/main/NoiseMLKEM.md), as also
implemented by Moxie Marlinspike's `noise-hybrid`, with two substitutions:

| | Noise / noise-hybrid | here |
|---|---|---|
| KEM | ML-KEM-768/1024 + X448, P-384 or P-521 | **X-Wing** (ML-KEM-768 + X25519), libsodium ≥ 1.0.22 |
| hash, HKDF, AEAD | SHA-512, HKDF, AES-256-GCM | **FlightDeck / Deck-BO**, TurboSHAKE128, from c-flightdeck |

So the **pattern** is Perrin's, the **symmetric layer** is new, and the wire format is
compatible with neither.

```
KKnoss:
  -> s
  <- s
  ...
  -> e, skem
  <- ekem, skem
```

Both sides know each other's static public key in advance. There is no `ss` token: a KEM
can't combine two static keys that both sides already hold.

## Constants

| name | value |
|---|---|
| protocol name | `HFN_KKnoss_XWing_FlightDeck_TurboSHAKE128_v0` (ASCII, no terminator) |
| FlightDeck variant | `FLIGHTDECK_TURBOSHAKE128` |
| X-Wing sizes | public key 1216, secret key (= seed) 32, ciphertext 1120, shared secret 32 |
| chaining key, k, transport keys, h | 32 bytes each |
| Deck-BO tag | 32 bytes (twice the security level, so tags also commit) |

FlightDeck **trailers** add a few bits of domain separation to every absorbed string:

| trailer | value | used for |
|---|---|---|
| `TR_PROTOCOL` | 3 | the protocol name |
| `TR_PREMSG` | 5 | pre-message static keys |
| `TR_MSG` | 7 | bytes sent on the wire during the handshake |
| `TR_MIXKEY` | 9 | a shared secret, absorbed under the chaining key |
| `TR_HASH` | 11 | reading `h` out of the transcript |
| `TR_SPLIT` | 13 | deriving the transport keys |
| `TR_TEST` | 15 | test randomness only |

## Symmetric state

Noise's SymmetricState holds `h`, `ck` and `k`. Here:

- **`transcript`** is a FlightDeck deck cipher with an **empty key**, which makes it a hash.
  Absorbing is `flightdeck_duplex(transcript, out_len = 0, data, trailer)`.
- **`h`** is read without disturbing the transcript: copy the structure (copying clones it),
  then `flightdeck_duplex(copy, out = 32 bytes, in = empty, TR_HASH)`.
- **`ck`** and **`k`**: 32-byte keys; `has_k` says whether `k` is set.

Operations:

- **InitializeSymmetric**: `transcript = flightdeck_init(key = empty)`;
  `MixHash(protocol name, TR_PROTOCOL)`; `ck = h`.
- **MixHash(data, tr)**: absorb `data` into `transcript` with trailer `tr`.
- **MixKey(ss)**: `d = flightdeck_init(key = ck)`; `out = flightdeck_duplex(d, 64 bytes, ss, TR_MIXKEY)`;
  `ck = out[0..32]`, `k = out[32..64]`, `has_k = true`.
- **EncryptAndHash(p)**: if `has_k`, `c = Deck-BO(key = k, tag 32).encrypt(p, ad = h) ‖ tag`,
  else `c = p`. Then `MixHash(c, TR_MSG)`.
- **DecryptAndHash(c)**: the reverse. On a bad tag, fail and leave the state unchanged.

A fresh Deck-BO session is started for every EncryptAndHash. Each `k` is used once, because a
MixKey comes before each encryption, and `h` differs every time anyway.

## The handshake

**Initialization**, both sides: InitializeSymmetric; `MixHash(initiator static pk, TR_PREMSG)`;
`MixHash(responder static pk, TR_PREMSG)`. The initiator's key comes first, as in Noise.

**Message 1, initiator → responder**: `e, skem, payload`

1. `e`: generate an ephemeral X-Wing key pair; send its public key; `MixHash(e.pk, TR_MSG)`.
2. `skem`: `(ct, ss) = Encaps(responder static pk)`; send `EncryptAndHash(ct)` (still in the
   clear: no key yet); `MixKey(ss)`.
3. `payload`: send `EncryptAndHash(payload)`.

Size: 1216 + 1120 + payload + 32.

**Message 2, responder → initiator**: `ekem, skem, payload`

1. `ekem`: `(ct, ss) = Encaps(initiator ephemeral pk)`; send `ct`; `MixHash(ct, TR_MSG)`; `MixKey(ss)`.
2. `skem`: `(ct, ss) = Encaps(initiator static pk)`; send `EncryptAndHash(ct)` (now encrypted,
   hiding which key it was made for); `MixKey(ss)`.
3. `payload`: send `EncryptAndHash(payload)`.

Size: 1120 + 1152 + payload + 32.

As in Noise, `ekem` ciphertexts are sent with MixHash and `skem` ciphertexts with
EncryptAndHash. A bad KEM ciphertext isn't caught by X-Wing, whose decapsulation returns a
pseudorandom secret (implicit rejection): the next tag catches it.

**Split**: `d = flightdeck_init(key = ck)`; `keys = flightdeck_duplex(d, 64 bytes, empty, TR_SPLIT)`;
`i2r = keys[0..32]`, `r2i = keys[32..64]`. Each direction gets its own Deck-BO session with
a 32-byte tag, and both absorb the final `h` (`flightdeck_bo_absorb`) before the first message.
Then the handshake state is wiped.

**Transport**: Deck-BO encryption with empty associated data. Order is enforced by the
session, so a replayed or reordered transport message fails.

## What is authenticated, and when

| moment | responder knows | initiator knows |
|---|---|---|
| after message 1 | message 1 decrypts, so it was made for *its* key and names the expected initiator key in `h`. **Not** that it came from the initiator: anyone with the two public keys can write it (demo scenario 4). It can be replayed (scenario 3) | |
| after message 2 | | the responder is genuine: only it could get the `skem` secret from message 1 |
| after the initiator's first transport message | the initiator is genuine: only it could get the `skem` secret from message 2 | |

So: **don't act on the message 1 payload until the initiator's first transport message has
decrypted.** Replay of message 1 is not caused by dropping `ss`: classic Noise KK's
message 1 replays too (WireGuard adds a timestamp for that). What dropping `ss` costs is the
authentication of message 1.

## Test randomness

Only to produce vectors. With a 32-byte `test_seed`, every random choice comes from
`flightdeck_init(key = test_seed)`, `flightdeck_duplex(out, label, TR_TEST)`:

| label (ASCII) | output | replaces |
|---|---|---|
| `initiator e` | 32 bytes | the seed of `crypto_kem_xwing_seed_keypair` for `e` |
| `initiator skem` | 64 bytes | the randomness of `crypto_kem_xwing_enc_deterministic` |
| `responder ekem` | 64 bytes | likewise |
| `responder skem` | 64 bytes | likewise |

Using a seed twice breaks the KEM, so normal builds can't do it: the C code needs
`-DHFN_TEST_VECTORS`, and in the Clojure port only the vector tests contain it.

Static keys in the vectors come from `crypto_kem_xwing_seed_keypair(seed)`.

## Open questions and known weaknesses

These are the things to think about, and to ask people who know more:

1. **FlightDeck as a KDF and transcript hash.** Keying a deck cipher with `ck` and absorbing
   a shared secret looks like a sound PRF use, and an unkeyed deck cipher is a hash per its
   documentation. But this exact use, with trailers for domain separation, is ours, not the
   paper's. The FlightDeck paper is from November 2026.
2. **The classical half is X25519**, which the December 2026 NSA advisory leaves out of CNSA.
   Moxie uses X448 or P-384/P-521. libsodium has no X448; swapping the KEM is easy.
3. **No `ss`, so message 1 is forgeable**, by design of the pattern. See the table above.
4. **No prologue, no rekeying, no handshake-message limits** beyond buffer sizes.
5. **Payload size limits** aren't checked against anything but the caller's buffers.
6. **Side channels**: whatever libsodium and c-flightdeck give; this code adds no branches
   on secrets, but nothing here was measured.
7. **Memory**: secrets are wiped with `sodium_memzero`, but the handshake struct lives
   wherever the caller puts it. FFI callers should allocate it with `sodium_malloc`.
