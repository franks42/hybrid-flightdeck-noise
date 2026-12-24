# Notes: how this came about (December 21–23, 2026)

A summary of a conversation between Frank Siebenlist and Claude, kept with the code.
The facts are as found on those dates; several were changing fast.

## Starting point: Safe C/C++

A review of [Safe C / Safe C++](https://safe-c-project.github.io/), a Clang fork that adds
borrow checking and bounds checks. Conclusion: promising as a CI checker, too young to trust
as a security boundary. Its header annotations (`__counted_by`, `_Nullable`, `_Owned`) led to
an idea: **generate EDN descriptions of C APIs from annotated headers, and build safer
Clojure/Babashka FFI wrappers from the EDN**, with a hand-written overlay for rules that
annotations can't express (call order, protection state, "don't use the output until the
tag checks"). That idea is parked until a library worth binding comes along.

## The December 2026 curve news

Around December 2–5, US agencies said AI companies had disclosed discoveries affecting some
cryptography in use. The NSA's CNSA checklist leaves out every elliptic curve except P-384
and P-521, which covers P-256, Curve25519 and Ed25519 by exclusion. Chrome stops trusting
P-256 CA keys on March 15, 2027. No official source has named what is broken.
Anthropic, which makes Claude, was one of the companies; Claude had no inside knowledge.

Consequences discussed for Frank's projects (signet, nacljc): add post-quantum key exchange
first (recorded traffic can't be protected later), signatures next.

## Frank Denis's libraries

- **libsodium 1.0.22** (April 2026) has X-Wing and ML-KEM-768. **1.0.23** (tagged
  December 21) adds ML-DSA-44 and SLH-DSA-SHA2-128s, which closes the signature gap for
  signet through nacljc.
- **[c-flightdeck](https://github.com/jedisct1/c-flightdeck)**: FlightDeck and Deck-BO, from
  [the Keccak team's November 2026 paper](https://eprint.iacr.org/2026/2801), in one 214-line
  header. Deck-BO is session-based authenticated encryption with no nonce: every message is
  authenticated along with all the ones before it. It covers hashing, MACs, key derivation and
  encryption; it lacks random numbers, password hashing, key wiping and public-key crypto.
- **libhydrogen 2**: [announced on December 17](https://x.com/jedisct1/status/2133570242441879786)
  with "post-quantum primitives", new symmetric crypto, new APIs and "a little surprise".
  In replies: it moves from Gimli to Keccak ("the only reasonable option", scaling with
  FlightDeck/Deck-BO), and the symmetric part is session-based, like Charm, with no nonces.
  No code was public yet.
- **[UOV signatures](https://github.com/jedisct1/rust-uov)** (Rust, JavaScript): 96-byte
  post-quantum signatures, but 66 KB compressed public keys. A round-3 candidate in NIST's
  additional-signatures process, not a standard.

Why Keccak over Ascon (the NIST lightweight standard): Ascon shares Keccak's S-box (up to an
affine map) and the sponge/duplex idea, but its permutation is its own design and only 320
bits. ML-KEM and ML-DSA need SHAKE anyway, so with post-quantum algorithms in the library,
Keccak is already there.

## Moxie's hybrid Noise

[Hybrid post-quantum Noise](https://confer.to/blog/2026/12/hybrid-noise/) (December 13) and
[noise-hybrid](https://github.com/moxie0/noise-hybrid) (Java, TypeScript, Rust): Trevor
Perrin's [draft `mlkem` modifier](https://github.com/noiseprotocol/noise_update/blob/main/NoiseMLKEM.md) replaces every Diffie-Hellman token with a KEM. The KEM is a
hybrid of ML-KEM-768 or -1024 with X448, P-384 or P-521. Static keys authenticate by
decapsulating, so there are no signatures in the handshake.

A KEM can't combine two keys both sides already hold, so `ss` disappears: `KK` becomes
`KKnoss`. The cost, which this POC demonstrates: **message 1 is no longer authenticated**.
Anyone who knows the public keys can write one; they just can't finish the handshake.

Frank asked Denis on X (December 22) whether libhydrogen 2's key exchange would build on
Perrin's patterns, on top of a Deck-BO session. No answer as of December 23.

## Corrections made along the way

- p256-m (the library) is not deprecated; P-256 (the curve) is being phased out.
- Ascon is related to Keccak, not based on it.
- Copying a Deck-BO session and continuing from both copies is not "nonce reuse": Deck-BO
  resists nonce misuse; what leaks is whether two messages at the same point were equal.
- "libsodium has no ML-DSA" was true on December 5, not after December 21.
- **Replay of message 1 is not caused by dropping `ss`**: classic KK replays too. Dropping
  `ss` costs authentication of message 1.

## Also seen

Anthropic's [crypto-notes](https://github.com/anthropics/crypto-notes) (December 22): 222
notes, all written by Claude, released as is. Note 000003 (fast ML-KEM, ML-DSA, SHA-3 with
Lean proofs) is relevant to signet; note 000002 covers fast P-384/P-521. No note covers
FlightDeck, Deck-BO or post-quantum Noise handshakes.
