# hybrid-flightdeck-noise

A small **learning POC**: the post-quantum `KKnoss` handshake from Trevor Perrin's
[draft `mlkem` modifier for Noise](https://github.com/noiseprotocol/noise_update/blob/main/NoiseMLKEM.md)
(as in [Moxie Marlinspike's hybrid post-quantum Noise](https://confer.to/blog/2026/12/hybrid-noise/)),
rebuilt on two of Frank Denis's libraries:

- **X-Wing** (ML-KEM-768 + X25519) from [libsodium](https://github.com/jedisct1/libsodium) ≥ 1.0.22, as the hybrid KEM;
- **FlightDeck / Deck-BO** from [c-flightdeck](https://github.com/jedisct1/c-flightdeck), in place of Noise's hash, HKDF and AEAD,
  so that the handshake and the encrypted session run on one Keccak-based design.

> **Not for real data.** It's a home-made protocol, unreviewed, built to understand the
> ideas. It's *Noise-pattern-inspired*, not Noise-compatible: it won't interoperate with
> Noise or noise-hybrid. [DESIGN.md](DESIGN.md) lists the open questions.

## Why hybrid?

The handshake uses two very different key-exchange methods side by side: X25519, based on an
elliptic curve, and ML-KEM, a post-quantum method based on lattices. Each produces a shared secret
on its own, and the two are fused into one. If one method is broken, the other is designed to be
enough to keep the messages secret and both parties authenticated.

No practical attack on either is known (December 2026), but the research is moving on both sides.
A large quantum computer would break X25519, and there are
[new algorithms for ordinary computers](https://eprint.iacr.org/2026/3187) too, so far only in
theory. ML-KEM is much younger, and structured lattices, the kind it uses, have had
[theoretical attacks](https://pqshield.com/publications/did-anthropic-break-pqc-no-far-from-it-and-here-is-why/)
as well. A hybrid hedges against surprises on either side.

- **You see one key, not two.** The secret key is a single 32-byte seed, from which both key pairs
  are derived. The public key is the two public keys in a row. The price: whoever steals the seed
  has both key pairs. Two methods protect against broken mathematics, not against theft.
- **Only the key exchange is hybrid.** After it, both parties hold the same session keys, and the
  messages are encrypted with a symmetric cipher, FlightDeck. They inherit the authentication: only
  these two parties have the keys, so a message that opens must come from the other one.

## Why "Noise"?

_Noise_ is the [Noise Protocol Framework](https://noiseprotocol.org/noise.html), a construction kit
for secure protocols that Trevor Perrin began in 2013. WhatsApp and WireGuard use it. You pick a
handshake pattern and the algorithms, and the protocol's name says which. In `KKnoss`, each K means
that one party's long-term public key is _known_ to the other beforehand, and `noss` that the `ss`
step is left out, the one that combines both long-term keys: ML-KEM can't do that.

The archives we looked at don't say what the name refers to. It may be a play on _signal versus
noise_. Or it may describe what an eavesdropper sees:
[the first design](https://github.com/noiseprotocol/noise_spec/wiki/Noise-design/89afe6ef1c02ddc8a32df6fe5c709f4ac3683014)
wanted encrypted files to be "indistinguishable from random", so without the key they're just noise.

## Conclusion

**It works:** two parties who know each other's public keys get an encrypted exchange,
authenticated in both directions and designed to resist quantum attacks. That it's _secure_
has not been shown: nobody has proven or independently reviewed this design.

- **X-Wing is the hybrid.** It combines ML-KEM-768 (post-quantum) with X25519 (classical), and is
  designed to hold as long as either one does.
- **Authentication uses no signatures.** Each side proves who it is by decrypting something that
  only its own secret key can open.
- **Two implementations agree.** The C and Clojure versions complete live handshakes with each
  other and match the same test vectors, on macOS and Linux.
- **The attacks we tried behave as predicted.** Tampering is rejected, and a replayed or forged
  handshake can't be finished.
- **It's practical.** About 1 ms of computation for both sides together on an Apple silicon Mac,
  and two handshake messages of about 2.3 KB each, plus their payloads.

| stage                                               | encrypted | sender proven                      |
|-----------------------------------------------------|-----------|------------------------------------|
| message 1, initiator to responder                   | yes       | **no**: can be replayed or forged  |
| message 2, responder to initiator                   | yes       | yes, the responder                 |
| first transport message from the initiator, and on  | yes       | yes, both sides                    |

So the responder must not act on message 1's payload until the initiator's first transport
message decrypts. Message 1 also lacks forward secrecy: if the responder's long-term key leaks
later, a recorded message 1 can be read.

What this doesn't show:

- **The security of the design.** The handshake pattern is from a draft, and putting FlightDeck in
  place of Noise's hash and cipher is home-made. Trusting it would take a formal model, in a tool
  such as ProVerif or Tamarin, and review by cryptographers.
- **Flaws that both versions share.** They follow the same design and use the same C libraries, so
  their agreement can't reveal a mistake in either.

## How the layers fit

Each layer does one job, and knows nothing about the ones above it:

| layer                  | what it contributes                                                                                    |
|------------------------|--------------------------------------------------------------------------------------------------------|
| ML-KEM-768             | encrypts a random value to a public key; both sides hash that value into a shared secret               |
| X25519                 | a second, classical shared secret                                                                      |
| X-Wing                 | joins the two into one KEM: one seed, one public key, one ciphertext, one shared secret                |
| the handshake (KKnoss) | decides whose key each exchange is aimed at, and so who is authenticated and what has forward secrecy  |
| FlightDeck             | hashes the transcript, turns the shared secrets into session keys, and encrypts with them              |

The handshake makes three X-Wing exchanges, and all three secrets go into the session keys:

| exchange          | aimed at                      | what it adds                                                                   |
|-------------------|-------------------------------|--------------------------------------------------------------------------------|
| message 1, `skem` | the responder's long-term key | authenticates the responder, and encrypts message 1's payload                  |
| message 2, `ekem` | the initiator's one-time key  | forward secrecy: long-term keys that leak later don't reveal the session       |
| message 2, `skem` | the initiator's long-term key | authenticates the initiator                                                    |

- **No key is ever sent.** Both sides derive the session keys from the three secrets. Only
  X-Wing's public keys and ciphertexts travel.
- **Encrypting to a key proves nothing about the sender,** because anyone can do it with a public
  key. It's the _recipient_ who is proven, by using what only its secret key could open. That is
  why message 1 can be forged, and why the initiator is proven last.

[xwing-rebuild.md](xwing-rebuild.md) takes the X-Wing layer apart.

## Build and run

```sh
git clone --recurse-submodules https://github.com/franks42/hybrid-flightdeck-noise
cd hybrid-flightdeck-noise
brew install libsodium pkg-config   # libsodium 1.0.22 or later
make test                           # runs the demo, then checks the test vectors
```

`make shared` builds `libhfn` (the whole protocol, for FFI). `make flightdeck-shared` builds
c-flightdeck alone, for a port that does the protocol itself (see [HANDOFF.md](HANDOFF.md)).

The same protocol in Clojure, for Babashka and the JVM (JDK 25+), with C only for the
primitives. X-Wing comes from [nacljc](https://github.com/franks42/nacljc), fetched from Clojars:

```sh
make test-clj                       # vectors, scenarios, FFI guards, and live runs against the C code
bb demo                             # Alice, Bob and an attacker on 127.0.0.1, after make test-clj-deps
make test-ffi                       # the vectors through FFI, from Python
make test-asan                      # the C code under AddressSanitizer, with exact-size buffers
```

### Over a socket

`bb demo` runs Bob and Alice as two processes, with Mallory relaying between them, on 127.0.0.1
only. Alice's message 1 holds a payment order. Mallory replays it, forges one, and changes a bit
of Alice's proof. Bob pays only once Alice's first transport message decrypts, and counts what
he would have paid if he had acted on message 1. By hand, in three terminals:

```sh
bb demo:bob
bb demo:mallory                     # relays and records; "tamper" also changes a bit
bb demo:alice                       # then: bb demo:mallory replay, or forge "pay Mallory 1000"
```

## What the demo shows

`./build/demo` runs each experiment and checks its own expectations:

1. **A normal handshake**: message 1 is 2,368 bytes plus the payload, message 2 is 2,304 plus
   the payload; then transport messages both ways.
2. **Tampering**: one flipped byte anywhere is caught, but a bad KEM ciphertext is only
   caught by the *next* tag, because X-Wing returns a pseudorandom secret instead of an error.
3. **Replay**: a recorded message 1 is accepted again. That's not new: classic Noise KK
   replays too.
4. **Forgery**: someone who knows only the public keys can write a message 1 that the
   responder accepts. This *is* the cost of dropping `ss`. The forger still can't finish the
   handshake, so the rule is: don't act on message 1's payload until the initiator's first
   transport message has decrypted.
5. **Wrong peer key**: the pre-message keys are bound into the transcript, so a responder
   expecting someone else rejects message 1 at once.
6. **API misuse** is refused.

## Layout

| path | |
|---|---|
| `src/hfn.h`, `src/hfn.c` | the protocol, about 500 lines of C |
| `demo/demo.c` | the experiments above |
| `tests/vectors.c`, `vectors/vectors.json` | deterministic test vectors for ports |
| `tests/ffi_check.py` | drives the shared library through FFI and checks the vectors |
| `.github/workflows/ci.yml` | the checks on macOS (ARM) and Linux (x86-64) |
| `demo/clj/hfn/socket_demo.clj` | the socket demo |
| `src/clj/hfn/core.clj` | the protocol again, in Clojure |
| `src/clj/hfn/flightdeck.clj` | the checked c-flightdeck binding it uses, generated from the two files below |
| `src/clj/hfn/flightdeck.api.edn`, `flightdeck.rules.edn` | the c-flightdeck API as data: facts from the header, rules from its comments |
| `src/clj/hfn/bindgen.clj` | the engine that checks that data and generates the binding from it |
| `src/flightdeck_sizes.c` | struct sizes for that binding |
| `tests/clj/` | the port's tests |
| `experiments/xwing/`, `xwing-rebuild.md` | X-Wing rebuilt from ML-KEM-768 and X25519, to see how a hybrid KEM works. Not used by the protocol |
| `tests/clj/hfn/sodium.rules.edn`, `sodium_test.clj` | a trial of the engine on a few libsodium functions |
| `tests/sodium_driver.c` | the native C reference for that trial |
| `tests/flightdeck_driver.c` | FlightDeck called natively from C: what the binding is compared with |
| `DESIGN.md` | the specification, and what is authenticated when |
| `NOTES.md` | the discussion this came out of, with sources |
| `HANDOFF.md` | plan for a Babashka port |
| `third_party/c-flightdeck` | git submodule |

## License

MIT, like c-flightdeck: see [LICENSE](LICENSE). libsodium, which is linked but not
included, is under the ISC license.
