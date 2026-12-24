# Rebuilding X-Wing from its parts: ideas and plan

Status: built, in `experiments/xwing/`, see Results. It is a separate experiment: the protocol, the C
reference and `vectors/vectors.json` stay as they are.

## Why

X-Wing is the hybrid KEM of this project, and so far a black box. It joins two KEMs, ML-KEM-768
(post-quantum) and X25519 (classical), and the join is where a hybrid can go wrong. Rebuilding it
teaches what goes into that join, and why.

It beats swapping in X448 as an exercise, because there is a right answer to compare with:
libsodium has the parts _and_ the finished X-Wing. The two must agree byte for byte.

## How X-Wing works

As in libsodium 1.0.22, `crypto_kem/xwing`:

- **Key pair:** the secret key is a 32-byte seed. SHAKE256 expands it to 96 bytes: 64 for the
  ML-KEM key pair, 32 for the X25519 secret key. The public key is both public keys in a row.
- **Encapsulate:** ML-KEM encapsulation, plus X25519 with a fresh key. That fresh public key is
  the X25519 "ciphertext".
- **Combine:** `SHA3-256(ss_mlkem, ss_x25519, ct_x25519, pk_x25519, label)`, with a 6-byte label.
- **Decapsulate:** expand the seed again, open both parts, combine.

| part       | public key | ciphertext | secret |
|------------|------------|------------|--------|
| ML-KEM-768 | 1184       | 1088       | 32     |
| X25519     | 32         | 32         | 32     |
| X-Wing     | 1216       | 1120       | 32     |

## Plan

- [x] Bind the parts with `hfn.bindgen` — ML-KEM-768 (seeded key pair, encapsulate, decapsulate), X25519, SHAKE256 and incremental SHA3-256, in rules of their own
- [x] Write the KEM in Clojure — `keypair`, `encapsulate`, `decapsulate`; every secret stays in guarded memory
- [x] Compare it with libsodium's X-Wing — see Checks
- [x] Run the handshake on it — the vector tests already replace the source of encapsulations; the result must still match `vectors/vectors.json`
- [x] Break the combiner on purpose — see Experiments
- [x] Write down what we learned — in this file, with one line in `HANDOFF.md`

The engine should need no new features: SHAKE256 can write into new guarded memory, views can
split its 96 bytes, and `:phases` cover the incremental hash. If that turns out wrong, that is a
useful result too.

## Checks

- The same seed gives the same public key.
- The same randomness gives the same ciphertext and shared secret.
- Each side opens the other's ciphertexts, with random keys, in both directions.
- Both refuse a ciphertext whose X25519 part is all zeros.
- After a changed ML-KEM part, both still return the same (useless) secret.
- It all holds on Babashka and the JVM, on macOS and Linux.

## Experiments

Each variant changes one thing in _our_ combiner, and shows what that input was for.

| change                          | expected result                                                      |
|---------------------------------|----------------------------------------------------------------------|
| leave out `ct_x25519`           | flip its top bit: a different ciphertext gives the **same** secret   |
| leave out `pk_x25519`           | flip the top bit of the public key: the same secret for "two" keys   |
| leave out the label             | nothing visible: it separates X-Wing from other uses of the hash     |
| flip a bit of the ML-KEM part   | another secret, although the combiner doesn't hash that ciphertext   |

The first two work because X25519 ignores the top bit of a public key. With the full combiner,
both must give different secrets. The last row is why X-Wing can leave the ML-KEM ciphertext out:
ML-KEM checks it itself, when it decapsulates.

## Results

2026-12-24, on this Mac, on Babashka and the JVM. Every check and experiment came out as expected.

- **The same bytes as libsodium:** public keys, ciphertexts and shared secrets, for random keys and randomness, and also for random "ciphertexts" that nobody made for the key.
- **The handshake runs on it**, and still matches `vectors/vectors.json`.
- **The combiner:** without `ct_x25519`, two ciphertexts give one secret. Without `pk_x25519`, two public keys do. Without the label, both sides still agree, so a test of our own could never notice that it is missing. Only the comparison with libsodium does.
- **ML-KEM's ciphertext** needs no hashing here: any flipped bit we tried already changed ML-KEM's own secret.
- **The engine needed no new features.** Only the generator changed: it now takes the path of a libsodium rules file, instead of knowing just one.

The lesson: a hybrid is more than two secrets hashed together. X25519 accepts several encodings of
the same key, so the combiner must also hash what was sent. A combiner that forgets it still
passes every "do both sides agree" test.

To run it: `bb test:bb hfn.xwing-rebuild-test`, after `make test-clj-deps`.

## What it won't show

- **That X-Wing is secure.** Matching libsodium shows that we built the same thing. The argument
  that it holds as long as either part does is a proof on paper, not a test.
- **That our version is as safe to use.** The project keeps using libsodium's.
- **Anything new about the handshake.** For that, a formal model (ProVerif, Tamarin) is the step.

## Open questions

None right now.

## Decisions

- 2026-12-24: the code lives in `experiments/xwing/` (Frank) — away from `src/`, so nobody mistakes it for part of the port.
- 2026-12-24: its tests run in CI, in `make test-clj` (Frank) — they are quick, and the comparison keeps the experiment honest.
- 2026-12-24: Clojure only (Frank) — libsodium's X-Wing already is the C version.
