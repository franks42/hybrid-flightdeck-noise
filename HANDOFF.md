# Hand-off: a Babashka port

For Claude Code on Frank's Mac. Read `README.md`, `DESIGN.md` (the spec) and `NOTES.md` first.

## Goal

Learn by porting: the **protocol logic in Clojure**, with C only for the primitives, so the
handshake reads as code. Success means the port reproduces `vectors/vectors.json` byte for
byte on Babashka, and preferably on JVM Clojure too.

## State when handed off (December 23, 2026)

- C reference implementation in `src/`, built and tested on Linux x86-64 with libsodium
  1.0.22 and c-flightdeck `870d2e2`: the demo's 23 checks pass, ASan/UBSan are clean, the
  portable FlightDeck backend gives identical vectors, and `tests/ffi_check.py` reproduces
  the vectors through the shared library. **Not yet built on macOS.**
- Frank has libsodium 1.0.22 on his Mac.

## Progress (December 23, 2026)

- Step 0 done: `make test` passes on macOS (Apple silicon), libsodium 1.0.22 from Homebrew.
  1.0.23 isn't needed: it adds signatures, and this handshake has none.
- Steps 1 to 3 done: `src/clj/hfn/flightdeck.clj` (binding), `src/clj/hfn/core.clj`
  (protocol), `tests/clj/` (vectors, demo scenarios, guards). `make test-clj` passes on
  Babashka 1.13.232 and on the JVM (JDK 25), and reproduces `vectors/vectors.json`.
- Needs nacljc 0.7.0 or later (on Clojars since 2026-12-23), for `call-with-secret-pointer`.
- EDN-generated binding done: `flightdeck.api.edn` (facts, generated from the header by
  clang: `bb gen:api`) plus `flightdeck.rules.edn` (the comments' rules, by hand) give
  `hfn.flightdeck`, through the engine in `src/clj/hfn/bindgen.clj`. The whole port runs
  on it. The hand-written binding it replaced is in git, at `3041873`.
- The binding is tested against C that uses the headers natively: the same random calls
  through `tests/flightdeck_driver.c`, the limits at which C aborts, and live handshakes
  with `libhfn` in both roles.
- The engine tried on a second library: nine libsodium functions, `tests/clj/hfn/sodium.rules.edn`,
  tested against native C. It held up, with additions: exact sizes, sizes from the library's own
  functions, output lengths through a pointer, several results, and return codes that are answers.
  It doesn't yet do what nacljc does beyond the call: wipe the stack, and return nacljc secrets.
- `make test-asan` runs the same tests against C drivers built with AddressSanitizer and
  UndefinedBehaviorSanitizer, with buffers of exactly the stated sizes, on each FlightDeck backend
  for this machine. `make test-asan-sodium` does it for libsodium, built from `../libsodium`
  at `1.0.22-RELEASE`. Both are clean: no access outside a buffer in any call the tests make.
  Six deliberate one-byte overruns, across both libraries, were all reported. Not covered:
  other inputs, the Clojure side's own calls (they use the normal libraries). These runs were
  on Apple silicon; for FlightDeck's x86 backends, see the review below.
- Order of calls, tried on libsodium's incremental SHA-256 and `secretstream`: a structure can
  declare phases, every operation says when it is allowed and what follows, and the engine
  refuses rules with missing or unreachable phases. Streams work in both directions with native C.
  C itself accepts these calls out of order. Where it doesn't, `flightdeck_squeeze`, the rule
  and C agree. Not covered: rules that involve two structures.
- The stack is wiped after every C call, except those that use only `:public` memory: 32 KB for
  FlightDeck, which uses up to 12 KB (measured on neon, neon-sha3 and portable), 64 KB for the
  libsodium trial. Rules without `:stack-bytes` don't load. No measurable cost. It is hygiene, not
  a fix: a search of the stack right after calls found no key or plaintext that C had left there,
  wiped or not. It can't reach registers, or copies that the JVM makes.
- Work item 1 of the review done: no production code accepts a test seed. C has the hook only
  with `-DHFN_TEST_VECTORS` (`build/vectors`, and `libhfn_vectors` for `make test-ffi`); the
  normal `libhfn`, which the interop tests use, doesn't contain it. In Clojure the vector
  tests replace the port's two private sources of randomness. The vectors are unchanged.
- Work item 4: every call now claims the memory it uses. `destroy!` during a call closes the
  memory to new calls, and the running call frees it; a second call on the same structure gets
  `:in-use`; keys can be read by several calls at once. This also closes the gap between
  checking a stream's phase and using it. Loading is refused where `size_t` isn't 8 bytes.
- Handshakes are safe across threads too: a step claims the handshake, and a second call gets
  `:hfn.core/in-use` without disturbing it. `wipe!` during a step makes that step fail and
  destroy the keys.
- Work item 3: the key limit now comes from `flightdeck_key_len_max(FLIGHTDECK_TURBOSHAKE128)`,
  asked at load. For that, the engine learned to pass enum constants to such functions.
- Work item 2: memory kinds can be `:public`. The transcript and its clones are, and live in
  plain memory; the engine refuses rules that would bring secrets there. A handshake makes 16
  guarded allocations instead of 25, and takes 1.19 ms instead of 1.28 on Babashka (JVM: 0.92
  instead of 1.01).
- Work item 5: CI runs `make test`, `test-ffi`, `test-clj` and `test-asan` on macOS (ARM) and
  Linux (x86-64, AVX2), on every push to `main` and every pull request. Green since its first
  run. Not in CI: `make test-asan-sodium`, and the AVX-512 backend unless the runner has it.
- Socket demo done: `bb demo`, two processes and an attacker on 127.0.0.1. It checks that Bob
  pays 2 orders, where acting on message 1 would have paid 5. Part of `make test-clj`, so of CI.
- X-Wing rebuilt from ML-KEM-768 and X25519, as an experiment in `experiments/xwing/`: byte for byte the same as libsodium's, and the handshake runs on it. What it taught is in `xwing-rebuild.md`.

## Open questions

None right now.

## Decisions

- 2026-12-23: Secrets are lent, not exported — new nacljc function `call-with-secret-pointer`; FlightDeck structs and derived keys live in `sodium_malloc` memory.
- 2026-12-23: Struct sizes come from a C shim, `src/flightdeck_sizes.c` — they always match the loaded library.
- 2026-12-23: Hand-written binding first — it gives an EDN generator something tested to be compared with.
- 2026-12-23: The Clojure code lives in this repo — next to the C reference and the vectors.
- 2026-12-23: Two EDN files, facts and rules — the facts can be regenerated when the header changes, and rules that no longer fit stop the binding from loading.
- 2026-12-23: Native C is the reference for the bindings (Frank) — two bindings by the same author over the same FFI can share a mistake.
- 2026-12-23: The port uses the generated binding, and the hand-written one is gone — native C replaced it as the reference.
- 2026-12-23: Hold off on Safe C and `__counted_by` annotations (Frank) — AddressSanitizer checks the libraries' real memory accesses without changing them. `flightdeck.c` gives 377 errors under clang's `-fbounds-safety` unannotated, so checking it that way means keeping a fork; annotating a copy of the header is cheap, but only replaces the length rules. Safe C itself wasn't tried; it is still alpha.
- 2026-12-23: `hfn.bindgen` is to become its own library, but not yet (Frank) — it deserves one once we have kicked the tires some more. Until then it stays here. nacljc keeps its hand-written wrappers, which do more.
- 2026-12-23: The review's work items are done in the order 1, 5, 4, 3, 2 (Frank) — the seed is the only security problem, CI then checks what follows, and thread safety changes every call, so it comes before a third library.
- 2026-12-23: No SQLite trial for the engine (Frank) — nothing here needs a database. The engine is extended when there is a real library to bind.

- 2026-12-23: X-Wing stays, no swap to ML-KEM-768 + X448 (Frank) — fine for a POC, and none of the C libraries here has X448. (Java's own crypto does, on Babashka too, should that change.)

## Review and suggested work items (Claude, December 23, 2026)

A review of the port at `d168894`, with a test run on another platform. Frank asked for these
to be written down here for Claude Code. They are suggestions: check each with Frank before
starting, and record what is decided under Decisions.

### Verified on Linux x86-64

Ubuntu 24.04, AVX-512 CPU, OpenJDK 25, Clojure CLI, libsodium 1.0.22 built from source:

- `make test`: demo and vectors pass.
- `clojure -M:test -m hfn.run-tests`: 29 tests, 1,512 assertions, 0 failures, with the
  `avx512` FlightDeck backend.
- `hfn.native-test` against ASan/UBSan drivers (built with gcc) for `best` (AVX-512),
  `fallback` (AVX2) and `portable`: clean. This covers the x86 backends that the Mac runs
  could not.
- Not run there: Babashka (no `bb` binary available), `make test-asan-sodium`.

### Work items, most important first

1. **Make the test seed test-only, in C and in Clojure.** `hfn.core/init` accepts
   `:test-seed`, and `src/hfn.c` has `hfn_set_test_seed`; both make every ephemeral key and
   encapsulation deterministic. Two handshakes with the same seed reuse KEM randomness, which
   breaks the KEM. nacljc keeps its deterministic function private for this reason, but the
   port reaches it through the var from production code. (The hook was Claude's own design
   in the C reference.) Suggested: in Clojure, a dynamic var or a test-only namespace that
   only the vector tests use, so `init` has no such option; in C, compile the hook only with
   `-DHFN_TEST_VECTORS` (used by `build/vectors` and `libhfn` for the FFI and interop tests).
   The vectors must not change.

2. **Keep public data out of guarded memory.** The transcript absorbs only public data
   (protocol name, public keys, ciphertexts), so it and `h` are public. Yet every `get-hash`
   clones it into `sodium_malloc` memory (mapping, guard pages, mlock), about a dozen times
   per handshake. Suggested: a memory kind for public structures in plain arena memory, next
   to the guarded kinds, used for the transcript and its clones. Keys and Deck-BO sessions
   stay guarded. Also a good test of the engine: memory classified by sensitivity.

3. **Take `:max 160` from the library.** In `flightdeck.rules.edn`, the key limit copies
   `flightdeck_key_len_max()` for the 128-bit variants. The engine can already take sizes from
   a library's own functions (added for the libsodium trial); use that, so the rule can't drift
   if the variant ever becomes a parameter.

4. **Before `hfn.bindgen` becomes its own library:**
   - The liveness check (`live-ptr`) and the call aren't atomic: a `destroy!` from another
     thread during a call frees memory C is using, which crashes the process. Documented, but
     a per-object busy count (destroy refuses or waits while a call holds it) would close it.
   - Output lengths through a pointer are read as an 8-byte `:long`, which assumes a 64-bit
     `size_t`. Check the size once at load, and refuse otherwise.

5. **CI.** A GitHub Actions workflow on ubuntu-latest (x86) and macos-latest (ARM), running
   `make test`, `make test-clj` and `make test-asan`, would repeat the check above on every
   push. nacljc's workflow is a template. Ubuntu's libsodium is older than 1.0.22, so build
   it from source in CI (cache it).

### Possible next steps for learning (Frank's choice)

- A socket demo: two `bb` processes, listening on 127.0.0.1 only. Replay and forgery are more
  vivid against a live responder.
- The X448 swap: keep the KEM behind a small interface (keygen, encaps, decaps, sizes), so
  ML-KEM-768 + X448 can replace X-Wing; that means a new protocol name and new vectors.
- ML-DSA for signet through libsodium 1.0.23, as a separate track.

## Step 0: build and run on the Mac

```sh
git submodule update --init
make test               # demo + vectors
make flightdeck-shared  # build/libflightdeck.dylib, for step 2
```

If `make test` fails on macOS, fix the Makefile first (pkg-config paths from Homebrew are
the likely issue). The vectors must not change: they don't depend on the platform.

## Plan

**Use nacljc for X-Wing; bind c-flightdeck yourself; write the protocol in Clojure.**

nacljc (Frank's library, `franks42/nacljc`) already wraps X-Wing through `babashka.ffi`
(`org.babashka/ffi` on the JVM): `xwing-public-key`, `xwing-encapsulate`,
`xwing-decapsulate`, and the private `xwing-encapsulate-deterministic` (for vectors only;
reach it through its var). Its shared secrets come back as **secret objects in guarded
memory**. Follow nacljc's FFI style: `ffi/cfn`, confined arenas, `ffi/write-array` /
`ffi/read-array`, `sodium_memzero` on scratch memory.

### Step 1: bind c-flightdeck

The functions needed (see `third_party/c-flightdeck/src/flightdeck.h`):
`flightdeck_init`, `flightdeck_duplex`, `flightdeck_bo_init`, `flightdeck_bo_encrypt`,
`flightdeck_bo_decrypt`, `flightdeck_bo_absorb`, and `flightdeck_implementation` for a smoke test.

- The structs are plain memory and **cloning is copying**: `sizeof(flightdeck)` and
  `sizeof(flightdeck_bo)` are needed. The library doesn't export them. Either add two tiny
  size functions to a C shim, or compute them once with a C program and assert them at load.
  Ask Frank which.
- Calls that the header rules out **`abort()` the whole bb process**. Validate lengths and
  trailers (1 to 31) in Clojure before every call.
- `flightdeck_bo_decrypt` writes the plaintext **before** checking the tag. Return it only
  when the result is 0.

**This is also the first trial of Frank's parked EDN-binding idea** (see `NOTES.md`):
describe these functions as EDN data (arguments, lengths, which buffer may alias which,
trailer range, "output valid only if rc = 0") and generate the wrappers from it, with the
rules from the header comments as a hand-written overlay. Ask Frank whether he wants that now
or a plain hand-written binding first.

### Step 2: the protocol in Clojure

Port `src/hfn.c` following `DESIGN.md`: symmetric state, the two messages, split, transport.
Keep the same function boundaries so the C stays a readable reference. State can be
explicit maps or records, but the FlightDeck structs are mutable native memory: copy them
where the spec says to clone, and never share one between threads.

### Step 3: check against the vectors

Recreate the vector run of `tests/vectors.c` (or `tests/ffi_check.py`, which does the same
through FFI): static keys from fixed seeds, all other randomness from `test_seed` as in
`DESIGN.md`. Compare message 1, message 2, the handshake hash and both transport messages.
Then port the demo scenarios as tests.

## Decisions for Frank (ask, don't guess)

1. **Secrets across libraries.** FlightDeck must read nacljc's shared secrets. Options: add
   to nacljc a way to lend a secret's pointer to another FFI call inside an access window
   (cleanest, a new nacljc feature), or use `secret-export` with its acknowledgement for this
   POC (simplest, the secret then sits in ordinary memory). Same question for where the
   FlightDeck structs live: they hold key material, so `sodium_malloc` is preferable.
2. **Struct sizes**: C shim or asserted constants (step 1).
3. **EDN-generated binding or hand-written first** (step 1).
4. **Repo layout**: Clojure code in this repo (`src/clj/...` with a `bb.edn`), or a separate one.

## Out of scope

No network code. If a socket demo is ever added, it listens on 127.0.0.1 only.
Don't change `vectors/vectors.json` unless the spec changes; if it does, update `DESIGN.md`
and regenerate with `make vectors`.

Workflow: commit and push only when Frank asks.
