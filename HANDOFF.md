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
  other inputs, the Clojure side's own calls (they use the normal libraries), and the x86
  backends (run on Apple silicon only).

## Open questions

- Should `hfn.bindgen` become its own library, or a part of nacljc? Suggestion after the libsodium trial: its own library, but only once a third C API needs it. nacljc's hand-written wrappers do more, and are tested; don't replace them.

## Decisions

- 2026-12-23: Secrets are lent, not exported — new nacljc function `call-with-secret-pointer`; FlightDeck structs and derived keys live in `sodium_malloc` memory.
- 2026-12-23: Struct sizes come from a C shim, `src/flightdeck_sizes.c` — they always match the loaded library.
- 2026-12-23: Hand-written binding first — it gives an EDN generator something tested to be compared with.
- 2026-12-23: The Clojure code lives in this repo — next to the C reference and the vectors.
- 2026-12-23: Two EDN files, facts and rules — the facts can be regenerated when the header changes, and rules that no longer fit stop the binding from loading.
- 2026-12-23: Native C is the reference for the bindings (Frank) — two bindings by the same author over the same FFI can share a mistake.
- 2026-12-23: The port uses the generated binding, and the hand-written one is gone — native C replaced it as the reference.
- 2026-12-23: Hold off on Safe C and `__counted_by` annotations (Frank) — AddressSanitizer checks the libraries' real memory accesses without changing them. `flightdeck.c` gives 377 errors under clang's `-fbounds-safety` unannotated, so checking it that way means keeping a fork; annotating a copy of the header is cheap, but only replaces the length rules. Safe C itself wasn't tried; it is still alpha.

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
