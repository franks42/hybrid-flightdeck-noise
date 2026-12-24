# hybrid-flightdeck-noise: build the library, the demo and the test vectors.
#
# libsodium 1.0.22 or later is needed (X-Wing). It's found with pkg-config;
# to use another copy: make SODIUM_CFLAGS=-I/path/include SODIUM_LIBS="/path/lib/libsodium.a"
#
# c-flightdeck is a git submodule: git submodule update --init

FLIGHTDECK    ?= third_party/c-flightdeck
SODIUM_CFLAGS ?= $(shell pkg-config --cflags libsodium)
SODIUM_LIBS   ?= $(shell pkg-config --libs libsodium)

CFLAGS   ?= -O2
WARNINGS  = -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wconversion
INCLUDES  = -Isrc -I$(FLIGHTDECK)/src $(SODIUM_CFLAGS)
FD_LIB    = $(FLIGHTDECK)/libflightdeck.a

all: build/demo build/vectors

$(FD_LIB):
	$(MAKE) -C $(FLIGHTDECK) libflightdeck.a

build:
	mkdir -p build

build/hfn.o: src/hfn.c src/hfn.h | build
	$(CC) $(CFLAGS) $(WARNINGS) $(INCLUDES) -c src/hfn.c -o $@

build/demo: demo/demo.c build/hfn.o $(FD_LIB)
	$(CC) $(CFLAGS) $(WARNINGS) $(INCLUDES) demo/demo.c build/hfn.o $(FD_LIB) $(SODIUM_LIBS) -o $@

# Only these two builds can replace the randomness by a seed (HFN_TEST_VECTORS in hfn.h).
build/vectors: tests/vectors.c src/hfn.c src/hfn.h $(FD_LIB) | build
	$(CC) $(CFLAGS) $(WARNINGS) $(INCLUDES) -DHFN_TEST_VECTORS tests/vectors.c src/hfn.c $(FD_LIB) $(SODIUM_LIBS) -o $@

# A shared library, for FFI from Babashka or the JVM. Use .dylib on macOS.
SHARED_EXT ?= $(if $(filter Darwin,$(shell uname -s)),dylib,so)
build/libhfn.$(SHARED_EXT): src/hfn.c src/hfn.h | build
	$(CC) $(CFLAGS) $(WARNINGS) $(INCLUDES) -fPIC -shared src/hfn.c $(FLIGHTDECK)/src/flightdeck.c \
		$(SODIUM_LIBS) -o $@

shared: build/libhfn.$(SHARED_EXT)

build/libhfn_vectors.$(SHARED_EXT): src/hfn.c src/hfn.h | build
	$(CC) $(CFLAGS) $(WARNINGS) $(INCLUDES) -DHFN_TEST_VECTORS -fPIC -shared src/hfn.c \
		$(FLIGHTDECK)/src/flightdeck.c $(SODIUM_LIBS) -o $@

# The vectors again, through FFI from Python.
test-ffi: build/libhfn_vectors.$(SHARED_EXT)
	python3 tests/ffi_check.py $<

# c-flightdeck alone as a shared library, for a port that binds FlightDeck directly
# (the plan in HANDOFF.md) and gets X-Wing from nacljc.
# flightdeck_sizes.c adds the structure sizes, which the library doesn't export.
build/libflightdeck.$(SHARED_EXT): $(FLIGHTDECK)/src/flightdeck.c $(FLIGHTDECK)/src/flightdeck.h \
		src/flightdeck_sizes.c | build
	$(CC) -O3 $(WARNINGS) -I$(FLIGHTDECK)/src -fPIC -shared $(FLIGHTDECK)/src/flightdeck.c \
		src/flightdeck_sizes.c -o $@

flightdeck-shared: build/libflightdeck.$(SHARED_EXT)

# The demo checks its own expectations; the vectors must match the committed copy.
test: build/demo build/vectors
	./build/demo
	./build/vectors | diff -u vectors/vectors.json - && echo "vectors match"

# FlightDeck called natively from C: what the Clojure bindings are compared with.
build/flightdeck_driver: tests/flightdeck_driver.c tests/driver.h $(FD_LIB) | build
	$(CC) $(CFLAGS) $(WARNINGS) -I$(FLIGHTDECK)/src tests/flightdeck_driver.c $(FD_LIB) -o $@

# The same for the few libsodium functions of the second binding.
build/sodium_driver: tests/sodium_driver.c tests/driver.h | build
	$(CC) $(CFLAGS) $(WARNINGS) $(SODIUM_CFLAGS) tests/sodium_driver.c $(SODIUM_LIBS) -o $@

# The Clojure port, on Babashka and on the JVM (JDK 25+), tested against the C code.
test-clj-deps: flightdeck-shared shared build/flightdeck_driver build/sodium_driver

test-clj: test-clj-deps
	bb check:api
	bb test:bb
	bb test:jvm
	bb demo

# The C code under AddressSanitizer and UndefinedBehaviorSanitizer: the same tests, with
# drivers whose buffers have exactly the stated sizes. FlightDeck runs with each of its
# backends for this machine. libsodium is the uninstrumented one here.
SANITIZE   = -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all
FD_SOURCES = $(FLIGHTDECK)/src/flightdeck.c $(FLIGHTDECK)/src/flightdeck.h $(FLIGHTDECK)/src/flightdeck_backend.inc
BACKENDS   = best fallback portable
FD_FLAGS_best     =
FD_FLAGS_fallback = -DFLIGHTDECK_NO_AVX512 -DFLIGHTDECK_NO_SHA3
FD_FLAGS_portable = -DFLIGHTDECK_PORTABLE

build/asan/%/flightdeck_driver: tests/flightdeck_driver.c tests/driver.h $(FD_SOURCES)
	mkdir -p $(@D)
	$(CC) $(SANITIZE) $(WARNINGS) $(FD_FLAGS_$*) -I$(FLIGHTDECK)/src tests/flightdeck_driver.c \
		$(FLIGHTDECK)/src/flightdeck.c -o $@

build/asan/demo: demo/demo.c src/hfn.c src/hfn.h $(FD_SOURCES)
	mkdir -p $(@D)
	$(CC) $(SANITIZE) $(WARNINGS) $(INCLUDES) demo/demo.c src/hfn.c $(FLIGHTDECK)/src/flightdeck.c $(SODIUM_LIBS) -o $@

# The sodium driver never frees, so leaks don't count.
ASAN_ENV = ASAN_OPTIONS=detect_leaks=0

test-asan: test-clj-deps build/asan/demo $(BACKENDS:%=build/asan/%/flightdeck_driver)
	$(ASAN_ENV) ./build/asan/demo > build/asan/demo.log
	for b in $(BACKENDS); do \
		$(ASAN_ENV) HFN_DRIVERS=build/asan/$$b bb test:bb hfn.native-test || exit 1; done

# The same for libsodium itself, which has to be built from source for that: a checkout with
# the release tag. It is exported to build/, not touched.
SODIUM_SRC ?= ../libsodium
SODIUM_TAG ?= 1.0.22-RELEASE
ASAN_SODIUM = build/asan/libsodium-$(SODIUM_TAG)

$(ASAN_SODIUM)/libsodium.a:
	rm -rf $(ASAN_SODIUM) && mkdir -p $(ASAN_SODIUM)/src
	git -C $(SODIUM_SRC) archive $(SODIUM_TAG) | tar -x -C $(ASAN_SODIUM)/src
	cd $(ASAN_SODIUM)/src && ./configure --disable-shared --disable-ssp --disable-pie \
		CFLAGS="$(SANITIZE)" > ../configure.log 2>&1
	$(MAKE) -C $(ASAN_SODIUM)/src/src -j8 > $(ASAN_SODIUM)/make.log 2>&1
	cp $(ASAN_SODIUM)/src/src/libsodium/.libs/libsodium.a $@

build/asan/sodium/sodium_driver: tests/sodium_driver.c tests/driver.h $(ASAN_SODIUM)/libsodium.a
	mkdir -p $(@D)
	$(CC) $(SANITIZE) $(WARNINGS) -I$(ASAN_SODIUM)/src/src/libsodium/include tests/sodium_driver.c \
		$(ASAN_SODIUM)/libsodium.a -o $@

test-asan-sodium: test-clj-deps build/asan/sodium/sodium_driver
	$(ASAN_ENV) HFN_DRIVERS=build/asan/sodium bb test:bb hfn.sodium-test

vectors: build/vectors
	./build/vectors > vectors/vectors.json

clean:
	rm -rf build

.PHONY: all shared flightdeck-shared test test-ffi test-clj test-clj-deps test-asan test-asan-sodium vectors clean
