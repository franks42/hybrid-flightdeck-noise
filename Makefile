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

build/vectors: tests/vectors.c build/hfn.o $(FD_LIB)
	$(CC) $(CFLAGS) $(WARNINGS) $(INCLUDES) tests/vectors.c build/hfn.o $(FD_LIB) $(SODIUM_LIBS) -o $@

# A shared library, for FFI from Babashka or the JVM. Use .dylib on macOS.
SHARED_EXT ?= $(if $(filter Darwin,$(shell uname -s)),dylib,so)
build/libhfn.$(SHARED_EXT): src/hfn.c src/hfn.h | build
	$(CC) $(CFLAGS) $(WARNINGS) $(INCLUDES) -fPIC -shared src/hfn.c $(FLIGHTDECK)/src/flightdeck.c \
		$(SODIUM_LIBS) -o $@

shared: build/libhfn.$(SHARED_EXT)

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

vectors: build/vectors
	./build/vectors > vectors/vectors.json

clean:
	rm -rf build

.PHONY: all shared flightdeck-shared test test-clj test-clj-deps vectors clean
