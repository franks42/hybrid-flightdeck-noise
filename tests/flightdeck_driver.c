/*
 * The reference for the Clojure bindings: runs FlightDeck calls read from stdin, using
 * flightdeck.h natively, and prints what they return. One command per line, one line of
 * output for each; byte strings are in hex, "-" is empty. See tests/clj/hfn/native_test.clj.
 * A call that the header rules out aborts, on purpose: that is how the tests find the limits.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "flightdeck.h"

#define V       FLIGHTDECK_TURBOSHAKE128
#define TAG_LEN 32

typedef struct bytes {
    uint8_t *p;
    size_t   n;
} bytes;

static void die(const char *what)
{
    fprintf(stderr, "driver: %s\n", what);
    exit(2);
}

static uint8_t *buffer(size_t n)
{
    uint8_t *p = malloc(n + 1);
    if (p == NULL) {
        die("out of memory");
    }
    return p;
}

static const char *word(void)
{
    const char *w = strtok(NULL, " \n");
    if (w == NULL) {
        die("missing argument");
    }
    return w;
}

static bytes hex_arg(void)
{
    const char *w = word();
    bytes       b = { NULL, strcmp(w, "-") == 0 ? 0 : strlen(w) / 2 };

    b.p = buffer(b.n);
    for (size_t i = 0; i < b.n; i++) {
        unsigned v;
        if (sscanf(w + 2 * i, "%2x", &v) != 1) {
            die("bad hex");
        }
        b.p[i] = (uint8_t) v;
    }
    return b;
}

static size_t int_arg(void)
{
    return (size_t) strtoull(word(), NULL, 10);
}

static void print_hex(const uint8_t *p, size_t n)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        putchar(digits[p[i] >> 4]);
        putchar(digits[p[i] & 15]);
    }
}

static void duplex_and_print(flightdeck *d, bytes in, unsigned trailer, size_t n)
{
    uint8_t *out = buffer(n);
    flightdeck_duplex(d, out, n, in.p, in.n, trailer);
    print_hex(out, n);
    free(out);
}

int main(void)
{
    static char   line[1 << 17];
    flightdeck    d;
    flightdeck_bo a, b; /* two ends of one session */

    memset(&d, 0, sizeof d);
    memset(&a, 0, sizeof a);
    memset(&b, 0, sizeof b);
    while (fgets(line, sizeof line, stdin) != NULL) {
        const char *op = strtok(line, " \n");

        if (op == NULL) {
            die("empty line");
        } else if (strcmp(op, "sizes") == 0) {
            printf("%zu %zu", sizeof(flightdeck), sizeof(flightdeck_bo));
        } else if (strcmp(op, "deck") == 0) {
            bytes k = hex_arg();
            flightdeck_init(&d, V, k.p, k.n);
            free(k.p);
        } else if (strcmp(op, "bo") == 0) {
            bytes  k       = hex_arg();
            size_t tag_len = int_arg();
            flightdeck_bo_init(&a, V, tag_len, k.p, k.n);
            flightdeck_bo_init(&b, V, tag_len, k.p, k.n);
            free(k.p);
        } else if (strcmp(op, "absorb") == 0) {
            bytes in = hex_arg();
            flightdeck_duplex(&d, NULL, 0, in.p, in.n, (unsigned) int_arg());
            free(in.p);
        } else if (strcmp(op, "duplex") == 0 || strcmp(op, "clone") == 0) {
            bytes      in      = hex_arg();
            unsigned   trailer = (unsigned) int_arg();
            size_t     n       = int_arg();
            flightdeck copy    = d; /* copying the structure clones it */
            duplex_and_print(op[0] == 'c' ? &copy : &d, in, trailer, n);
            free(in.p);
        } else if (strcmp(op, "key") == 0) {
            /* 64 bytes as two keys; each is shown by what a deck under it squeezes */
            bytes   in = hex_arg();
            uint8_t keys[64];
            flightdeck_duplex(&d, keys, sizeof keys, in.p, in.n, (unsigned) int_arg());
            for (size_t i = 0; i < sizeof keys; i += 32) {
                flightdeck kd;
                bytes      half = { keys + i, 32 };
                flightdeck_init(&kd, V, half.p, half.n);
                duplex_and_print(&kd, half, 1, 32);
            }
            free(in.p);
        } else if (strcmp(op, "bo-absorb") == 0) {
            bytes in = hex_arg();
            flightdeck_bo_absorb(&a, in.p, in.n);
            flightdeck_bo_absorb(&b, in.p, in.n);
            free(in.p);
        } else if (strcmp(op, "message") == 0) {
            bytes    m = hex_arg(), ad = hex_arg();
            uint8_t *c = buffer(m.n), *back = buffer(m.n), tag[TAG_LEN];
            flightdeck_bo_encrypt(&a, c, tag, m.p, m.n, ad.p, ad.n);
            print_hex(c, m.n);
            print_hex(tag, sizeof tag);
            if (flightdeck_bo_decrypt(&b, back, c, m.n, tag, ad.p, ad.n) != 0 ||
                memcmp(back, m.p, m.n) != 0) {
                die("decryption failed");
            }
            free(m.p);
            free(ad.p);
            free(c);
            free(back);
        } else {
            die("unknown command");
        }
        putchar('\n');
        fflush(stdout);
    }
    return 0;
}
