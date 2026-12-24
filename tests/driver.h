/*
 * What the drivers share: commands come from stdin, one per line; byte strings are in hex,
 * "-" is empty.
 */
#ifndef DRIVER_H
#define DRIVER_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct bytes {
    uint8_t *p;
    size_t   n;
} bytes;

static inline void die(const char *what)
{
    fprintf(stderr, "driver: %s\n", what);
    exit(2);
}

static inline uint8_t *buffer(size_t n)
{
    uint8_t *p = malloc(n + 1);
    if (p == NULL) {
        die("out of memory");
    }
    return p;
}

static inline const char *word(void)
{
    const char *w = strtok(NULL, " \n");
    if (w == NULL) {
        die("missing argument");
    }
    return w;
}

static inline bytes hex_arg(void)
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

static inline size_t int_arg(void)
{
    return (size_t) strtoull(word(), NULL, 10);
}

static inline void print_hex(const uint8_t *p, size_t n)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        putchar(digits[p[i] >> 4]);
        putchar(digits[p[i] & 15]);
    }
}

#endif
