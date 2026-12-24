/*
 * The structure sizes c-flightdeck doesn't export, for FFI callers: compiled into the same
 * shared library as flightdeck.c, so they always match the code that is actually loaded.
 */
#include <stddef.h>

#include "flightdeck.h"

size_t hfn_sizeof_flightdeck(void);
size_t hfn_sizeof_flightdeck_bo(void);

size_t hfn_sizeof_flightdeck(void)
{
    return sizeof(flightdeck);
}

size_t hfn_sizeof_flightdeck_bo(void)
{
    return sizeof(flightdeck_bo);
}
