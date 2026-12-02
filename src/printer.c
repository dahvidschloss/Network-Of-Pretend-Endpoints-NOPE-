#include "lbr.h"

#include <string.h>

static bool contains(const uint8_t *data, size_t length, const char *needle)
{
    size_t wanted = strlen(needle);
    if (wanted > length) return false;
    for (size_t i = 0; i <= length - wanted; ++i)
        if (memcmp(data + i, needle, wanted) == 0) return true;
    return false;
}

size_t lbr_hp_pjl_response(const uint8_t *in, size_t in_len, uint8_t *out, size_t cap, bool *close_after)
{
    (void)close_after;
    const char *answer = NULL;
    // Return the HP LaserJet 1320 model string for PJL device-ID probes.
    if (contains(in, in_len, "@PJL INFO ID")) answer = "@PJL INFO ID\r\n\"HP LaserJet 1320\"\r\n\f";
    // Return an online ready status block for PJL status probes.
    else if (contains(in, in_len, "@PJL INFO STATUS")) answer = "@PJL INFO STATUS\r\nCODE=10001\r\nDISPLAY=\"Ready\"\r\nONLINE=TRUE\r\n\f";
    // Stay silent on unrecognized PJL commands rather than inventing unsupported printer replies.
    if (!answer) return 0;

    size_t length = strlen(answer);
    if (length > cap) return 0;
    memcpy(out, answer, length);
    return length;
}
