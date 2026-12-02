#include "lbr.h"

#include <string.h>

size_t lbr_rpc_response(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap, bool *close_after)
{
    // Reply to DCE/RPC v5 Bind requests with a Bind_ack accepting NDR transfer syntax.
    if (in_len >= 16 && in[0] == 5 && in[1] == 0 && in[2] == 11 && out_cap >= 60)
    {
        // Standard 32-bit NDR transfer syntax UUID (8a885d04-1ceb-11c9-9fe8-08002b104860).
        static const uint8_t ndr_uuid[16] =
        {
            0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11,
            0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60
        };
        // Write DCE/RPC v5.0 Bind_ack (ptype=12), first+last fragment flags (0x03), and little-endian representation (0x10).
        memset(out, 0, 60);
        out[0] = 5; out[1] = 0; out[2] = 12; out[3] = 3;
        out[4] = 0x10;
        // Set total fragment length to 60 bytes and echo the caller's 4-byte call_id.
        lbr_put16le(out + 8, 60);
        memcpy(out + 12, in + 12, 4);
        // Set max transmit/receive frag sizes (5840), assoc_group_id, and secondary endpoint port string length (4).
        lbr_put16le(out + 16, 5840);
        lbr_put16le(out + 18, 5840);
        lbr_put32le(out + 20, 0x0000534du);
        lbr_put16le(out + 24, 4);
        // Advertise secondary port "135\0" and 1 context result entry (acceptance = 0 in zeroed bytes 36..39).
        memcpy(out + 26, "135", 4);
        out[32] = 1;
        // Copy the accepted NDR transfer syntax UUID and version 2.0.
        memcpy(out + 40, ndr_uuid, 16);
        lbr_put32le(out + 56, 2u);
        return 60;
    }

    // Reject non-Bind RPC packets with a Bind_nak and close the connection.
    if (out_cap >= 24)
    {
        // Write DCE/RPC v5.0 Bind_nak (ptype=13), first+last fragment flags (0x03), and little-endian representation (0x10).
        memset(out, 0, 24);
        out[0] = 5; out[1] = 0; out[2] = 13; out[3] = 3;
        out[4] = 0x10;
        // Set 24-byte fragment length and echo the caller's call_id (or a fallback ID if the header was truncated).
        lbr_put16le(out + 8, 24);
        if (in_len >= 16) memcpy(out + 12, in + 12, 4);
        else lbr_put32le(out + 12, 0x00000776u);
        // Set reject reason 4 (local_limit_exceeded), advertise RPC v5.0 support, and close the flow.
        lbr_put16le(out + 16, 4);
        out[18] = 1; out[19] = 5; out[20] = 0;
        *close_after = true;
        return 24;
    }
    return 0;
}
