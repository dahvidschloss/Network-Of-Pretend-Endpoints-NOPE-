#include "lbr.h"

#include <ctype.h>
#include <string.h>

static void pad_nb_name(uint8_t out16[18], const char *name, uint8_t suffix, uint16_t flags)
{
    memset(out16, ' ', 15);
    // Copy up to 15 uppercase ASCII characters into the space-padded NetBIOS label.
    for (size_t i = 0; i < 15 && name[i]; ++i) out16[i] = (uint8_t)toupper((unsigned char)name[i]);
    
    out16[15] = suffix;
    lbr_put16be(out16 + 16, flags);
}

size_t lbr_nbstat_response(const struct lbr_population *population, const struct lbr_host *host, const uint8_t *udp_data, size_t udp_data_len, uint8_t *out, size_t out_cap)
{
    // Drop truncated NBSTAT queries or callers without room for the 157-byte reply.
    if (udp_data_len < 50 || out_cap < 157) return 0;
    // Require a single-question query with a 32-byte first-level encoded NetBIOS name.
    if (lbr_get16be(udp_data + 4) != 1 || lbr_get16be(udp_data + 6) != 0 || udp_data[12] != 0x20 || udp_data[45] != 0) return 0;
    // Accept only NBSTAT (0x0021) queries in the IN (0x0001) class.
    if (lbr_get16be(udp_data + 46) != 0x0021 || lbr_get16be(udp_data + 48) != 0x0001) return 0;

    // Echo the transaction ID and set authoritative response flags (0x8400) with one answer record.
    memset(out, 0, 157);
    memcpy(out, udp_data, 2);
    lbr_put16be(out + 2, 0x8400);
    lbr_put16be(out + 6, 1);
    // Echo the encoded question name and write the NBSTAT RR header, zero TTL, RDLENGTH=101, and 3 name entries.
    memcpy(out + 12, udp_data + 12, 34);
    lbr_put16be(out + 46, 0x0021);
    lbr_put16be(out + 48, 0x0001);
    lbr_put32be(out + 50, 0);
    lbr_put16be(out + 54, 101);
    out[56] = 3;
    // Populate workstation <00>, domain group <00>, file-server <20> names, and the decoy MAC as Unit ID.
    pad_nb_name(out + 57, host->hostname, 0x00, 0x0400);
    pad_nb_name(out + 75, population->netbios_domain, 0x00, 0x8400);
    pad_nb_name(out + 93, host->hostname, 0x20, 0x0400);
    memcpy(out + 111, host->mac, 6);
    return 157;
}

size_t lbr_netbios_session_response(const struct lbr_population *population, const struct lbr_host *host, struct lbr_flow *flow, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap, bool *close_after)
{
        // Answer RFC 1002 NetBIOS Session Request (0x81) packets with a Positive Session Response (0x82).
        if (in_len >= 4 && in[0] == 0x81)
        {
            out[0] = 0x82; out[1] = 0; out[2] = 0; out[3] = 0;
            return 4;
        }
        
        // Forward NetBIOS Session Message (0x00) payloads to the SMB handler, or reject with Negative Session Response (0x83).
        if (in_len >= 8 && in[0] == 0x00)
        {
            size_t smb_len = lbr_smb_response(population, host, flow, in, in_len, out, out_cap, close_after);
            if (smb_len > 0) return smb_len;
            out[0] = 0x83; out[1] = 0; out[2] = 0; out[3] = 1; out[4] = 0x8f;
            *close_after = true;
            return 5;
        }

        *close_after = true;
        return 0;
}
