#include "lbr.h"

#include <openssl/rand.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

// Encode an ASCII string as an NTLMSSP UTF-16LE attribute-value pair.
static size_t append_utf16le_av(uint8_t *dst, size_t cap, uint16_t av_id, const char *ascii)
{
    size_t len = strlen(ascii);
    if (4 + len * 2 > cap) return 0;
    
    lbr_put16le(dst, av_id);
    lbr_put16le(dst + 2, (uint16_t)(len * 2));
    
    for (size_t i = 0; i < len; ++i)
    {
        dst[4 + i * 2] = (uint8_t)ascii[i];
        dst[4 + i * 2 + 1] = 0;
    }

    return 4 + len * 2;
}

//would have though oh simple....its not
static uint64_t windows_filetime_now(void)
{
    struct timespec ts = {0};
    clock_gettime(CLOCK_REALTIME, &ts);
    return ((uint64_t)ts.tv_sec + UINT64_C(11644473600)) * UINT64_C(10000000) + (uint64_t)(ts.tv_nsec / 100);
}

static size_t der_length_size(size_t length)
{
    if (length < 128) return 1;
    if (length < 256) return 2;
    return 3;
}

static uint8_t *write_der_length(uint8_t *dst, size_t length)
{
    if (length < 128) *dst++ = (uint8_t)length;
    else if (length < 256) { *dst++ = 0x81; *dst++ = (uint8_t)length; }
    else { *dst++ = 0x82; *dst++ = (uint8_t)(length >> 8); *dst++ = (uint8_t)length; }
    return dst;
}

// Wrap a raw NTLMSSP Type 2 challenge in a GSS-API/SPNEGO NegTokenResp ([1]) ASN.1 envelope.
static size_t wrap_spnego_challenge(uint8_t *dst, size_t cap, uint8_t *challenge, size_t challenge_len)
{
    // DER-encoded supportedMech [1] OID 1.3.6.1.4.1.311.2.2.10 (NTLMSSP).
    static const uint8_t ntlm_mech[] = {0xa1, 0x0c, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a};
    
    // Compute nested DER lengths from the inner challenge OCTET STRING outward to the NegTokenResp header.
    size_t octet_len = 1 + der_length_size(challenge_len) + challenge_len;
    size_t token_len = 1 + der_length_size(octet_len) + octet_len;
    size_t sequence_body_len = 5 + sizeof ntlm_mech + token_len;
    size_t sequence_len = 1 + der_length_size(sequence_body_len) + sequence_body_len;
    size_t total_len = 1 + der_length_size(sequence_len) + sequence_len;
    size_t prefix_len = total_len - challenge_len;
    
    // Reject oversized challenges or caller buffers too small for the SPNEGO wrapper.
    if (challenge_len > 65535 || total_len > cap || prefix_len > 40) return 0;

    // Shift the raw NTLM bytes forward in place and write the SPNEGO accept-incomplete NegTokenResp prefix.
    memmove(dst + prefix_len, challenge, challenge_len);
    uint8_t *cursor = dst;
    *cursor++ = 0xa1;
    cursor = write_der_length(cursor, sequence_len);
    *cursor++ = 0x30;
    cursor = write_der_length(cursor, sequence_body_len);
    *cursor++ = 0xa0; *cursor++ = 3; *cursor++ = 0x0a; *cursor++ = 1; *cursor++ = 1;
    memcpy(cursor, ntlm_mech, sizeof ntlm_mech);
    cursor += sizeof ntlm_mech;
    *cursor++ = 0xa2;
    cursor = write_der_length(cursor, octet_len);
    *cursor++ = 0x04;
    cursor = write_der_length(cursor, challenge_len);
    return cursor == dst + prefix_len ? total_len : 0;
}

size_t lbr_ntlm_challenge(const struct lbr_population *population, const struct lbr_host *host, uint8_t *ch, size_t cap)
{
    // Measure the NetBIOS domain and build the "<hostname>.<dns_domain>" FQDN string.
    size_t dom_len = strlen(population->netbios_domain);
    char fqdn[280];
    int fqdn_len = snprintf(fqdn, sizeof fqdn, "%s.%s", host->hostname, population->dns_domain);
    
    if (fqdn_len <= 0 || (size_t)fqdn_len >= sizeof fqdn) return 0;
    
    size_t need = 56 + dom_len * 2 + 32 + 2 * (dom_len + strlen(host->hostname) + strlen(population->dns_domain) + (size_t)fqdn_len);
    if (need > cap || need > 1100) return 0;

    // Build the 56-byte NTLMSSP Type 2 header with flags, host-derived challenge, and the profile's Windows version.
    memset(ch, 0, 56);
    memcpy(ch, "NTLMSSP\0", 8);
    lbr_put32le(ch + 8, 2u);
    size_t tname_bytes = dom_len * 2;
    lbr_put16le(ch + 12, (uint16_t)tname_bytes);
    lbr_put16le(ch + 14, (uint16_t)tname_bytes);
    lbr_put32le(ch + 16, 56u);
    lbr_put32le(ch + 20, 0xe28a8215u);
    lbr_put32be(ch + 24, host->ip);
    memcpy(ch + 28, host->mac, 4);
    const struct lbr_profile *profile = &population->profiles[host->profile_index];
    ch[48] = profile->ntlm_major; ch[49] = profile->ntlm_minor;
    lbr_put16le(ch + 50, profile->ntlm_build);
    ch[55] = 15;

    // Write the uppercase NetBIOS domain as the UTF-16LE TargetName payload.
    uint8_t *cursor = ch + 56;
    for (size_t i = 0; i < dom_len; ++i) 
    { 
        cursor[i * 2] = (uint8_t)population->netbios_domain[i]; 
        cursor[i * 2 + 1] = 0; 
    }

    // Advance past TargetName to begin the TargetInfo AvPair list and track remaining buffer capacity.
    cursor += tname_bytes;
    uint8_t *ti_start = cursor;
    size_t rem = cap - (size_t)(cursor - ch);
    size_t step;

    // Append NetBIOS/DNS domain and host AvPairs, a FILETIME timestamp (MsvAvTimestamp=7), EOL (0), and patch TargetInfo offsets.
    step = append_utf16le_av(cursor, rem, 2, population->netbios_domain); cursor += step; rem -= step;
    step = append_utf16le_av(cursor, rem, 1, host->hostname); cursor += step; rem -= step;
    step = append_utf16le_av(cursor, rem, 4, population->dns_domain); cursor += step; rem -= step;
    step = append_utf16le_av(cursor, rem, 3, fqdn); cursor += step; rem -= step;
    lbr_put16le(cursor, 7);
    lbr_put16le(cursor + 2, 8);
    lbr_put64le(cursor + 4, windows_filetime_now());
    cursor += 12;
    lbr_put16le(cursor, 0);
    lbr_put16le(cursor + 2, 0);
    cursor += 4;
    uint16_t ti_len = (uint16_t)(cursor - ti_start);
    lbr_put16le(ch + 40, ti_len);
    lbr_put16le(ch + 42, ti_len);
    lbr_put32le(ch + 44, (uint32_t)(ti_start - ch));
    return (size_t)(cursor - ch);
}

static size_t build_smb2_header(uint8_t *hdr, uint16_t command, uint32_t status, uint64_t message_id, uint64_t session_id)
{
    memset(hdr, 0, 64);
    hdr[0] = 0xfe; hdr[1] = 'S'; hdr[2] = 'M'; hdr[3] = 'B';
    lbr_put16le(hdr + 4, 64);
    lbr_put32le(hdr + 8, status);
    lbr_put16le(hdr + 12, command);
    lbr_put16le(hdr + 14, 1);

    // Set SMB2_FLAGS_SERVER_TO_REDIR (0x1) to mark the header as a server response.
    lbr_put32le(hdr + 16, 0x00000001u);
    lbr_put64le(hdr + 24, message_id);
    lbr_put64le(hdr + 40, session_id);
    return 64;
}

// Verify that an SMB 3.1.1 Negotiate request includes a valid SHA-512 (0x0001) preauth integrity context.
static bool smb311_has_sha512(const uint8_t *req, size_t req_len, size_t dialect_end)
{
    uint32_t offset = lbr_get32le(req + 64 + 28);
    uint16_t count = lbr_get16le(req + 64 + 32);
    if (!count || count > 16 || offset < dialect_end || (offset & 7u) || offset > req_len) return false;
    
    bool found = false;
    uint8_t encryption_data[6];
    bool have_encryption_data = false;
    
    // Walk each 8-byte-aligned SMB 3.1.1 negotiate context in the request.
    for (uint16_t i = 0; i < count; ++i)
    {
        if (req_len - offset < 8) return false;
        uint16_t type = lbr_get16le(req + offset);
        uint16_t size = lbr_get16le(req + offset + 2);
        if ((size_t)size > req_len - offset - 8u) return false;

        // Cache a preceding 6-byte SMB2_ENCRYPTION_CAPABILITIES context (type 2) to detect Nmap 7.95's bug.
        if (type == 2 && size == 6)
        {
            memcpy(encryption_data, req + offset + 8, sizeof encryption_data);
            have_encryption_data = true;
        }
        // Validate the single SMB2_PREAUTH_INTEGRITY_CAPABILITIES context (type 1).
        if (type == 1)
        {
            if (found || size < 6) return false;
            const uint8_t *data = req + offset + 8;
            size_t preauth_size = size;
            uint16_t algorithms = lbr_get16le(data);
            uint16_t salt = lbr_get16le(data + 2);
            
            // Nmap 7.95 duplicates the preceding encryption data before its preauth fields.
            if (4u + (size_t)algorithms * 2u + salt != preauth_size && have_encryption_data && size >= 12 && memcmp(data, encryption_data, sizeof encryption_data) == 0)
            {
                data += sizeof encryption_data;
                preauth_size -= sizeof encryption_data;
                algorithms = lbr_get16le(data);
                salt = lbr_get16le(data + 2);
            }

            // Require at least one hash algorithm and an exact match between declared field sizes and context length.
            if (!algorithms || 4u + (size_t)algorithms * 2u + salt != preauth_size) return false;

            // Check whether SHA-512 (0x0001) is offered in the HashAlgorithms list.
            for (uint16_t j = 0; j < algorithms; ++j)
                if (lbr_get16le(data + 4u + (size_t)j * 2u) == 1) found = true;
            if (!found) return false;
        }
        offset += 8u + size;
        // Advance to the next 8-byte boundary between trailing negotiate contexts.
        if (i + 1 < count) offset = (offset + 7u) & ~7u;
        if (offset > req_len) return false;
    }
    return found;
}

static void smb311_hash(struct lbr_flow *flow, const uint8_t *message, size_t length)
{
    uint8_t transcript[64 + LBR_TCP_REQUEST_MAX];
    memcpy(transcript, flow->smb_preauth, 64);
    memcpy(transcript + 64, message, length);
    SHA512(transcript, 64 + length, flow->smb_preauth);
}

size_t lbr_smb_response(const struct lbr_population *population, const struct lbr_host *host, struct lbr_flow *flow, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap, bool *close_after)
{
    *close_after = false;
    if (in_len < 8 || in[0] != 0x00 || out_cap < 512)
    {
        *close_after = true;
        return 0;
    }

    // Multi-protocol SMB1 Negotiate offering SMB 2 upgrades cleanly to SMB2 0x02ff; pure SMB1 closes like Windows 11.
    if (in[4] == 0xff && in[5] == 'S' && in[6] == 'M' && in[7] == 'B')
    {
        // Close if the SMB1 frame is truncated or is not an SMB_COM_NEGOTIATE (0x72) command.
        if (in_len < 40 || in[8] != 0x72) 
        { 
            *close_after = true; 
            return 0; 
        }

        bool offers_smb2 = false;
    
        // Scan the SMB1 dialect strings for an "SMB 2." multi-protocol upgrade offer.
        for (size_t i = 39; i + 6 <= in_len; ++i)
        {
            if (memcmp(in + i, "SMB 2.", 6) == 0) { offers_smb2 = true; break; }
        }
        
        if (!offers_smb2) 
        { 
            *close_after = true; 
            return 0; 
        }

        // Build an SMB2 0x02ff wildcard Negotiate response to upgrade the client from SMB1.
        uint8_t *pkt = out + 4;
        build_smb2_header(pkt, 0, 0, 0, 0);
        uint8_t *body = pkt + 64;
        memset(body, 0, 65);
        lbr_put16le(body, 65);
        lbr_put16le(body + 2, 1);
        lbr_put16le(body + 4, 0x02ff);
        memcpy(body + 8, host->mac, 6);
        lbr_put32le(body + 14, host->ip);
        lbr_put32le(body + 24, 0);
        lbr_put32le(body + 28, 0x00800000u);
        lbr_put32le(body + 32, 0x00800000u);
        lbr_put32le(body + 36, 0x00800000u);
        uint64_t ft = windows_filetime_now();
        lbr_put64le(body + 40, ft);
        lbr_put64le(body + 48, ft - UINT64_C(36000000000));
        lbr_put16le(body + 56, 128);
        lbr_put16le(body + 58, 0);
        size_t total_smb = 64 + 64;
        out[0] = 0;
        out[1] = 0;
        lbr_put16be(out + 2, (uint16_t)total_smb);
        return 4 + total_smb;
    }

    // Close the connection when the payload is not a valid SMB2 request header.
    if (in_len < 68 || in[4] != 0xfe || in[5] != 'S' || in[6] != 'M' || in[7] != 'B')
    {
        *close_after = true;
        return 0;
    }

    // Skip the 4-byte NetBIOS session length header and extract SMB2 command, message ID, and session ID.
    const uint8_t *req = in + 4;
    size_t req_len = in_len - 4;
    uint16_t cmd = lbr_get16le(req + 12);
    uint64_t msg_id = lbr_get64le(req + 24);
    uint64_t sess_id = lbr_get64le(req + 40);
    uint8_t *pkt = out + 4;
    
    // Handle SMB2 Negotiate requests by selecting the highest supported dialect.
    if (cmd == 0x0000)
    {
        if (req_len < 64 + 36) 
        { 
            *close_after = true; 
            return 0; 
        }
        
        uint16_t dcount = lbr_get16le(req + 64 + 2);
        if (!dcount || (size_t)dcount > (req_len - 100u) / 2u) { *close_after = true; return 0; }
        uint16_t chosen = 0;

        // Select only a dialect present in the request and implemented by this profile.
        for (uint16_t i = 0; i < dcount && 64u + 36u + (size_t)i * 2u + 2u <= req_len; ++i)
        {
            uint16_t d = lbr_get16le(req + 64 + 36 + i * 2);
            if ((d == 0x0202 || d == 0x0210 || d == 0x0300 || d == 0x0302 || d == 0x0311) && d > chosen) chosen = d;
        }
        
        // Close the connection when none of the client's offered SMB2/3 dialects are supported.
        if (!chosen) 
        { 
            *close_after = true; 
            return 0; 
        }
        
        // Reject SMB 3.1.1 negotiation when the required SHA-512 preauthentication context is missing or malformed.
        if (chosen == 0x0311 && !smb311_has_sha512(req, req_len, 100u + (size_t)dcount * 2u)) 
        { 
            *close_after = true; 
            return 0; 
        }
        
        // Populate the SMB2 Negotiate response with signing mode, host GUID, capabilities, and timestamps.
        build_smb2_header(pkt, 0, 0, msg_id, 0);
        uint8_t *body = pkt + 64;
        memset(body, 0, 64);
        lbr_put16le(body, 65);
        lbr_put16le(body + 2, 1);
        lbr_put16le(body + 4, chosen);
        if (chosen == 0x0311) lbr_put16le(body + 6, 1);
        memcpy(body + 8, host->mac, 6);
        lbr_put32le(body + 14, host->ip);
        lbr_put32le(body + 24, 0);
        lbr_put32le(body + 28, 0x00800000u);
        lbr_put32le(body + 32, 0x00800000u);
        lbr_put32le(body + 36, 0x00800000u);
        uint64_t ft = windows_filetime_now();
        lbr_put64le(body + 40, ft);
        lbr_put64le(body + 48, ft - UINT64_C(36000000000));
        
        // SecurityBufferLength=0 instructs MS-SMB2 clients to send raw NTLMSSP in SESSION_SETUP.
        lbr_put16le(body + 56, 128);
        lbr_put16le(body + 58, 0);
        size_t total_smb = 64 + 64;
        
        // Append an SMB 3.1.1 SHA-512 preauth context with a random 32-byte salt and seed the per-flow transcript hash.
        if (chosen == 0x0311)
        {
            uint8_t *context = pkt + total_smb;
            memset(context, 0, 46);
            lbr_put16le(context, 1);
            lbr_put16le(context + 2, 38);
            lbr_put16le(context + 8, 1);
            lbr_put16le(context + 10, 32);
            lbr_put16le(context + 12, 1);
            if (RAND_bytes(context + 14, 32) != 1) { *close_after = true; return 0; }
            lbr_put32le(body + 60, (uint32_t)total_smb);
            total_smb += 46;
            memset(flow->smb_preauth, 0, sizeof flow->smb_preauth);
            flow->smb_311 = true;
            smb311_hash(flow, req, req_len);
            smb311_hash(flow, pkt, total_smb);
        }
        else flow->smb_311 = false;

        out[0] = 0; out[1] = 0;
        lbr_put16be(out + 2, (uint16_t)total_smb);
        return 4 + total_smb;
    }
    
    // Handle SMB2 Session Setup requests with an NTLMSSP challenge or logon failure.
    if (cmd == 0x0001)
    {
        if (flow->smb_311) smb311_hash(flow, req, req_len);
        const uint8_t *ntlm = NULL;
        // Locate the embedded NTLMSSP token inside the SMB2 SESSION_SETUP security buffer.
        for (size_t i = 64; i + 12 <= req_len; ++i)
        {
            if (memcmp(req + i, "NTLMSSP\0", 8) == 0) 
            { 
                ntlm = req + i; 
                break; 
            }
        }

        // Answer an NTLMSSP Negotiate message with a Type 2 Challenge advertising host and domain names.
        if (ntlm && lbr_get32le(ntlm + 8) == 1u)
        {
            uint64_t assigned_sid = sess_id ? sess_id : (UINT64_C(0x0000040000000000) | host->ip);
            build_smb2_header(pkt, 1, 0xc0000016u, msg_id, assigned_sid);
            uint8_t *body = pkt + 64;
            lbr_put16le(body, 9);
            lbr_put16le(body + 2, 0);
            lbr_put16le(body + 4, 72);

            uint8_t *ch = pkt + 72 + 40;
            size_t challenge_len = lbr_ntlm_challenge(population, host, ch, out_cap - (size_t)(ch - out));
            if (!challenge_len) 
            { 
                *close_after = true; 
                return 0; 
            }

            size_t wrapped_len = wrap_spnego_challenge(pkt + 72, out_cap - (size_t)(pkt + 72 - out), ch, challenge_len);
            if (!wrapped_len) 
            { 
                *close_after = true; 
                return 0; 
            }

            lbr_put16le(body + 6, (uint16_t)wrapped_len);
            size_t total_smb = 72 + wrapped_len;
            if (flow->smb_311) smb311_hash(flow, pkt, total_smb);
            
            out[0] = 0; out[1] = 0;
            lbr_put16be(out + 2, (uint16_t)total_smb);
            return 4 + total_smb;
        }

        // Never claim authentication succeeded on a decoy; return STATUS_LOGON_FAILURE.
        build_smb2_header(pkt, 1, 0xc000006du, msg_id, sess_id);
        memset(pkt + 64, 0, 9);
        lbr_put16le(pkt + 64, 9);
        if (flow->smb_311) smb311_hash(flow, pkt, 73);
        
        out[0] = 0; out[1] = 0;
        lbr_put16be(out + 2, 73);
        return 4 + 73;
    }

    // Reply to SMB2 Echo requests to keep idle scanner sessions alive.
    if (cmd == 0x000d)
    {
        build_smb2_header(pkt, 0x000d, 0, msg_id, sess_id);
        lbr_put16le(pkt + 64, 4);
        lbr_put16le(pkt + 66, 0);
        out[0] = 0; out[1] = 0;
        lbr_put16be(out + 2, 68);
        return 4 + 68;
    }

    build_smb2_header(pkt, cmd, 0xc0000022u, msg_id, sess_id);
    memset(pkt + 64, 0, 9);
    lbr_put16le(pkt + 64, 9);
    out[0] = 0; out[1] = 0;
    lbr_put16be(out + 2, 73);
    return 4 + 73;
}

