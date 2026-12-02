#include "lbr.h"

#include <string.h>

// Compute the 16-bit ones'-complement Internet checksum.
//<Would this make sense to move to LBR.H>
uint16_t lbr_checksum(const uint8_t *data, size_t length)
{
    uint32_t sum = 0;
    while (length >= 2)
    {
        sum += lbr_get16be(data);
        data += 2;
        length -= 2;
    }

    if (length) sum += (uint16_t)data[0] << 8;

    // Fold 32-bit carry bits back into the 16-bit ones'-complement sum.
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);

    return (uint16_t)~sum;
}

//<Would this make sense to move to LBR.H>
static bool unicast_mac(const uint8_t *mac)
{
    static const uint8_t zero[6] = {0};
    return !(mac[0] & 1u) && memcmp(mac, zero, 6) != 0;
}

//<Would this make sense to move to LBR.H>
static bool unicast_ip(const struct lbr_config *config, uint32_t ip)
{
    uint32_t mask = UINT32_MAX >> config->prefix;
    return (ip >> 24) != 0 && (ip >> 24) != 127 && (ip >> 24) < 224 && ip != config->network && ip != (config->network | mask);
}

// Validate Ethernet MAC addressing and an unfragmented 20-byte IPv4 header for a decoy.
static bool valid_ipv4_frame(const struct lbr_config *config, const uint8_t *input, size_t input_length)
{
    // Require minimum IPv4 frame length, a valid unicast peer MAC, and this decoy's destination MAC.
    if (input_length < 42 ||
        !unicast_mac(input + 6) ||
        memcmp(input + 6, config->mac, 6) == 0 ||
        memcmp(input, config->mac, 6) != 0)
        return false;

    const uint8_t *ip = input + 14;
    size_t ip_length = lbr_get16be(ip + 2);
    
    // shortcut: no IP options or fragment reassembly; revisit for measured OS probes.
    return ip[0] == 0x45 &&
           ip_length >= 28 &&
           ip_length <= input_length - 14 &&
           (lbr_get16be(ip + 6) & 0xbfffu) == 0 &&
           ip[8] != 0 &&
           lbr_checksum(ip, 20) == 0 &&
           lbr_get32be(ip + 16) == config->ip &&
           unicast_ip(config, lbr_get32be(ip + 12)) &&
           lbr_get32be(ip + 12) != config->ip;
}

// Validate an untagged Ethernet frame for one decoy and build an ARP or ICMP reply.
enum lbr_result lbr_packet_info(const struct lbr_config *config, const uint8_t *input, size_t input_length, uint8_t output[LBR_FRAME_MAX], size_t *output_length, struct lbr_event *event)
{
    static const uint8_t broadcast[6] = {255, 255, 255, 255, 255, 255};
    *output_length = 0;
    if (event) memset(event, 0, sizeof *event);
    
    if (input_length < 14 ||
        input_length > LBR_FRAME_MAX ||
        !unicast_mac(input + 6) ||
        memcmp(input + 6, config->mac, 6) == 0)
        return LBR_DROP;

    uint16_t type = lbr_get16be(input + 12);
    
    // Handle IPv4 ARP requests, replies, and address conflicts.
    if (type == 0x0806)
    {
        if (input_length < 42) return LBR_DROP;
        const uint8_t *arp = input + 14;
        uint16_t operation = lbr_get16be(arp + 6);
        uint32_t sender = lbr_get32be(arp + 14), target = lbr_get32be(arp + 24);
        // Require valid Ethernet/IPv4 ARP request or reply fields and matching Ethernet/ARP sender MACs.
        if (lbr_get16be(arp) != 1 ||
            lbr_get16be(arp + 2) != 0x0800 ||
            arp[4] != 6 ||
            arp[5] != 4 ||
            (operation != 1 && operation != 2) ||
            memcmp(arp + 8, input + 6, 6) != 0 ||
            (sender != 0 && !unicast_ip(config, sender)))
            return LBR_DROP;

        // Stop even when a valid conflicting claim is addressed to another MAC.
        if (sender == config->ip)
        {
            if (event)
            {
                event->protocol = LBR_ARP;
                event->source = sender;
            }
            return LBR_CONFLICT;
        }

        // Ignore non-request ARP frames or requests not targeting this decoy.
        if (operation != 1 ||
            target != config->ip ||
            (memcmp(input, broadcast, 6) != 0 && memcmp(input, config->mac, 6) != 0))
            return LBR_DROP;

        if (event)
        {
            event->protocol = LBR_ARP;
            event->source = sender;
        }

        // Yield to real hosts acquiring an address; their announcement will stop this decoy.
        if (sender == 0) return LBR_DROP;
        memset(output, 0, 60);
        memcpy(output, input + 6, 6);
        memcpy(output + 6, config->mac, 6);
        lbr_put16be(output + 12, 0x0806);
        memcpy(output + 14, arp, 8);
        lbr_put16be(output + 20, 2);
        memcpy(output + 22, config->mac, 6);
        lbr_put32be(output + 28, config->ip);
        memcpy(output + 32, arp + 8, 6);
        lbr_put32be(output + 38, sender);
        *output_length = 60;
        return LBR_REPLY;
    }

    // Require a valid unfragmented IPv4 frame addressed to this decoy.
    if (type != 0x0800 || !valid_ipv4_frame(config, input, input_length)) return LBR_DROP;

    const uint8_t *ip = input + 14;
    size_t ip_length = lbr_get16be(ip + 2);

    // Validate TCP and UDP headers and checksums to record activity without replying.
    if (ip[9] == 6 || ip[9] == 17)
    {
        const uint8_t *transport = ip + 20;
        size_t transport_length = ip_length - 20;
        // Reject TCP segments shorter than 20 bytes or with an invalid/truncated data-offset header length.
        if (ip[9] == 6 && (transport_length < 20 ||
            (size_t)(transport[12] >> 4) * 4 < 20 ||
            (size_t)(transport[12] >> 4) * 4 > transport_length)) return LBR_DROP;

        // Reject UDP datagrams shorter than 8 bytes or whose UDP length field disagrees with the IPv4 payload length.
        if (ip[9] == 17 && (transport_length < 8 || lbr_get16be(transport + 4) != transport_length)) return LBR_DROP;

        uint16_t header_csum = lbr_get16be(transport + (ip[9] == 6 ? 16 : 6));
        if (!lbr_transport_checksum_valid(lbr_get32be(ip + 12), config->ip, ip[9], transport, transport_length, header_csum, false))
            return LBR_DROP;

        if (event)
        {
            event->protocol = ip[9] == 6 ? LBR_TCP : LBR_UDP;
            event->source = lbr_get32be(ip + 12);
            event->source_port = lbr_get16be(transport);
            event->destination_port = lbr_get16be(transport + 2);
            if (ip[9] == 6) event->flags = transport[13];
        }
        return LBR_DROP;
    }

    if (ip[9] != 1) return LBR_DROP;

    const uint8_t *icmp = ip + 20;
    size_t icmp_length = ip_length - 20;
    if (icmp[0] != 8 || icmp[1] != 0 || lbr_checksum(icmp, icmp_length) != 0) return LBR_DROP;

    if (event)
    {
        event->protocol = LBR_ICMP;
        event->source = lbr_get32be(ip + 12);
    }

    size_t frame_length = ip_length + 14;
    if (frame_length < 60) frame_length = 60;

    // Build a padded Ethernet and IPv4 ICMP Echo Reply back to the sender.
    memset(output, 0, frame_length);
    memcpy(output, input + 6, 6);
    memcpy(output + 6, config->mac, 6);
    lbr_put16be(output + 12, 0x0800);
    uint8_t *reply_ip = output + 14;
    reply_ip[0] = 0x45;
    lbr_put16be(reply_ip + 2, (uint16_t)ip_length);
    lbr_put16be(reply_ip + 6, (uint16_t)(lbr_get16be(ip + 6) & 0x4000u));
    reply_ip[8] = 64;
    reply_ip[9] = 1;
    lbr_put32be(reply_ip + 12, config->ip);
    memcpy(reply_ip + 16, ip + 12, 4);
    lbr_put16be(reply_ip + 10, lbr_checksum(reply_ip, 20));
    uint8_t *reply_icmp = reply_ip + 20;
    memcpy(reply_icmp, icmp, icmp_length);
    reply_icmp[0] = 0;
    reply_icmp[2] = reply_icmp[3] = 0;
    lbr_put16be(reply_icmp + 2, lbr_checksum(reply_icmp, icmp_length));
    *output_length = frame_length;
    return LBR_REPLY;
}

// Process a frame for one decoy when caller event metadata is not needed.
enum lbr_result lbr_packet(const struct lbr_config *config, const uint8_t *input, size_t input_length, uint8_t output[LBR_FRAME_MAX], size_t *output_length)
{
    return lbr_packet_info(config, input, input_length, output, output_length, NULL);
}

// Match an incoming frame to an active population decoy and generate its response.
enum lbr_result lbr_dispatch_segment_time(struct lbr_population *population, size_t segment_index, const uint8_t *input, size_t input_length, uint64_t now_us, bool csum_partial, uint8_t output[LBR_FRAME_MAX], size_t *output_length, size_t *host, struct lbr_event *event)
{
    *output_length = 0;
    *host = SIZE_MAX;
    memset(event, 0, sizeof *event);
    uint32_t target, sender = 0;
    
    // Drop frames too short for IPv4 headers or exceeding the maximum buffer size.
    if (input_length < 34 || input_length > LBR_FRAME_MAX) return LBR_DROP;

    uint16_t type = lbr_get16be(input + 12);
    // Extract sender and target IPv4 addresses from ARP or IPv4 frames.
    if (type == 0x0806 && input_length >= 42)
    {
        target = lbr_get32be(input + 38);
        sender = lbr_get32be(input + 28);
    }
    else if (type == 0x0800) target = lbr_get32be(input + 30);
    else return LBR_DROP;

    if (population->segment_count && segment_index >= population->segment_count) return LBR_DROP;
    size_t first = population->segment_count ? population->segments[segment_index].first_host : 0;
    size_t last = first + (population->segment_count ? population->segments[segment_index].host_count : population->count);
    for (size_t i = first; i < last; ++i)
    {
        if (population->hosts[i].enabled && population->hosts[i].ip == sender)
        {
            *host = i;
            break;
        }
    }

    if (*host == SIZE_MAX)
    {
        for (size_t i = first; i < last; ++i)
            if (population->hosts[i].enabled && population->hosts[i].ip == target)
            {
                *host = i;
                break;
            }
    }

    if (*host == SIZE_MAX) return LBR_DROP;

    struct lbr_config identity = population->segment_count ? population->segments[segment_index].binding : population->binding;
    identity.ip = population->hosts[*host].ip;
    memcpy(identity.mac, population->hosts[*host].mac, 6);

    // Profiled populations use the OS/service responder for IPv4 while reusing exact ARP conflict/reply validation.
    if (type == 0x0800 && lbr_host_profile(population, *host)->active)
    {
        if (!valid_ipv4_frame(&identity, input, input_length)) return LBR_DROP;
        return lbr_profile_packet(population, *host, input, input_length, now_us, csum_partial, output, output_length, event);
    }

    return lbr_packet_info(&identity, input, input_length, output, output_length, event);
}

enum lbr_result lbr_dispatch_time(struct lbr_population *population, const uint8_t *input, size_t input_length, uint64_t now_us, bool csum_partial, uint8_t output[LBR_FRAME_MAX], size_t *output_length, size_t *host, struct lbr_event *event)
{
    return lbr_dispatch_segment_time(population, 0, input, input_length, now_us, csum_partial, output, output_length, host, event);
}

// Dispatch a frame to a population decoy when timestamps and partial-checksum offloads are unused.
enum lbr_result lbr_dispatch(struct lbr_population *population, const uint8_t *input, size_t input_length, uint8_t output[LBR_FRAME_MAX], size_t *output_length, size_t *host, struct lbr_event *event)
{
    return lbr_dispatch_time(population, input, input_length, 0, false, output, output_length, host, event);
}

// Refill tokens at the given per-second rate and consume one token if available.
bool lbr_allow_rate(struct lbr_limiter *limiter, uint64_t now_ms, unsigned rate)
{
    unsigned step_ms = 1000u / rate;
    // Refill elapsed whole token intervals without overflowing the burst cap or regressing on clock skew.
    if (now_ms >= limiter->updated_ms)
    {
        uint64_t elapsed = now_ms - limiter->updated_ms;
        uint64_t refill = elapsed / step_ms;
        if (refill >= rate || refill >= rate - limiter->tokens) limiter->tokens = rate;
        else limiter->tokens += (unsigned)refill;
        limiter->updated_ms += refill * step_ms;
    }

    if (limiter->tokens == 0) return false;
    --limiter->tokens;
    return true;
}

// Check and consume one reply token using the default packet rate limit.
bool lbr_allow(struct lbr_limiter *limiter, uint64_t now_ms)
{
    return lbr_allow_rate(limiter, now_ms, LBR_RATE);
}
