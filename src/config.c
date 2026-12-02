#include "lbr.h"
#include <stdio.h>
#include <string.h>

// INPUT: wouldn't this make sense to move to lbr.h? its not a unique element? 
static int hex(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool mac_address(const char *text, uint8_t mac[6])
{
    if (strlen(text) != 17) return false;

    for (size_t i = 0; i < 6; ++i) {
        
        int high = hex(text[i * 3]), low = hex(text[i * 3 + 1]);
        if (high < 0 || low < 0 || (i < 5 && text[i * 3 + 2] != ':')) return false;

        mac[i] = (uint8_t)((high << 4) | low);
    }

    // Synthetic identities use locally administered unicast MACs.
    return (mac[0] & 3u) == 2u;
}

static bool interface_name(const char *name, char output[IFNAMSIZ])
{
    size_t n = strlen(name);
    if (n == 0 || n >= IFNAMSIZ || strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return false;

    for (size_t i = 0; i < n; ++i) 
    {
        char c = name[i];
        if (!((c >= 'a' && c <= 'z') || 
              (c >= 'A' && c <= 'Z') ||  
              (c >= '0' && c <= '9') || 
               c == '-' || 
               c == '_' ||
               c == '.')) return false;
    }

    memcpy(output, name, n + 1);
    return true;
}

bool lbr_parse(int argc, char **argv, struct lbr_config *config, char *error, size_t error_size)
{
    struct lbr_config candidate = {0};
    unsigned seen = 0;
    
    const char *reason = "invalid option or missing value";
    
    // Parse each option and value as a pair.
    for (int i = 1; i < argc; i += 2) 
    {
        if (i + 1 >= argc) goto invalid;

        const char *key = argv[i], *value = argv[i + 1];
        unsigned bit;
        
        if (strcmp(key, "--interface") == 0) 
        {
            bit = 1;
            if (!interface_name(value, candidate.interface)) goto invalid;
        } 
        else if (strcmp(key, "--control-interface") == 0) 
        {
            bit = 2;
            if (!interface_name(value, candidate.control_interface)) goto invalid;
        } 
        else if (strcmp(key, "--cidr") == 0) 
        {
            bit = 4;
            char address[INET_ADDRSTRLEN];
            const char *slash = strchr(value, '/');
            if (!slash || slash == value || (size_t)(slash - value) >= sizeof address) goto invalid;
            
            size_t length = (size_t)(slash - value);
            memcpy(address, value, length);
            address[length] = '\0';
            unsigned prefix = 0;

            size_t digits = strlen(slash + 1);
            if (digits == 0 || digits > 2 || (digits > 1 && slash[1] == '0')) goto invalid;
            
            // Accept only decimal CIDR prefix digits.
            for (size_t j = 1; slash[j]; ++j) 
            {
                if (slash[j] < '0' || slash[j] > '9') goto invalid;
                prefix = prefix * 10u + (unsigned)(slash[j] - '0');
            }

            if (prefix < 1 || prefix > 30 || !lbr_parse_ipv4(address, &candidate.network)) goto invalid;
            
            // Reject a subnet address with host bits set.
            candidate.prefix = prefix;
            if ((candidate.network & (UINT32_MAX >> prefix)) != 0) goto invalid;

        } 
        else if (strcmp(key, "--ip") == 0) 
        {
            bit = 8;
            if (!lbr_parse_ipv4(value, &candidate.ip)) goto invalid;
        } 
        else if (strcmp(key, "--mac") == 0) 
        {
            bit = 16;
            if (!mac_address(value, candidate.mac)) goto invalid;
        } 
        else if (strcmp(key, "--exclude") == 0) 
        {
            if (candidate.exclusion_count == LBR_EXCLUSIONS_MAX) 
            {
                reason = "too many excluded addresses (maximum 64)";
                goto invalid;
            }

            if (!lbr_parse_ipv4(value, &candidate.exclusions[candidate.exclusion_count])) goto invalid;

            ++candidate.exclusion_count;
            continue;
        } else 
        {
            goto invalid;
        }

        if (seen & bit) 
        {
            reason = "duplicate option";
            goto invalid;
        }

        seen |= bit;
    }

    reason = "all five identity/binding options and at least one exclusion are required";
    if (seen != 31 || candidate.exclusion_count == 0) goto invalid;

    reason = "exercise and control interfaces must differ";
    if (strcmp(candidate.interface, candidate.control_interface) == 0) goto invalid;

    uint32_t host_mask = UINT32_MAX >> candidate.prefix;
    reason = "decoy must be a unicast host inside the configured subnet";
    if ((candidate.ip & ~host_mask) != candidate.network ||
        (candidate.ip & host_mask) == 0 || 
        (candidate.ip & host_mask) == host_mask ||
        (candidate.ip >> 24) == 0 || 
        (candidate.ip >> 24) == 127 ||
        (candidate.ip >> 24) >= 224) goto invalid;
    
    reason = "decoy address is reserved";
    for (size_t i = 0; i < candidate.exclusion_count; ++i)
        if (candidate.ip == candidate.exclusions[i]) goto invalid;
        
    *config = candidate;
    return true;

invalid:
    if (error_size) snprintf(error, error_size, "%s", reason);
    return false;
}
