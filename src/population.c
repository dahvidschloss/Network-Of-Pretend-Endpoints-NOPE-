#include "lbr.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <fcntl.h>
#include <jansson.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

static bool keys(json_t *object, const char *const *allowed)
{
    if (!json_is_object(object)) return false;

    const char *key;
    json_t *value;
    json_object_foreach(object, key, value)
    {
        (void)value;
        size_t i = 0;
        while (allowed[i] && strcmp(key, allowed[i]) != 0) ++i;

        if (!allowed[i]) return false;
    }
    return true;
}

static const char *string(json_t *object, const char *key, size_t maximum)
{
    json_t *value = json_object_get(object, key);
    if (!json_is_string(value) || json_string_length(value) == 0 || json_string_length(value) > maximum) return NULL;

    return json_string_value(value);
}

static bool number(json_t *object, const char *key, unsigned minimum, unsigned maximum, unsigned *output)
{
    json_t *value = json_object_get(object, key);
    if (!json_is_integer(value)) return false;

    json_int_t n = json_integer_value(value);
    if (n < minimum || n > maximum) return false;

    *output = (unsigned)n;
    return true;
}

static bool token(const char *value)
{
    if (!value) return false;

    // Permit only simple identifier characters.
    for (const char *p = value; *p; ++p)
        if (!((*p >= 'a' && *p <= 'z') || 
              (*p >= 'A' && *p <= 'Z') || 
              (*p >= '0' && *p <= '9') || 
              *p == '-' || *p == '_')) return false;

    return true;
}

static bool valid_hostname_label(const char *value)
{
    if (!value) return false;
    size_t len = strlen(value);
    if (len == 0 || len > 15 || value[0] == '-' || value[len - 1] == '-') return false;
    
    // Enforce the short host label character set.
    for (size_t i = 0; i < len; ++i)
    {
        char c = value[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-')) return false;
    }
    return true;
}

static bool domain(const char *value)
{
    if (!value) return false;

    size_t label = 0;
    char previous = '.';
    for (const char *p = value; *p; ++p)
    {
        if (*p == '.')
        {
            if (label == 0 || previous == '-') return false;

            label = 0;
        }
        else
        {
            if (!((*p >= 'a' && *p <= 'z') ||
                  (*p >= 'A' && *p <= 'Z') ||
                  (*p >= '0' && *p <= '9') ||
                  *p == '-'))
                  return false;

            if ((label == 0 && *p == '-') || ++label > 63) return false;
        }
        previous = *p;
    }
    return label > 0 && previous != '-';
}

static uint64_t hash_text(uint64_t hash, const char *value)
{
    // Include the terminator so joined fields hash unambiguously.
    do
    {
        hash = (hash ^ (uint8_t)*value) * UINT64_C(1099511628211);
    } while (*value++);

    return hash;
}

static void derive_default_netbios(const char *dns_domain, char out[16])
{
    size_t i = 0;
    while (dns_domain[i] && dns_domain[i] != '.' && i < 15)
    {
        out[i] = (char)toupper((unsigned char)dns_domain[i]);
        ++i;
    }
    out[i] = '\0';
}

static void make_service_tag(uint64_t hash, char tag[8])
{
    static const char alphabet[] = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    uint64_t v = hash ^ (hash >> 33);
    for (size_t i = 0; i < 7; ++i)
    {
        tag[i] = alphabet[v % 34u];
        v = (v / 34u) ^ (hash >> (i * 7));
    }
    tag[7] = '\0';
}

static bool expand_hostname(const char *tmpl, const char *role, uint64_t hash, size_t index_1based, char out[16])
{
    char tag[8];
    make_service_tag(hash, tag);
    size_t pos = 0;
    // Expand supported placeholders into a short hostname.
    for (const char *p = tmpl; *p;)
    {
        if (*p == '{')
        {
            const char *end = strchr(p, '}');
            if (!end) return false;
            size_t tlen = (size_t)(end - p - 1);
            char piece[16] = {0};
            if (tlen == 11 && memcmp(p + 1, "service_tag", 11) == 0)
            {
                strcpy(piece, tag);
            }
            else if (tlen == 4 && memcmp(p + 1, "role", 4) == 0)
            {
                snprintf(piece, sizeof piece, "%s", role);
            }
            else if (tlen == 5 && memcmp(p + 1, "index", 5) == 0)
            {
                snprintf(piece, sizeof piece, "%zu", index_1based);
            }
            else if (tlen == 8 && memcmp(p + 1, "index:0", 7) == 0 && p[8] >= '1' && p[8] <= '4' && p[9] == '}')
            {
                int width = p[8] - '0';
                snprintf(piece, sizeof piece, "%0*zu", width, index_1based);
            }
            else
            {
                return false;
            }

            size_t plen = strlen(piece);
            if (pos + plen > 15) return false;
            memcpy(out + pos, piece, plen);
            pos += plen;
            p = end + 1;
        }
        else
        {
            if (pos + 1 > 15) return false;
            out[pos++] = *p++;
        }
    }
    out[pos] = '\0';
    return valid_hostname_label(out);
}

static uint64_t gcd_u64(uint64_t a, uint64_t b) { while (b) { uint64_t r = a % b; a = b; b = r; } return a; }

static bool config_path(const char *config, const char *name, char *out, size_t cap)
{
    const char *slash = strrchr(config, '/');
    int n = name[0] == '/' ? snprintf(out, cap, "%s", name) :
            slash ? snprintf(out, cap, "%.*s/%s", (int)(slash - config), config, name) :
                    snprintf(out, cap, "%s", name);
    return n >= 0 && (size_t)n < cap;
}

// Parse one segment using the same population and profile validation for every binding.
static bool load_segment(const char *path, json_t *root, struct lbr_population *population, char *error, size_t error_size)
{
    const char *reason = "invalid segment";
    struct lbr_population *candidate = NULL;
    bool ok = false;
    candidate = calloc(1, sizeof *candidate);
    if (!candidate) { reason = "out of memory"; goto done; }
    candidate->log_max_bytes = 1048576;
    candidate->log_max_files = 3;
    candidate->events_per_second = 5;
    candidate->status_seconds = 5;

    const char *const root_keys[] = {"schema_version", "instance_id", "dns_domain", "netbios_domain", "management_interface", "segment", "logging", NULL};
    const char *const segment_keys[] = {"id", "type", "interface", "vlan_id", "cidr", "address_pool", "seed", "host_dist", "excluded_addresses", "total_population", "host_profiles", "host_overrides", NULL};
    const char *const group_keys[] = {"id", "os_profile", "count", "percent", "naming", "ip", "port_overrides", NULL};
    const char *const naming_keys[] = {"style", "prefix", "value", NULL};
    const char *const override_keys[] = {"index", "ip", "mac", "hostname", NULL};
    const char *const port_keys[] = {"transport", "port", "state", "handler", NULL};
    const char *const logging_keys[] = {"file", "max_bytes", "max_files", "events_per_second", "status_interval_seconds", NULL};
    json_t *segment = json_object_get(root, "segment"), *logging = json_object_get(root, "logging");
    json_t *groups = json_object_get(segment, "host_profiles"), *excluded = json_object_get(segment, "excluded_addresses");
    json_t *overrides = json_object_get(segment, "host_overrides");
    unsigned version, count;
    reason = "unknown config field or invalid object";
    if (!keys(root, root_keys) || !keys(segment, segment_keys) || (logging && !keys(logging, logging_keys))) goto done;
    reason = "schema_version must be 3; total_population must be 1..1024";
    if (!number(root, "schema_version", 3, 3, &version) || !number(segment, "total_population", 1, LBR_HOSTS_MAX, &count)) goto done;
    const char *instance = string(root, "instance_id", 32), *segment_id = string(segment, "id", 32);
    const char *suffix = string(root, "dns_domain", 253), *seed = string(segment, "seed", 64);
    const char *type = string(segment, "type", 32), *interface = string(segment, "interface", IFNAMSIZ - 1);
    const char *management = string(root, "management_interface", IFNAMSIZ - 1), *cidr = string(segment, "cidr", 18);
    const char *pool = string(segment, "address_pool", 31), *distribution = string(segment, "host_dist", 4);
    reason = "invalid identity, domain, interface, seed, segment label or host_dist";
    if (!token(instance) || !token(segment_id) || !token(type) || !token(seed) || !domain(suffix) ||
        !interface || !management || !cidr || !pool || !distribution ||
        (strcmp(distribution, "seed") != 0 && strcmp(distribution, "seq") != 0)) goto done;
    strcpy(candidate->instance, instance);
    strcpy(candidate->segment, segment_id);
    strcpy(candidate->segment_type, type); // Informational label only.
    candidate->has_vlan_id = json_object_get(segment, "vlan_id") != NULL;
    reason = "vlan_id must be 1..4094";
    if (candidate->has_vlan_id && !number(segment, "vlan_id", 1, 4094, &candidate->vlan_id)) goto done;
    strcpy(candidate->dns_domain, suffix);
    if (json_object_get(root, "netbios_domain"))
    {
        const char *nb = string(root, "netbios_domain", 15);
        reason = "invalid netbios_domain (1..15 characters)";
        if (!valid_hostname_label(nb)) goto done;
        for (size_t i = 0; nb[i]; ++i) candidate->netbios_domain[i] = (char)toupper((unsigned char)nb[i]);
    }
    else derive_default_netbios(suffix, candidate->netbios_domain);
    candidate->count = count;

    reason = "host_profiles must contain 1..64 groups; excluded_addresses must contain 1..64 IPv4 strings";
    if (!json_is_array(groups) || !json_array_size(groups) || json_array_size(groups) > LBR_GROUPS_MAX ||
        !json_is_array(excluded) || !json_array_size(excluded) || json_array_size(excluded) > LBR_EXCLUSIONS_MAX ||
        (overrides && (!json_is_array(overrides) || json_array_size(overrides) > count))) goto done;
    for (size_t i = 0; i < json_array_size(excluded); ++i)
    {
        uint32_t unused;
        json_t *value = json_array_get(excluded, i);
        reason = "excluded_addresses must contain IPv4 strings";
        if (!json_is_string(value) || !lbr_parse_ipv4(json_string_value(value), &unused)) goto done;
    }

    size_t group_count = json_array_size(groups), sizes[LBR_GROUPS_MAX] = {0}, owner[LBR_HOSTS_MAX] = {0};
    size_t local_number[LBR_HOSTS_MAX] = {0}, assigned = 0;
    const char *fixed_group_ip[LBR_GROUPS_MAX] = {0};
    json_t *by_index[LBR_HOSTS_MAX] = {0};
    candidate->profile_count = group_count;
    for (size_t g = 0; g < group_count; ++g)
    {
        json_t *group = json_array_get(groups, g), *naming = json_object_get(group, "naming");
        const char *id = string(group, "id", 32);
        reason = "invalid host profile group or naming object";
        if (!keys(group, group_keys) || !keys(naming, naming_keys) || !token(id)) goto done;
        for (size_t prior = 0; prior < g; ++prior)
            if (strcmp(id, candidate->group_ids[prior]) == 0) { reason = "duplicate host profile group id"; goto done; }
        strcpy(candidate->group_ids[g], id);
        unsigned quantity;
        bool has_count = json_object_get(group, "count") != NULL, has_percent = json_object_get(group, "percent") != NULL;
        reason = "each host group needs count or percent, exclusively";
        if (has_count == has_percent) goto done;
        if (has_count)
        {
            if (!number(group, "count", 0, count, &quantity)) goto done;
            sizes[g] = quantity;
        }
        else
        {
            if (!number(group, "percent", 0, 100, &quantity)) goto done;
            sizes[g] = (size_t)count * quantity / 100u;
        }
        reason = "host group counts exceed total_population";
        if (sizes[g] > count - assigned) goto done;
        assigned += sizes[g];
        json_t *os_value = json_object_get(group, "os_profile");
        const char *os_spec = string(group, "os_profile", 255);
        reason = "os_profile must name a canonical JSON file (or be null for discovery only)";
        if (!os_spec && !json_is_null(os_value)) goto done;
        if (os_spec)
        {
            char profile_path[PATH_MAX];
            reason = "os_profile path is too long";
            if (!config_path(path, os_spec, profile_path, sizeof profile_path)) goto done;
            if (!lbr_profile_load(profile_path, &candidate->profiles[g], error, error_size)) { reason = NULL; goto done; }
        }
        if (g && candidate->profiles[g].active != candidate->profiles[0].active)
        { reason = "profiled and discovery groups cannot be mixed"; goto done; }
        const char *style = string(naming, "style", 32), *prefix = string(naming, "prefix", 15);
        const char *value = string(naming, "value", 15);
        reason = "naming.style must be numbered_role, service_tag, vendor_service_tag or hostname";
        if (!style || (strcmp(style, "numbered_role") && strcmp(style, "service_tag") &&
                       strcmp(style, "vendor_service_tag") && strcmp(style, "hostname"))) goto done;
        if ((strcmp(style, "numbered_role") == 0 || strcmp(style, "vendor_service_tag") == 0) ?
            (!valid_hostname_label(prefix) || json_object_get(naming, "value")) :
            (json_object_get(naming, "prefix") != NULL)) goto done;
        if (strcmp(style, "hostname") == 0 ? !valid_hostname_label(value) : json_object_get(naming, "value") != NULL) goto done;
        json_t *ports = json_object_get(group, "port_overrides");
        reason = "port_overrides require a profiled group and a bounded array";
        if (ports && (!candidate->profiles[g].active || !json_is_array(ports) || json_array_size(ports) > LBR_PORTS_MAX)) goto done;
        for (size_t p = 0; p < json_array_size(ports); ++p)
        {
            json_t *rule = json_array_get(ports, p);
            const char *transport = string(rule, "transport", 3), *state = string(rule, "state", 8);
            const char *handler = string(rule, "handler", 31);
            unsigned port;
            reason = "invalid port override: use a compiled handler for open ports";
            if (!keys(rule, port_keys) || !transport || !state || !number(rule, "port", 1, UINT16_MAX, &port) ||
                (strcmp(transport, "tcp") && strcmp(transport, "udp"))) goto done;
            enum lbr_port_state policy;
            if (strcmp(state, "open") == 0) policy = LBR_PORT_OPEN;
            else if (strcmp(state, "closed") == 0) policy = LBR_PORT_CLOSED;
            else if (strcmp(state, "filtered") == 0) policy = LBR_PORT_FILTERED;
            else goto done;
            if ((policy == LBR_PORT_OPEN) != (handler != NULL) || (policy != LBR_PORT_OPEN && json_object_get(rule, "handler")) ||
                !lbr_profile_set_port(&candidate->profiles[g], strcmp(transport, "udp") == 0,
                                      (uint16_t)port, policy, handler, true)) goto done;
            for (size_t prior = 0; prior < p; ++prior)
            {
                json_t *prev = json_array_get(ports, prior);
                if (json_integer_value(json_object_get(prev, "port")) == port &&
                    strcmp(json_string_value(json_object_get(prev, "transport")), transport) == 0)
                { reason = "duplicate port override"; goto done; }
            }
        }
        if (json_object_get(group, "ip"))
        {
            uint32_t unused;
            fixed_group_ip[g] = string(group, "ip", 15);
            reason = "a group fixed IP must be valid IPv4";
            if (!fixed_group_ip[g] || !lbr_parse_ipv4(fixed_group_ip[g], &unused)) goto done;
        }
    }
    sizes[0] += count - assigned; // First group owns unassigned population.
    size_t pos = 0;
    for (size_t g = 0; g < group_count; ++g)
    {
        json_t *group = json_array_get(groups, g), *naming = json_object_get(group, "naming");
        const char *style = string(naming, "style", 32);
        reason = "fixed IP and explicit hostname naming require a one-host group";
        if ((fixed_group_ip[g] || strcmp(style, "hostname") == 0) && sizes[g] != 1) goto done;
        for (size_t local = 0; local < sizes[g]; ++local)
        {
            owner[pos] = g;
            local_number[pos] = local + 1;
            ++pos;
        }
    }
    if (pos != count) { reason = "invalid host group allocation"; goto done; }
    for (size_t i = 0; i < json_array_size(overrides); ++i)
    {
        json_t *item = json_array_get(overrides, i);
        unsigned index;
        reason = "invalid or duplicate host_overrides index/field (indices are 1-based)";
        if (!keys(item, override_keys) || !number(item, "index", 1, count, &index) || by_index[index - 1] ||
            (!json_object_get(item, "ip") && !json_object_get(item, "mac") && !json_object_get(item, "hostname"))) goto done;
        if ((json_object_get(item, "ip") && !string(item, "ip", 15)) ||
            (json_object_get(item, "mac") && !string(item, "mac", 17)) ||
            (json_object_get(item, "hostname") && !valid_hostname_label(string(item, "hostname", 15)))) goto done;
        by_index[index - 1] = item;
    }

    char start_text[16], end_text[16];
    uint32_t start, end;
    if (strcmp(pool, "cidr") == 0)
    {
        const char *slash = strchr(cidr, '/');
        reason = "invalid cidr for address_pool=cidr";
        if (!slash || slash == cidr || slash - cidr > 15) goto done;
        memcpy(start_text, cidr, (size_t)(slash - cidr)); start_text[slash - cidr] = '\0';
        char *after = NULL;
        unsigned long prefix = strtoul(slash + 1, &after, 10);
        if (!after || *after || prefix < 1 || prefix > 30 || !lbr_parse_ipv4(start_text, &start) ||
            (start & (UINT32_MAX >> prefix))) goto done;
        end = start | (UINT32_MAX >> prefix);
        ++start; --end;
    }
    else
    {
        const char *dash = strchr(pool, '-');
        reason = "address_pool must be cidr or START-END";
        if (!dash || dash == pool || dash - pool > 15 || strlen(dash + 1) > 15) goto done;
        memcpy(start_text, pool, (size_t)(dash - pool)); start_text[dash - pool] = '\0';
        strcpy(end_text, dash + 1);
        if (!lbr_parse_ipv4(start_text, &start) || !lbr_parse_ipv4(end_text, &end) || end < start) goto done;
    }
    uint64_t span = (uint64_t)end - start + 1;
    reason = "address_pool lacks enough slots";
    if (span < count) goto done;
    uint64_t base = hash_text(hash_text(hash_text(UINT64_C(14695981039346656037), instance), segment_id), seed);
    uint64_t offset = strcmp(distribution, "seed") == 0 ? base % span : 0;
    uint64_t stride = strcmp(distribution, "seed") == 0 ? (base >> 32) % span + 1 : 1;
    while (gcd_u64(stride, span) != 1) ++stride;
    uint64_t visit = 0;
    for (size_t i = 0; i < count; ++i)
    {
        size_t g = owner[i];
        json_t *group = json_array_get(groups, g), *naming = json_object_get(group, "naming");
        const char *style = string(naming, "style", 32), *prefix = string(naming, "prefix", 15);
        const char *fixed = fixed_group_ip[g];
        const char *override_ip = by_index[i] ? string(by_index[i], "ip", 15) : NULL;
        reason = "group ip and host override ip cannot both be set";
        if (fixed && override_ip) goto done;
        uint32_t address = 0;
        const char *chosen = override_ip ? override_ip : fixed;
        if (chosen)
        {
            if (!lbr_parse_ipv4(chosen, &address)) { reason = "invalid pinned host IP"; goto done; }
        }
        else
        {
            reason = "address_pool exhausted after exclusions and fixed addresses";
            bool found = false;
            while (visit < span)
            {
                address = start + (uint32_t)((offset + visit * stride) % span);
                ++visit;
                bool reserved = false;
                for (size_t e = 0; e < json_array_size(excluded); ++e)
                {
                    uint32_t excluded_ip;
                    lbr_parse_ipv4(json_string_value(json_array_get(excluded, e)), &excluded_ip);
                    if (address == excluded_ip) reserved = true;
                }
                for (size_t h = 0; h < count; ++h)
                {
                    const char *pin = by_index[h] ? string(by_index[h], "ip", 15) : NULL;
                    if (!pin) pin = fixed_group_ip[owner[h]];
                    uint32_t pinned_ip;
                    if (pin && lbr_parse_ipv4(pin, &pinned_ip) && address == pinned_ip) reserved = true;
                }
                if (!reserved) { found = true; break; }
            }
            if (!found) goto done;
        }
        uint64_t hash = hash_text(base, candidate->group_ids[g]);
        for (int shift = 24; shift >= 0; shift -= 8)
            hash = (hash ^ (uint8_t)(local_number[i] >> shift)) * UINT64_C(1099511628211);
        char ip[16], mac[18];
        struct in_addr inet_address = {htonl(address)};
        if (!inet_ntop(AF_INET, &inet_address, ip, sizeof ip)) { reason = "cannot format host IP"; goto done; }
        snprintf(mac, sizeof mac, "02:%02x:%02x:%02x:%02x:%02x", (unsigned)(hash >> 32) & 255u,
                 (unsigned)(hash >> 24) & 255u, (unsigned)(hash >> 16) & 255u, (unsigned)(hash >> 8) & 255u, (unsigned)hash & 255u);
        const char *mac_value = by_index[i] ? string(by_index[i], "mac", 17) : NULL;
        char *arguments[11 + LBR_EXCLUSIONS_MAX * 2];
        char *initial[] = {"lbr", "--interface", (char *)interface, "--control-interface", (char *)management,
                           "--cidr", (char *)cidr, "--ip", ip, "--mac", (char *)(mac_value ? mac_value : mac)};
        memcpy(arguments, initial, sizeof initial);
        int argc = 11;
        for (size_t e = 0; e < json_array_size(excluded); ++e)
        {
            arguments[argc++] = "--exclude";
            arguments[argc++] = (char *)json_string_value(json_array_get(excluded, e));
        }
        struct lbr_config identity;
        if (!lbr_parse(argc, arguments, &identity, error, error_size)) { reason = NULL; goto done; }
        if (i == 0) candidate->binding = identity;
        uint32_t mask = UINT32_MAX >> identity.prefix;
        reason = "address_pool must stay inside subnet usable host range";
        if (start <= identity.network || end >= (identity.network | mask)) goto done;
        candidate->hosts[i].ip = identity.ip;
        memcpy(candidate->hosts[i].mac, identity.mac, 6);
        candidate->hosts[i].enabled = true;
        candidate->hosts[i].profile_index = (uint8_t)g;
        candidate->hosts[i].ip_id = (uint16_t)(((hash >> 40) & 0x7fffu) + 100u);
        const char *host_value = by_index[i] ? string(by_index[i], "hostname", 15) : NULL;
        reason = "invalid naming policy or FQDN exceeds 253 bytes";
        if (host_value) strcpy(candidate->hosts[i].hostname, host_value);
        else if (strcmp(style, "numbered_role") == 0)
        {
            if (!expand_hostname("{role}-{index:03}", prefix, hash, local_number[i], candidate->hosts[i].hostname)) goto done;
        }
        else if (strcmp(style, "service_tag") == 0)
        {
            if (!expand_hostname("{service_tag}", "", hash, local_number[i], candidate->hosts[i].hostname)) goto done;
        }
        else if (strcmp(style, "vendor_service_tag") == 0)
        {
            char tag[8]; make_service_tag(hash, tag);
            if (snprintf(candidate->hosts[i].hostname, sizeof candidate->hosts[i].hostname, "%s-%s", prefix, tag) >= (int)sizeof candidate->hosts[i].hostname ||
                !valid_hostname_label(candidate->hosts[i].hostname)) goto done;
        }
        else strcpy(candidate->hosts[i].hostname, string(naming, "value", 15));
        if (strlen(candidate->hosts[i].hostname) + 1 + strlen(candidate->dns_domain) > 253) goto done;
        reason = "duplicate host IP, MAC, or case-insensitive hostname";
        for (size_t prior = 0; prior < i; ++prior)
            if (identity.ip == candidate->hosts[prior].ip || memcmp(identity.mac, candidate->hosts[prior].mac, 6) == 0 ||
                strcasecmp(candidate->hosts[i].hostname, candidate->hosts[prior].hostname) == 0) goto done;
    }
    if (logging)
    {
        reason = "invalid logging file or limits";
        if (json_object_get(logging, "file"))
        {
            const char *name = string(logging, "file", sizeof candidate->log_file - 1);
            if (!name) goto done;
            for (const char *p = name; *p; ++p)
                if ((unsigned char)*p < 32 || (unsigned char)*p == 127) goto done;
            if (!config_path(path, name, candidate->log_file, sizeof candidate->log_file)) goto done;
        }
        unsigned maximum;
        if (json_object_get(logging, "max_bytes") && !number(logging, "max_bytes", 4096, 16777216, &maximum)) goto done;
        if (json_object_get(logging, "max_bytes")) candidate->log_max_bytes = maximum;
        if (json_object_get(logging, "max_files") && !number(logging, "max_files", 1, LBR_LOG_FILES_MAX, &candidate->log_max_files)) goto done;
        if (json_object_get(logging, "events_per_second") && !number(logging, "events_per_second", 1, 20, &candidate->events_per_second)) goto done;
        if (json_object_get(logging, "status_interval_seconds") && !number(logging, "status_interval_seconds", 1, 60, &candidate->status_seconds)) goto done;
    }
    *population = *candidate;
    ok = true;
done:
    if (!ok && reason && error_size) snprintf(error, error_size, "%s", reason);
    free(candidate);
    return ok;
}

// A deployment shares one bounded host/flow table across distinct, non-overlapping subnets.
bool lbr_load(const char *path, struct lbr_population *population, char *error, size_t error_size)
{
    const char *reason = "cannot read regular config file (maximum 65536 bytes)";
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    FILE *file = fd < 0 ? NULL : fdopen(fd, "r");
    if (!file && fd >= 0) close(fd);
    struct stat info;
    char *buffer = NULL;
    json_t *root = NULL;
    struct lbr_population *candidate = NULL, *part = NULL;
    bool ok = false;
    if (!file || fstat(fileno(file), &info) != 0 || !S_ISREG(info.st_mode) || info.st_size > LBR_CONFIG_MAX) goto done;
    buffer = malloc(LBR_CONFIG_MAX + 1);
    if (!buffer) { reason = "out of memory"; goto done; }
    size_t length = fread(buffer, 1, LBR_CONFIG_MAX + 1, file);
    if (ferror(file) || length > LBR_CONFIG_MAX) goto done;
    json_error_t json_error;
    root = json_loadb(buffer, length, JSON_REJECT_DUPLICATES, &json_error);
    reason = "invalid JSON (duplicate keys, trailing content and invalid UTF-8 are rejected)";
    if (!root) goto done;
    const char *const root_keys[] = {"schema_version", "instance_id", "dns_domain", "netbios_domain", "management_interface", "segments", "logging", NULL};
    json_t *segments = json_object_get(root, "segments");
    unsigned version;
    reason = "schema_version 3 requires a segments array with 1..8 entries";
    if (!keys(root, root_keys) || !number(root, "schema_version", 3, 3, &version) ||
        !json_is_array(segments) || !json_array_size(segments) || json_array_size(segments) > LBR_SEGMENTS_MAX) goto done;
    candidate = calloc(1, sizeof *candidate);
    part = calloc(1, sizeof *part);
    if (!candidate || !part) { reason = "out of memory"; goto done; }

    for (size_t s = 0; s < json_array_size(segments); ++s)
    {
        json_t *one = json_deep_copy(root);
        reason = "out of memory preparing segment";
        if (!one) goto done;
        json_object_del(one, "segments");
        if (json_object_set(one, "segment", json_array_get(segments, s)) != 0)
        {
            json_decref(one);
            goto done;
        }
        bool parsed = load_segment(path, one, part, error, error_size);
        json_decref(one);
        if (!parsed) { reason = NULL; goto done; }
        reason = "aggregate population or host profile limit exceeded";
        if (part->count > LBR_HOSTS_MAX - candidate->count ||
            part->profile_count > LBR_GROUPS_MAX - candidate->profile_count) goto done;
        for (size_t prior = 0; prior < s; ++prior)
        {
            const struct lbr_segment *other = &candidate->segments[prior];
            uint32_t a_end = part->binding.network | (UINT32_MAX >> part->binding.prefix);
            uint32_t b_end = other->binding.network | (UINT32_MAX >> other->binding.prefix);
            reason = "duplicate segment id or overlapping IPv4 subnets";
            if (strcmp(part->segment, other->id) == 0 ||
                (part->binding.network <= b_end && other->binding.network <= a_end)) goto done;
        }
        for (size_t h = 0; h < part->count; ++h)
        {
            reason = "duplicate cross-segment hostname or MAC";
            for (size_t prior = 0; prior < candidate->count; ++prior)
                if ((part->hosts[h].hostname[0] && candidate->hosts[prior].hostname[0] &&
                     strcasecmp(part->hosts[h].hostname, candidate->hosts[prior].hostname) == 0) ||
                    memcmp(part->hosts[h].mac, candidate->hosts[prior].mac, 6) == 0) goto done;
        }
        size_t host_base = candidate->count, profile_base = candidate->profile_count;
        if (s == 0) *candidate = *part;
        else
        {
            memcpy(candidate->profiles + profile_base, part->profiles, part->profile_count * sizeof part->profiles[0]);
            memcpy(candidate->group_ids + profile_base, part->group_ids, part->profile_count * sizeof part->group_ids[0]);
            memcpy(candidate->hosts + host_base, part->hosts, part->count * sizeof part->hosts[0]);
            candidate->count += part->count;
            candidate->profile_count += part->profile_count;
        }
        struct lbr_segment *segment = &candidate->segments[s];
        segment->binding = part->binding;
        strcpy(segment->id, part->segment);
        strcpy(segment->type, part->segment_type);
        segment->vlan_id = part->vlan_id;
        segment->has_vlan_id = part->has_vlan_id;
        segment->first_host = host_base;
        segment->host_count = part->count;
        for (size_t h = 0; h < part->count; ++h)
        {
            struct lbr_host *host = &candidate->hosts[host_base + h];
            host->segment_index = (uint8_t)s;
            host->local_index = (uint16_t)(h + 1);
            host->profile_index = (uint8_t)(host->profile_index + profile_base);
        }
        candidate->segment_count = s + 1;
    }
    *population = *candidate;
    ok = true;
done:
    if (!ok && reason && error_size) snprintf(error, error_size, "%s", reason);
    if (file) fclose(file);
    json_decref(root);
    free(buffer);
    free(candidate);
    free(part);
    return ok;
}


// Build the generated population as JSON for both the CLI and local control service.
char *lbr_inventory_json(const struct lbr_population *population)
{
    json_t *root = json_object(), *hosts = json_array(), *segments = json_array();
    if (!root || !hosts || !segments)
    {
        json_decref(root);
        json_decref(hosts);
        json_decref(segments);
        return NULL;
    }

    const char *rprof = population->profile_count > 1 ? "mixed" :
                        population->profiles[0].active ? population->profiles[0].name : "generic_arp_icmp";
    bool profiled = false;
    for (size_t p = 0; p < population->profile_count; ++p)
        if (population->profiles[p].active) profiled = true;
    bool ok = json_object_set_new(root, "instance_id", json_string(population->instance)) == 0 &&
              json_object_set_new(root, "dns_domain", json_string(population->dns_domain)) == 0 &&
              json_object_set_new(root, "runtime_profile", json_string(rprof)) == 0 &&
              (!profiled || json_object_set_new(root, "netbios_domain", json_string(population->netbios_domain)) == 0) &&
              json_object_set(root, "segments", segments) == 0 &&
              json_object_set(root, "hosts", hosts) == 0;

    for (size_t s = 0; ok && s < population->segment_count; ++s)
    {
        const struct lbr_segment *segment = &population->segments[s];
        struct in_addr address = {htonl(segment->binding.network)};
        char network[16], cidr[20];
        if (!inet_ntop(AF_INET, &address, network, sizeof network)) { ok = false; break; }
        snprintf(cidr, sizeof cidr, "%s/%u", network, segment->binding.prefix);
        json_t *item = json_pack("{s:s,s:s,s:s,s:s,s:i}", "id", segment->id, "type", segment->type,
                                 "interface", segment->binding.interface, "cidr", cidr, "hosts", (int)segment->host_count);
        if (item && segment->has_vlan_id && json_object_set_new(item, "vlan_id", json_integer(segment->vlan_id)) != 0)
        {
            json_decref(item);
            item = NULL;
        }
        if (!item || json_array_append_new(segments, item) != 0) ok = false;
    }
    if (ok && population->segment_count == 1)
        ok = json_object_set_new(root, "segment_id", json_string(population->segments[0].id)) == 0;

    for (size_t i = 0; ok && i < population->count; ++i)
    {
        char ip[16], mac[18], id[48], fqdn[280];
        struct in_addr address = {htonl(population->hosts[i].ip)};
        const uint8_t *m = population->hosts[i].mac;
        const struct lbr_segment *segment = &population->segments[population->hosts[i].segment_index];

        inet_ntop(AF_INET, &address, ip, sizeof ip);
        snprintf(mac, sizeof mac, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
        snprintf(id, sizeof id, "%s/h%04u", segment->id, population->hosts[i].local_index);

        json_t *host;
        const struct lbr_profile *profile = lbr_host_profile(population, i);
        if (profile->active)
        {
            snprintf(fqdn, sizeof fqdn, "%s.%s", population->hosts[i].hostname, population->dns_domain);
            host = json_pack("{s:s,s:s,s:s,s:s,s:s}", "id", id, "ip", ip, "mac", mac, "hostname", population->hosts[i].hostname, "fqdn", fqdn);
            if (host && (json_object_set_new(host, "runtime_profile", json_string(profile->name)) != 0 ||
                         json_object_set_new(host, "host_profile", json_string(population->group_ids[population->hosts[i].profile_index])) != 0 ||
                         json_object_set_new(host, "type", json_string(profile->host_type)) != 0))
            {
                json_decref(host);
                host = NULL;
            }
        }
        else
        {
            host = json_pack("{s:s,s:s,s:s}", "id", id, "ip", ip, "mac", mac);
        }
        if (!host || json_array_append_new(hosts, host) != 0) ok = false;
        else if (json_object_set_new(host, "segment_id", json_string(segment->id)) != 0) ok = false;
    }

    char *result = ok ? json_dumps(root, JSON_INDENT(2)) : NULL;

    json_decref(hosts);
    json_decref(segments);
    json_decref(root);
    return result;
}

bool lbr_inventory(const struct lbr_population *population)
{
    char *json = lbr_inventory_json(population);
    if (!json) return false;
    bool ok = puts(json) != EOF;
    free(json);
    return ok;
}

bool lbr_dns_export(const struct lbr_population *population)
{
    printf("; LBR exported A and PTR records for instance=%s segments=%zu domain=%s\n", population->instance, population->segment_count, population->dns_domain);
    
    // Export matching A and PTR records for each decoy.
    for (size_t i = 0; i < population->count; ++i)
    {
        uint32_t ip = population->hosts[i].ip;
        unsigned a = (ip >> 24) & 255u, b = (ip >> 16) & 255u, c = (ip >> 8) & 255u, d = ip & 255u;
        if (printf("%s.%s. 300 IN A %u.%u.%u.%u\n"
                   "%u.%u.%u.%u.in-addr.arpa. 300 IN PTR %s.%s.\n",
                   population->hosts[i].hostname, population->dns_domain, a, b, c, d,
                   d, c, b, a, population->hosts[i].hostname, population->dns_domain) < 0)
            return false;
    }
    
    return fflush(stdout) == 0;
}
