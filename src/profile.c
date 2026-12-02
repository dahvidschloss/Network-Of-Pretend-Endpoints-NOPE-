#include "lbr.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <jansson.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

// Track decoy TCP connection state.
enum { FLOW_SYN_RCVD = 1, FLOW_ESTABLISHED = 2 };

// Parse the first hexadecimal value from an Nmap range or alternative expression.
static bool parse_first_hex(const char *expr, uint32_t *out)
{
    if (!expr || !*expr) return false;
    if (*expr == '>' || *expr == '<') ++expr;
    char *end = NULL;
    unsigned long v = strtoul(expr, &end, 16);
    if (end == expr || (*end != '\0' && *end != '|' && *end != '-')) return false;
    *out = (uint32_t)v;
    return true;
}

// Parse a strict hexadecimal string without ranges, operators, or overflow.
static bool parse_exact_hex(const char *expr, uint32_t *out)
{
    if (!expr || !*expr) return false;
    for (const char *p = expr; *p; ++p) 
        if (!isxdigit((unsigned char)*p)) return false;
    char *end = NULL;
    errno = 0;
    unsigned long value = strtoul(expr, &end, 16);
    if (errno == ERANGE || *end || value > UINT32_MAX) return false;
    *out = (uint32_t)value;
    return true;
}

// Convert the first Nmap OPS alternative into a concrete TCP option string.
static bool normalize_ops_expr(const char *expr, char out[48])
{
    if (!expr) return false;
    size_t j = 0;
    for (size_t i = 0; expr[i] && expr[i] != '|'; ++i)
    {
        // Extract the first hex value from bracketed ranges or copy literal option tokens.
        if (expr[i] == '[')
        {
            ++i;
            if (expr[i] == '>' || expr[i] == '<') ++i;
            while (isxdigit((unsigned char)expr[i]))
            {
                if (j + 1 >= 48) return false;
                out[j++] = expr[i++];
            }
            while (expr[i] && expr[i] != ']') ++i;
            if (expr[i] != ']') return false;
        }
        else
        {
            if (j + 1 >= 48) return false;
            out[j++] = expr[i];
        }
    }
    out[j] = '\0';
    uint8_t dummy[40];
    size_t dummy_len = 0;
    return lbr_encode_tcp_options(out, 1, 1, dummy, &dummy_len);
}

// Encode an Nmap-style TCP option specification into padded wire bytes.
bool lbr_encode_tcp_options(const char *spec, uint32_t ts_val, uint32_t ts_ecr, uint8_t out[40], size_t *out_len)
{
    *out_len = 0;
    if (!spec) return false;
    size_t n = 0;
    const char *p = spec;
    
    // Translate each Nmap option token into its corresponding TCP option bytes.
    while (*p)
    {
        // 'L': End of Option List (kind 0, 1 byte).
        if (*p == 'L')
        {
            if (n + 1 > 40) return false;
            out[n++] = 0;
            ++p;
        }
        // 'N': No-Operation padding byte (kind 1, 1 byte).
        else if (*p == 'N')
        {
            if (n + 1 > 40) return false;
            out[n++] = 1;
            ++p;
        }
        // 'S': SACK Permitted option (kind 4, length 2).
        else if (*p == 'S')
        {
            if (n + 2 > 40) return false;
            out[n++] = 4;
            out[n++] = 2;
            ++p;
        }
        // 'M<hex>': Maximum Segment Size option (kind 2, length 4, 16-bit MSS).
        else if (*p == 'M')
        {
            ++p;
            char *end = NULL;
            unsigned long mss = strtoul(p, &end, 16);
            if (end == p || mss > 0xffffu || n + 4 > 40) return false;
            out[n++] = 2;
            out[n++] = 4;
            lbr_put16be(out + n, (uint16_t)mss);
            n += 2;
            p = end;
        }
        // 'W<hex>': Window Scale option (kind 3, length 3, 8-bit shift count).
        else if (*p == 'W')
        {
            ++p;
            char *end = NULL;
            unsigned long ws = strtoul(p, &end, 16);
            if (end == p || ws > 0xffu || n + 3 > 40) return false;
            out[n++] = 3;
            out[n++] = 3;
            out[n++] = (uint8_t)ws;
            p = end;
        }
        // 'T<0|1><0|1>': Timestamps option (kind 8, length 10) with zero or live TSval/TSecr.
        else if (*p == 'T')
        {
            if ((p[1] != '0' && p[1] != '1') || (p[2] != '0' && p[2] != '1') || n + 10 > 40) return false;
            out[n++] = 8;
            out[n++] = 10;
            lbr_put32be(out + n, p[1] == '1' ? (ts_val ? ts_val : 1u) : 0u);
            lbr_put32be(out + n + 4, p[2] == '1' ? ts_ecr : 0u);
            n += 8;
            p += 3;
        }
        else
        {
            return false;
        }
    }
    // Pad the TCP options list with EOL zero bytes to a 4-byte header boundary.
    while (n % 4 != 0)
    {
        if (n + 1 > 40) return false;
        out[n++] = 0;
    }
    *out_len = n;
    return true;
}

// Convert an Nmap TCP flag string into a TCP header flags bitmask.
static uint8_t parse_tcp_flags_str(const char *s)
{
    uint8_t f = 0;
    if (!s) return 0;
    
    // Accumulate flag bits from the first alternative in the Nmap flag expression.
    for (; *s && *s != '|'; ++s)
    {
        if (*s == 'F') f |= 0x01u;
        else if (*s == 'S') f |= 0x02u;
        else if (*s == 'R') f |= 0x04u;
        else if (*s == 'P') f |= 0x08u;
        else if (*s == 'A') f |= 0x10u;
        else if (*s == 'U') f |= 0x20u;
        else if (*s == 'E') f |= 0x40u;
    }
    return f;
}

// Look up a string test attribute inside a JSON fingerprint group.
static const char *group_str(json_t *tests, const char *group, const char *key)
{
    json_t *g = json_object_get(tests, group);
    json_t *v = g ? json_object_get(g, key) : NULL;
    return json_is_string(v) ? json_string_value(v) : NULL;
}

// Only responders compiled for this host type and transport may be exposed as open ports.
bool lbr_profile_set_port(struct lbr_profile *profile, bool udp, uint16_t port, enum lbr_port_state state, const char *handler_name, bool replace)
{
    if (!port || state > LBR_PORT_FILTERED || (state == LBR_PORT_OPEN) != (handler_name != NULL)) return false;
    enum lbr_handler handler = LBR_HANDLER_NONE;
    bool printer = strcmp(profile->host_type, "printer") == 0;
    bool device = strcmp(profile->host_type, "device") == 0;
    if (handler_name)
    {
        if (!udp && strcmp(handler_name, "tcp_probe") == 0) handler = LBR_HANDLER_TCP_PROBE;
        else if (!udp && !printer && !device && strcmp(handler_name, "rpc") == 0) handler = LBR_HANDLER_RPC;
        else if (!udp && !printer && !device && strcmp(handler_name, "netbios_session") == 0) handler = LBR_HANDLER_NETBIOS_SESSION;
        else if (!udp && !printer && !device && strcmp(handler_name, "smb") == 0) handler = LBR_HANDLER_SMB;
        else if (!udp && !printer && !device && strcmp(handler_name, "rdp") == 0) handler = LBR_HANDLER_RDP;
        else if (!udp && !printer && !device && strcmp(handler_name, "iis10_http") == 0) handler = LBR_HANDLER_IIS10_HTTP;
        else if (udp && !printer && !device && strcmp(handler_name, "nbstat") == 0) handler = LBR_HANDLER_NBSTAT;
        else if (!udp && printer && strcmp(handler_name, "hp_http") == 0) handler = LBR_HANDLER_HP_HTTP;
        else if (!udp && printer && strcmp(handler_name, "hp_pjl") == 0) handler = LBR_HANDLER_HP_PJL;
        else return false;
        if ((handler == LBR_HANDLER_SMB || handler == LBR_HANDLER_NETBIOS_SESSION || handler == LBR_HANDLER_RDP) && !profile->ntlm_version_set) return false;
    }
    for (size_t i = 0; i < profile->port_count; ++i)
    {
        if (profile->ports[i].udp != udp || profile->ports[i].port != port) continue;
        if (!replace) return false;
        profile->ports[i] = (struct lbr_port_rule){port, udp, state, handler};
        return true;
    }
    if (profile->port_count == LBR_PORTS_MAX) return false;
    profile->ports[profile->port_count++] = (struct lbr_port_rule){port, udp, state, handler};
    return true;
}

// Parse the canonical profile's default port policy.
static bool load_ports(json_t *root, struct lbr_profile *profile)
{
    json_t *runtime = json_object_get(root, "runtime");
    json_t *rules = json_is_object(runtime) ? json_object_get(runtime, "ports") : NULL;
    json_t *host_type = json_is_object(runtime) ? json_object_get(runtime, "host_type") : NULL;
    json_t *isn_rate = json_is_object(runtime) ? json_object_get(runtime, "tcp_isn_rate_per_us") : NULL;
    json_t *isn_jitter = json_is_object(runtime) ? json_object_get(runtime, "tcp_isn_jitter") : NULL;
    json_t *timestamp_tick = json_is_object(runtime) ? json_object_get(runtime, "tcp_timestamp_tick_us") : NULL;
    json_t *ntlm_version = json_is_object(runtime) ? json_object_get(runtime, "ntlm_version") : NULL;
    json_t *quote_bytes = json_is_object(runtime) ? json_object_get(runtime, "udp_quote_bytes") : NULL;
    
    //short explain if statment
    if (!json_is_true(json_object_get(root, "runtime_ready")) || 
        !json_is_object(runtime) || 
        !json_is_array(rules) || 
        json_array_size(rules) > LBR_PORTS_MAX ||
        !json_is_string(host_type) || 
        !json_is_integer(isn_rate) || 
        !json_is_array(isn_jitter) || 
        json_array_size(isn_jitter) != 6 || 
        !json_is_integer(timestamp_tick) || 
        !json_is_integer(quote_bytes) || 
        json_integer_value(quote_bytes) < 28 || 
        json_integer_value(quote_bytes) > 548) return false;

    const char *type = json_string_value(host_type);
    if (json_string_length(host_type) != strlen(type) ||(strcmp(type, "workstation") != 0 && strcmp(type, "server") != 0 && strcmp(type, "printer") != 0 && strcmp(type, "device") != 0)) return false;
    
    json_int_t rate = json_integer_value(isn_rate), tick = json_integer_value(timestamp_tick);
    if (rate < 1 || rate > 1000000 || tick < 1 || tick > 1000000) return false;
    
    snprintf(profile->host_type, sizeof profile->host_type, "%s", type);
    profile->tcp_isn_rate_per_us = (uint32_t)rate;
    profile->tcp_timestamp_tick_us = (uint32_t)tick;
    
    if (ntlm_version)
    {
        json_t *major = json_object_get(ntlm_version, "major"), *minor = json_object_get(ntlm_version, "minor"), *build = json_object_get(ntlm_version, "build");
        if (!json_is_object(ntlm_version) || json_object_size(ntlm_version) != 3 ||
            !json_is_integer(major) || json_integer_value(major) < 0 || json_integer_value(major) > UINT8_MAX ||
            !json_is_integer(minor) || json_integer_value(minor) < 0 || json_integer_value(minor) > UINT8_MAX ||
            !json_is_integer(build) || json_integer_value(build) < 0 || json_integer_value(build) > UINT16_MAX) return false;

        profile->ntlm_major = (uint8_t)json_integer_value(major);
        profile->ntlm_minor = (uint8_t)json_integer_value(minor);
        profile->ntlm_build = (uint16_t)json_integer_value(build);
        profile->ntlm_version_set = true;
    }

    //short explain for lop
    for (size_t i = 0; i < 6; ++i)
    {
        json_t *entry = json_array_get(isn_jitter, i);
        //short explain if statment 
        if (!json_is_integer(entry) || json_integer_value(entry) < INT32_MIN || json_integer_value(entry) > INT32_MAX) return false;
        profile->tcp_isn_jitter[i] = (int32_t)json_integer_value(entry);
    }

    profile->u1_quote = (uint16_t)json_integer_value(quote_bytes);
    const char *key;
    json_t *value;

    json_object_foreach(runtime, key, value)
    {
        (void)value;
       
        if (strcmp(key, "ports") != 0 && 
            strcmp(key, "host_type") != 0 && 
            strcmp(key, "tcp_isn_rate_per_us") != 0 &&
            strcmp(key, "tcp_isn_jitter") != 0 && 
            strcmp(key, "tcp_timestamp_tick_us") != 0 && strcmp(key, "ntlm_version") != 0 &&
            strcmp(key, "udp_quote_bytes") != 0) return false;
    }

    profile->port_count = 0;

    //short explain for loop
    for (size_t i = 0; i < json_array_size(rules); ++i)
    {
        json_t *rule = json_array_get(rules, i);
        json_t *port_json = json_object_get(rule, "port");
        json_t *transport_json = json_object_get(rule, "transport");
        json_t *state_json = json_object_get(rule, "state");
        json_t *handler_json = json_object_get(rule, "handler");

        //short explain if statment 
        if (!json_is_object(rule) || !json_is_integer(port_json) || !json_is_string(transport_json) || !json_is_string(state_json)) return false;

        json_int_t number = json_integer_value(port_json);
        if (number < 1 || number > UINT16_MAX) return false;

        const char *transport = json_string_value(transport_json);
        const char *state = json_string_value(state_json);
        
        bool udp = strcmp(transport, "udp") == 0;
        if (!udp && strcmp(transport, "tcp") != 0) return false;
        
        enum lbr_port_state policy;
        
        if (strcmp(state, "open") == 0) policy = LBR_PORT_OPEN;
        else if (strcmp(state, "closed") == 0) policy = LBR_PORT_CLOSED;
        else if (strcmp(state, "filtered") == 0) policy = LBR_PORT_FILTERED;
        else return false;
        
        if (policy == LBR_PORT_OPEN ? !json_is_string(handler_json) : handler_json != NULL) return false;
        
        json_object_foreach(rule, key, value)
        {
            (void)value;
            if (strcmp(key, "port") != 0 && strcmp(key, "transport") != 0 && strcmp(key, "state") != 0 && strcmp(key, "handler") != 0) return false;
        }

        if (!lbr_profile_set_port(profile, udp, (uint16_t)number, policy, handler_json ? json_string_value(handler_json) : NULL, false)) return false;
    }
    return true;
}

// Load a validated JSON OS fingerprint and its explicit runtime port policy.
bool lbr_profile_load(const char *spec, struct lbr_profile *profile, char *error, size_t error_size)
{
    // Reject missing or empty OS profile file paths.
    if (!spec || !*spec)
    {
        if (error_size) snprintf(error, error_size, "empty os_profile");
        return false;
    }

    const char *reason = "cannot read os_profile JSON file (maximum 65536 bytes)";
    int fd = open(spec, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    FILE *file = fd < 0 ? NULL : fdopen(fd, "r");
    if (!file && fd >= 0) close(fd);

    struct stat info;
    char *buf = NULL;
    json_t *root = NULL;
    bool ok = false;
    struct lbr_profile candidate = {0};

    if (!file || fstat(fileno(file), &info) != 0 || !S_ISREG(info.st_mode) || info.st_size > LBR_CONFIG_MAX) goto done;
    
    buf = malloc(LBR_CONFIG_MAX + 1);
    if (!buf) 
    { 
        reason = "out of memory"; 
        goto done; 
    }

    size_t len = fread(buf, 1, LBR_CONFIG_MAX + 1, file);
    if (ferror(file) || len > LBR_CONFIG_MAX) goto done;

    json_error_t jerr;
    root = json_loadb(buf, len, JSON_REJECT_DUPLICATES, &jerr);
    reason = "invalid lbr-nmap-reference-v1 JSON";
    if (!root) goto done;

    json_t *fmt = json_object_get(root, "format");
    json_t *fp = json_object_get(root, "fingerprint");
    json_t *name = fp ? json_object_get(fp, "name") : NULL;
    json_t *tests = fp ? json_object_get(fp, "tests") : NULL;
    json_t *unsup = fp ? json_object_get(fp, "unsupported_constraints") : NULL;
    if (!json_is_string(fmt) || 
        strcmp(json_string_value(fmt), "lbr-nmap-reference-v1") != 0 ||
        !json_is_string(name) || 
        json_string_length(name) == 0 || 
        json_string_length(name) >= sizeof candidate.name ||
        json_string_length(name) != strlen(json_string_value(name)) ||
        !json_is_object(tests) || 
        !json_is_array(unsup) || 
        json_array_size(unsup) != 0)
    {
        reason = "os_profile must be lbr-nmap-reference-v1 with zero unsupported_constraints";
        goto done;
    }

    const char *base_spec = strrchr(spec, '/');
    snprintf(candidate.id, sizeof candidate.id, "%s", base_spec ? base_spec + 1 : spec);
    snprintf(candidate.name, sizeof candidate.name, "%s", json_string_value(name));
    const char *ti = group_str(tests, "SEQ", "TI"), *ci = group_str(tests, "SEQ", "CI"), *ii = group_str(tests, "SEQ", "II");
    const char *id_mode = ti ? ti : ci ? ci : ii;
    reason = "unsupported or mixed SEQ IP ID modes in os_profile";
    
    if (!id_mode || (ti && strcmp(ti, id_mode) != 0) || (ci && strcmp(ci, id_mode) != 0) || (ii && strcmp(ii, id_mode) != 0)) goto done;
    if (strcmp(id_mode, "I") == 0) candidate.ip_id_mode = LBR_IP_ID_INCREMENT;
    else if (strcmp(id_mode, "BI") == 0) candidate.ip_id_mode = LBR_IP_ID_BROKEN_INCREMENT;
    else if (strcmp(id_mode, "Z") == 0) candidate.ip_id_mode = LBR_IP_ID_ZERO;
    else goto done;
    
    uint32_t val = 0;
    const char *tg = group_str(tests, "T1", "TG");
    reason = "unsupported or invalid T1.TG expression in os_profile";
    
    if (!tg || !parse_exact_hex(tg, &val) || val < 1 || val > 255) goto done;
    candidate.ttl = (uint8_t)val;
   
    const char *t1_df = group_str(tests, "T1", "DF");
    reason = "missing or invalid T1.DF in os_profile";
   
    if (!t1_df || (strcmp(t1_df, "Y") != 0 && strcmp(t1_df, "N") != 0)) goto done;

    candidate.df_tcp = t1_df[0] == 'Y';
    const char *ie_df = group_str(tests, "IE", "DFI");
    reason = "missing or invalid IE.DFI in os_profile";
    
    if (!ie_df || (strcmp(ie_df, "Y") != 0 && strcmp(ie_df, "N") != 0 && strcmp(ie_df, "S") != 0)) goto done;
    
    candidate.df_icmp = ie_df[0] == 'Y';
    candidate.df_icmp_same = ie_df[0] == 'S';
    const char *ie_cd = group_str(tests, "IE", "CD");
    reason = "unsupported IE.CD in os_profile (use Z, S, or an exact nonzero hex code)";
    if (ie_cd)
    {
        if (strcmp(ie_cd, "S") == 0) candidate.icmp_echo_code_same = true;
        else if (strcmp(ie_cd, "Z") != 0)
        {
            if (!parse_exact_hex(ie_cd, &val) || val == 0 || val > UINT8_MAX) goto done;
            candidate.icmp_echo_code = (uint8_t)val;
        }
    }
    const char *u1_r = group_str(tests, "U1", "R");
    candidate.u1_enabled = !(u1_r && u1_r[0] == 'N');
    const char *u1_df = group_str(tests, "U1", "DF");
    reason = "missing or invalid U1.DF in os_profile";
    
    if (!u1_df || (strcmp(u1_df, "Y") != 0 && strcmp(u1_df, "N") != 0)) goto done;
    
    candidate.df_u1 = u1_df[0] == 'Y';
    const char *u1_rid = group_str(tests, "U1", "RID");
    const char *u1_ruck = group_str(tests, "U1", "RUCK");
    reason = "unsupported U1 quoted IP ID or UDP checksum in os_profile";

    if (!u1_rid || !u1_ruck || (strcmp(u1_rid, "G") != 0 && (!parse_exact_hex(u1_rid, &val) || val > UINT16_MAX)) || (strcmp(u1_ruck, "G") != 0 && strcmp(u1_ruck, "0") != 0)) goto done;

    if (strcmp(u1_rid, "G") != 0) candidate.u1_quoted_ip_id = (uint16_t)val;

    candidate.u1_zero_udp_checksum = strcmp(u1_ruck, "0") == 0;

    //short explain for loop
    for (unsigned i = 1; i <= 6; ++i)
    {
        char wkey[4], okey[4];
        snprintf(wkey, sizeof wkey, "W%u", i);
        snprintf(okey, sizeof okey, "O%u", i);
        const char *w = group_str(tests, "WIN", wkey);
        const char *o = group_str(tests, "OPS", okey);
        reason = "invalid WIN or OPS constraint in os_profile";
        if (!w || !parse_first_hex(w, &val) || val > 0xffffu || !o || !normalize_ops_expr(o, candidate.ops[i - 1]))  goto done;

        candidate.win[i - 1] = (uint16_t)val;
    }

    const char *ecn_r = group_str(tests, "ECN", "R");
    reason = "invalid ECN.R constraint in os_profile";

    if (!ecn_r || (strcmp(ecn_r, "Y") != 0 && strcmp(ecn_r, "N") != 0)) goto done;
    
    candidate.ecn_enabled = ecn_r[0] == 'Y';
    if (candidate.ecn_enabled)
    {
        const char *ew = group_str(tests, "ECN", "W");
        const char *eo = group_str(tests, "ECN", "O");
        const char *cc = group_str(tests, "ECN", "CC");
        reason = "invalid ECN constraint in os_profile";
        
        if (!ew || !parse_first_hex(ew, &val) || val > 0xffffu || !eo || !normalize_ops_expr(eo, candidate.ops[6]) || !cc || !*cc) goto done;
        
        candidate.win[6] = (uint16_t)val;
        candidate.ecn_cc = cc[0];
    }

    // Load TCP probe response rules for Nmap tests T2 through T7.
    for (unsigned i = 2; i <= 7; ++i)
    {
        char tname[4];
        snprintf(tname, sizeof tname, "T%u", i);
        const char *tr = group_str(tests, tname, "R");
        reason = "missing or invalid T2-T7.R in os_profile";
        if (!tr || (strcmp(tr, "Y") != 0 && strcmp(tr, "N") != 0)) goto done;
       
        if (tr[0] == 'N')
        {
            candidate.tprobes[i] = (struct lbr_tprobe){.reply = false};
            continue;
        }

        const char *tdf = group_str(tests, tname, "DF");
        const char *ttg = group_str(tests, tname, "TG");
        const char *tw = group_str(tests, tname, "W");
        const char *ts = group_str(tests, tname, "S");
        const char *ta = group_str(tests, tname, "A");
        const char *tf = group_str(tests, tname, "F");
        uint32_t wv = 0;

        reason = "missing or invalid T2-T7 response fields in os_profile";

        if (!tdf || !ttg || !parse_exact_hex(ttg, &val) || val < 1 || val > 255 || !tw || !ts || !ta || !tf || (strcmp(tdf, "Y") != 0 && strcmp(tdf, "N") != 0) || !parse_first_hex(tw, &wv) || wv > UINT16_MAX) goto done;
        
        char ack_mode = 'Z';
        if (ta) ack_mode = (ta[0] == 'S' && ta[1] == '+') ? '+' : ta[0];
        
        //short explain candidate.tprobes
        candidate.tprobes[i] = (struct lbr_tprobe){
            .reply = true,
            .df = tdf[0] == 'Y',
            .ttl = (uint8_t)val,
            .win = (uint16_t)(wv & 0xffffu),
            .seq = ts && *ts ? ts[0] : 'Z',
            .ack = ack_mode,
            .flags = parse_tcp_flags_str(tf)
        };
    }

    reason = "runtime profile must declare validated port states and compiled handlers";
    
    if (!load_ports(root, &candidate)) goto done;

    candidate.active = true;
    *profile = candidate;
    ok = true;
done:
    if (!ok && reason && error_size) snprintf(error, error_size, "%s", reason);
    
    if (file) fclose(file);
    
    json_decref(root);
    free(buf);
    return ok;
}

// Return the configured port state, using closed for an unlisted port.
enum lbr_port_state lbr_port_policy(const struct lbr_profile *profile, bool udp, uint16_t port)
{
    for (size_t i = 0; i < profile->port_count; ++i)
        if (profile->ports[i].udp == udp && profile->ports[i].port == port) return profile->ports[i].state;

    return LBR_PORT_CLOSED;
}

enum lbr_handler lbr_port_handler(const struct lbr_profile *profile, bool udp, uint16_t port)
{
    for (size_t i = 0; i < profile->port_count; ++i)
        if (profile->ports[i].udp == udp && profile->ports[i].port == port) return profile->ports[i].handler;

    return LBR_HANDLER_NONE;
}

// Advance the shared host counter using the IP ID wire ordering declared by the Nmap profile.
static uint16_t next_ip_id(struct lbr_host *host, const struct lbr_profile *profile)
{
    if (profile->ip_id_mode == LBR_IP_ID_ZERO) return 0;

    if (++host->ip_id == 0) host->ip_id = 1;

    if (profile->ip_id_mode == LBR_IP_ID_BROKEN_INCREMENT)
        return (uint16_t)((host->ip_id << 8) | (host->ip_id >> 8));
        
    return host->ip_id;
}

// Generate a time-based TCP initial sequence number from the profile's measured tuning.
static uint32_t next_isn(struct lbr_population *population, size_t host_index, uint64_t now_us)
{
    const struct lbr_profile *profile = lbr_host_profile(population, host_index);
    unsigned idx = population->hosts[host_index].isn_counter++ % 6u;
    uint64_t base = now_us * profile->tcp_isn_rate_per_us + (uint64_t)host_index * UINT64_C(2654435761);

    return (uint32_t)(base + (int64_t)profile->tcp_isn_jitter[idx]);
}


static size_t build_ipv4_frame(const struct lbr_host *host, const uint8_t peer_mac[6], uint32_t peer_ip, uint8_t ttl, bool df, uint16_t ip_id, uint8_t proto, const uint8_t *payload, size_t payload_len, uint8_t output[LBR_FRAME_MAX])
{
    size_t ip_len = 20 + payload_len;
    if (14 + ip_len > LBR_FRAME_MAX) return 0;
    
    size_t frame_len = 14 + ip_len;
    if (frame_len < 60) frame_len = 60;
    
    memset(output, 0, frame_len);
    memcpy(output, peer_mac, 6);
    memcpy(output + 6, host->mac, 6);
    lbr_put16be(output + 12, 0x0800);
    uint8_t *ip = output + 14;
    ip[0] = 0x45;
    lbr_put16be(ip + 2, (uint16_t)ip_len);
    lbr_put16be(ip + 4, ip_id);
    lbr_put16be(ip + 6, df ? 0x4000u : 0u);
    ip[8] = ttl;
    ip[9] = proto;
    lbr_put32be(ip + 12, host->ip);
    lbr_put32be(ip + 16, peer_ip);
    lbr_put16be(ip + 10, lbr_checksum(ip, 20));
    memcpy(ip + 20, payload, payload_len);

    return frame_len;
}

static size_t build_tcp_frame(struct lbr_host *host, const struct lbr_profile *profile, const uint8_t peer_mac[6], uint32_t peer_ip, uint16_t src_port, uint16_t dst_port, uint32_t seq, uint32_t ack, uint8_t flags, 
                              uint16_t win, uint8_t ttl, bool df, const uint8_t *opts, size_t opt_len, const uint8_t *app, size_t app_len, uint8_t output[LBR_FRAME_MAX])
{
    
    size_t tcp_len = 20 + opt_len + app_len;
    if (14 + 20 + tcp_len > LBR_FRAME_MAX) return 0;
    
    uint8_t seg[LBR_FRAME_MAX - 34];
    memset(seg, 0, 20);
    lbr_put16be(seg, src_port);
    lbr_put16be(seg + 2, dst_port);
    lbr_put32be(seg + 4, seq);
    lbr_put32be(seg + 8, ack);
    seg[12] = (uint8_t)(((20 + opt_len) / 4) << 4);
    seg[13] = flags;
    lbr_put16be(seg + 14, win);

    if (opt_len) memcpy(seg + 20, opts, opt_len);
    
    if (app_len) memcpy(seg + 20 + opt_len, app, app_len);
    
    // Compute and write the TCP checksum before wrapping the segment in IPv4.
    lbr_put16be(seg + 16, lbr_transport_checksum(host->ip, peer_ip, 6, seg, tcp_len));
    
    return build_ipv4_frame(host, peer_mac, peer_ip, ttl, df, next_ip_id(host, profile), 6, seg, tcp_len, output);
}


// Scan incoming TCP options for SACK-permitted and Timestamp values.
static void parse_peer_opts(const uint8_t *tcp, size_t tcp_hdr_len, bool *has_sack, bool *has_ts, uint32_t *ts_val)
{
    *has_sack = false;
    *has_ts = false;
    *ts_val = 0;
    size_t pos = 20;

    //short explain while statment 
    while (pos < tcp_hdr_len)
    {
        uint8_t kind = tcp[pos];
        //short explain if statment 
        if (kind == 0) break;
        //short explain if statment 
        if (kind == 1) { ++pos; continue; }
        //short explain if statment 
        if (pos + 1 >= tcp_hdr_len) break;
        
        //short explain if statment 
        uint8_t len = tcp[pos + 1];
        if (len < 2 || pos + len > tcp_hdr_len) break;
        //short explain if statment 
        if (kind == 4 && len == 2) *has_sack = true;
        //short explain else if statment 
        else if (kind == 8 && len == 10)
        {
            *has_ts = true;
            *ts_val = lbr_get32be(tcp + pos + 2);
        }

        pos += len;
    }
}

// Look up an active TCP flow matching the decoy host and client/server ports.
static struct lbr_flow *find_flow(struct lbr_population *population, size_t host_index, uint32_t client_ip, uint16_t client_port, uint16_t server_port)
{
    // Search the bounded flow table for a matching active four-tuple.
    for (size_t i = 0; i < LBR_FLOWS_MAX; ++i)
    {
        struct lbr_flow *f = &population->flows[i];
        //short explain if statment 
        if (f->used && 
            f->host_index == host_index && 
            f->client_ip == client_ip &&
            f->client_port == client_port && 
            f->server_port == server_port)
            return f;
    }
    return NULL;
}


// Allocate a free or expired TCP flow slot, evicting the oldest flow if full.
static struct lbr_flow *alloc_flow(struct lbr_population *population, uint64_t now_us)
{
    size_t oldest = 0;
    
    // Reuse the first unused or idle slot while tracking the least-recently updated flow.
    for (size_t i = 0; i < LBR_FLOWS_MAX; ++i)
    {
        if (!population->flows[i].used || now_us - population->flows[i].updated_us > UINT64_C(15000000)) return &population->flows[i];

        if (population->flows[i].updated_us < population->flows[oldest].updated_us) oldest = i;
    }
    
    return &population->flows[oldest];
}

static void drop_flow(struct lbr_population *population, struct lbr_flow *flow)
{
    lbr_rdp_flow_close(population, flow);
    flow->used = false;
}

static void remember_reply(struct lbr_flow *flow, const uint8_t *frame, size_t length, uint64_t now_us)
{
    if (!length) return;
    
    memcpy(flow->pending, frame, length);
    flow->pending_len = length;
    flow->retry_at_us = now_us + UINT64_C(250000);
    flow->retries = 0;
}

// Expire stale TCP flows and return the next unacknowledged frame due for retransmission.
bool lbr_profile_retry(struct lbr_population *population, uint64_t now_us, uint8_t output[LBR_FRAME_MAX], size_t *output_length, size_t *flow_index)
{
    for (size_t i = 0; i < LBR_FLOWS_MAX; ++i)
    {
        struct lbr_flow *flow = &population->flows[i];
        if (!flow->used) continue;
        
        if (!population->hosts[flow->host_index].enabled)
        {
            drop_flow(population, flow);
            continue;
        }
        
        if (now_us - flow->updated_us >= UINT64_C(15000000) || (flow->pending_len && flow->retries >= 3 && now_us >= flow->retry_at_us))
        {
            drop_flow(population, flow);
            continue;
        }
        
        if (!flow->pending_len || now_us < flow->retry_at_us) continue;

        memcpy(output, flow->pending, flow->pending_len);
        *output_length = flow->pending_len;
        *flow_index = i;
        return true;
    }
    return false;
}


void lbr_profile_retry_result(struct lbr_population *population, size_t flow_index, uint64_t now_us, bool sent)
{
    struct lbr_flow *flow = &population->flows[flow_index];
    if (sent) ++flow->retries;
    
    flow->retry_at_us = now_us + (sent ? UINT64_C(250000) << flow->retries : UINT64_C(50000));
}

static size_t request_frame_length(enum lbr_handler handler, const uint8_t *data, size_t length)
{
    if (handler == LBR_HANDLER_HP_HTTP || handler == LBR_HANDLER_IIS10_HTTP)
        return lbr_http_frame_length(data, length);

    if (handler == LBR_HANDLER_HP_PJL)
    {
        for (size_t i = 0; i < length; ++i)
            if (data[i] == '\n') return length;

        return 0;
    }

    if (handler == LBR_HANDLER_RPC)
    {
        if (length && data[0] != 5) return length;
        
        if (length > 1 && data[1] != 0) return length;
        
        if (length < 16) return 0;

        // shortcut: Nmap's RPC probe needs only the header; require the declared body if broader RPC support is added.
        return length;
    }
    
    if (handler == LBR_HANDLER_NETBIOS_SESSION || handler == LBR_HANDLER_SMB)
    {
        if (length < 4) return 0;

        if (handler == LBR_HANDLER_SMB && data[0] != 0) return SIZE_MAX;

        if (handler == LBR_HANDLER_NETBIOS_SESSION && data[0] != 0 && data[0] != 0x81) return SIZE_MAX;

        return 4 + ((size_t)(data[1] & 1u) << 16) + ((size_t)data[2] << 8) + data[3];
    }

    if (handler == LBR_HANDLER_RDP)
    {
        if (length < 4) return 0;

        if (data[0] != 3 || data[1] != 0) return SIZE_MAX;

        return (size_t)lbr_get16be(data + 2);
    }
    return SIZE_MAX;
}

static size_t service_response(const struct lbr_population *population, const struct lbr_host *host, struct lbr_flow *flow, enum lbr_handler handler, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap, bool *close_after)
{
    *close_after = false;

    if (handler == LBR_HANDLER_RPC)
    {
        return lbr_rpc_response(in, in_len, out, out_cap, close_after);
    }

    else if (handler == LBR_HANDLER_NETBIOS_SESSION)
        return lbr_netbios_session_response(population, host, flow, in, in_len, out, out_cap, close_after);

    else if (handler == LBR_HANDLER_SMB)
    {
        return lbr_smb_response(population, host, flow, in, in_len, out, out_cap, close_after);
    }

    else if (handler == LBR_HANDLER_RDP)
        return lbr_rdp_handshake_response(in, in_len, out, out_cap, close_after);

    else if (handler == LBR_HANDLER_HP_HTTP)
        return lbr_hp_http_response(in, in_len, out, out_cap, close_after);

    else if (handler == LBR_HANDLER_IIS10_HTTP)
        return lbr_iis10_http_response(in, in_len, out, out_cap, close_after);

    else if (handler == LBR_HANDLER_HP_PJL)
        return lbr_hp_pjl_response(in, in_len, out, out_cap, close_after);

    return 0;
}

static enum lbr_result send_tprobe(struct lbr_host *host, const struct lbr_profile *profile, const struct lbr_tprobe *tp, const uint8_t peer_mac[6], uint32_t peer_ip, uint16_t src_port, uint16_t dst_port, uint32_t probe_seq, uint32_t probe_ack,
                                   size_t probe_len, uint8_t probe_flags, uint8_t output[LBR_FRAME_MAX], size_t *output_length)
{
    if (!tp->reply) return LBR_DROP;
    
    uint32_t seq = tp->seq == 'A' ? probe_ack : 0u;
    uint32_t ack = 0;
    
    // 'S': Echo the probe's TCP sequence number as the reply acknowledgment number.
    if (tp->ack == 'S') ack = probe_seq;
    
    // '+': Acknowledge the probe sequence plus payload length and SYN/FIN phantom byte (S+).
    else if (tp->ack == '+') ack = probe_seq + (uint32_t)probe_len + ((probe_flags & 0x03u) ? 1u : 0u);
    
    // 'O': Use a nonzero out-of-band acknowledgment value distinct from S and S+.
    else if (tp->ack == 'O') ack = (probe_ack && probe_ack != probe_seq && probe_ack != probe_seq + 1u) ? probe_ack : (probe_seq + 2u);

    *output_length = build_tcp_frame(host, profile, peer_mac, peer_ip, src_port, dst_port, seq, ack, tp->flags, tp->win, tp->ttl, tp->df, NULL, 0, NULL, 0, output);

    return *output_length ? LBR_REPLY : LBR_DROP;
}

enum lbr_result lbr_profile_packet(struct lbr_population *population, size_t host_index, const uint8_t *input, size_t input_length, uint64_t now_us, bool csum_partial, uint8_t output[LBR_FRAME_MAX], size_t *output_length, struct lbr_event *event)
{
    *output_length = 0;
    struct lbr_host *host = &population->hosts[host_index];
    const struct lbr_profile *profile = lbr_host_profile(population, host_index);
    const uint8_t *ip = input + 14;

    size_t ip_len = lbr_get16be(ip + 2);
    if (input_length < 14 + ip_len) return LBR_DROP;

    uint32_t peer_ip = lbr_get32be(ip + 12);
    uint8_t proto = ip[9];

    // Handle IPv4 ICMP (protocol 1) echo requests using the profile's TTL and DF policy.
    if (proto == 1)
    {
        const uint8_t *icmp = ip + 20;
        size_t icmp_len = ip_len - 20;
        
        // Nmap IE.CD specifies whether echo replies zero, copy, or fix the request code.
        if (icmp[0] != 8 || lbr_checksum(icmp, icmp_len) != 0) return LBR_DROP;

        if (event) { event->protocol = LBR_ICMP; event->source = peer_ip; }
        
        uint8_t reply_icmp[LBR_FRAME_MAX - 34];
        memcpy(reply_icmp, icmp, icmp_len);
        reply_icmp[0] = 0;
        reply_icmp[1] = profile->icmp_echo_code_same ? icmp[1] : profile->icmp_echo_code;
        reply_icmp[2] = reply_icmp[3] = 0;
        lbr_put16be(reply_icmp + 2, lbr_checksum(reply_icmp, icmp_len));
        bool reply_df = profile->df_icmp_same ? (lbr_get16be(ip + 6) & 0x4000u) != 0 : profile->df_icmp;
        *output_length = build_ipv4_frame(host, input + 6, peer_ip, profile->ttl, reply_df, next_ip_id(host, profile), 1, reply_icmp, icmp_len, output);

        return *output_length ? LBR_REPLY : LBR_DROP;
    }

    // Handle IPv4 UDP (protocol 17) service probes and closed-port ICMP unreachable replies.
    if (proto == 17)
    {
        const uint8_t *udp = ip + 20;
        size_t udp_len = ip_len - 20;
        
        // Drop truncated UDP headers or datagrams whose UDP length mismatches the IPv4 payload.
        if (udp_len < 8 || lbr_get16be(udp + 4) != udp_len) return LBR_DROP;
        
        // Exact UDP checksum check (0 means unchecksummed IPv4 UDP).
        if (!lbr_transport_checksum_valid(peer_ip, host->ip, 17, udp, udp_len, lbr_get16be(udp + 6), csum_partial)) return LBR_DROP;

        uint16_t sport = lbr_get16be(udp), dport = lbr_get16be(udp + 2);
        
        if (event)
        {
            event->protocol = LBR_UDP;
            event->source = peer_ip;
            event->source_port = sport;
            event->destination_port = dport;
        }

        // Silently drop packets sent to UDP ports marked filtered in the runtime profile.
        if (lbr_port_policy(profile, true, dport) == LBR_PORT_FILTERED) return LBR_DROP;
        
        // Answer UDP 137 NetBIOS Node Status queries when the port is configured open.
        if (lbr_port_handler(profile, true, dport) == LBR_HANDLER_NBSTAT)
        {
            uint8_t nb_payload[180];
            size_t nb_len = lbr_nbstat_response(population, host, udp + 8, udp_len - 8, nb_payload + 8, sizeof nb_payload - 8);
            if (!nb_len) return LBR_DROP;

            lbr_put16be(nb_payload, 137);
            lbr_put16be(nb_payload + 2, sport);
            lbr_put16be(nb_payload + 4, (uint16_t)(8 + nb_len));
            lbr_put16be(nb_payload + 6, 0);
            lbr_put16be(nb_payload + 6, lbr_transport_checksum(host->ip, peer_ip, 17, nb_payload, 8 + nb_len));
            *output_length = build_ipv4_frame(host, input + 6, peer_ip, profile->ttl, false, next_ip_id(host, profile), 17, nb_payload, 8 + nb_len, output);

            return *output_length ? LBR_REPLY : LBR_DROP;
        }

        if (!profile->u1_enabled) return LBR_DROP;
        
        // RFC 1812 / Windows 11 quotes up to 576-byte total IPv4 MTU (548 bytes of original IP packet -> IPL=0x164 for U1).
        size_t quote_len = ip_len > profile->u1_quote ? profile->u1_quote : ip_len;
        uint8_t unreach[8 + 548] = {0};
        unreach[0] = 3;
        unreach[1] = 3;
        memcpy(unreach + 8, ip, quote_len);
        
        // Apply U1 quoted packet fields declared by the Nmap profile.
        if (quote_len >= 28)
        {
            if (profile->u1_quoted_ip_id) lbr_put16be(unreach + 8 + 4, profile->u1_quoted_ip_id);
            if (profile->u1_zero_udp_checksum) lbr_put16be(unreach + 8 + 20 + 6, 0);
        }

        lbr_put16be(unreach + 2, lbr_checksum(unreach, 8 + quote_len));
        *output_length = build_ipv4_frame(host, input + 6, peer_ip, profile->ttl, profile->df_u1, next_ip_id(host, profile), 1, unreach, 8 + quote_len, output);
        return *output_length ? LBR_REPLY : LBR_DROP;
    }

    if (proto != 6) return LBR_DROP;

    const uint8_t *tcp = ip + 20;

    size_t tcp_len = ip_len - 20;
    if (tcp_len < 20) return LBR_DROP;

    size_t hdr_len = (size_t)(tcp[12] >> 4) * 4u;
    
    // Reject truncated TCP data offsets or invalid TCP checksums.
    if (hdr_len < 20 || hdr_len > tcp_len || !lbr_transport_checksum_valid(peer_ip, host->ip, 6, tcp, tcp_len, lbr_get16be(tcp + 16), csum_partial)) return LBR_DROP;

    uint16_t sport = lbr_get16be(tcp), dport = lbr_get16be(tcp + 2);
    uint32_t seg_seq = lbr_get32be(tcp + 4), seg_ack = lbr_get32be(tcp + 8);
    uint8_t flags = tcp[13];
    uint16_t win = lbr_get16be(tcp + 14);
    size_t app_len = tcp_len - hdr_len;
    const uint8_t *app = tcp + hdr_len;

    if (event)
    {
        event->protocol = LBR_TCP;
        event->source = peer_ip;
        event->source_port = sport;
        event->destination_port = dport;
        event->flags = flags;
    }

    // Tear down any matching active TCP flow immediately when the peer sends RST (0x04).
    if (flags & 0x04u)
    {
        struct lbr_flow *existing = find_flow(population, host_index, peer_ip, sport, dport);
        if (existing) drop_flow(population, existing);

        return LBR_DROP;
    }

    enum lbr_port_state port_state = lbr_port_policy(profile, false, dport);
    if (port_state == LBR_PORT_FILTERED) return LBR_DROP;

    if (port_state != LBR_PORT_OPEN)
    {
        // Closed-port SYN (0x02) -> reply using Nmap T5 probe rules.
        if (flags == 0x02u)
            return send_tprobe(host, profile, &profile->tprobes[5], input + 6, peer_ip, dport, sport, seg_seq, seg_ack, app_len, flags, output, output_length);
        
        // Closed-port FIN|PSH|URG (0x29) -> reply using Nmap T7 probe rules.
        if ((flags & 0x29u) == 0x29u)
            return send_tprobe(host, profile, &profile->tprobes[7], input + 6, peer_ip, dport, sport, seg_seq, seg_ack, app_len, flags, output, output_length);
    
        // Closed-port ACK (0x10) -> reply using Nmap T6 probe rules.
        if (flags & 0x10u)
            return send_tprobe(host, profile, &profile->tprobes[6], input + 6, peer_ip, dport, sport, seg_seq, seg_ack, app_len, flags, output, output_length);

        return send_tprobe(host, profile, &profile->tprobes[5], input + 6, peer_ip, dport, sport, seg_seq, seg_ack, app_len, flags, output, output_length);
    }

    // Open-port abnormal probe checks before SYN handshake (T2 null flags, T3 SYN|FIN|URG|PSH).
    if (flags == 0x00u)
        return send_tprobe(host, profile, &profile->tprobes[2], input + 6, peer_ip, dport, sport, seg_seq, seg_ack, app_len, flags, output, output_length);

    if ((flags & 0x2bu) == 0x2bu)
        return send_tprobe(host, profile, &profile->tprobes[3], input + 6, peer_ip, dport, sport, seg_seq, seg_ack, app_len, flags, output, output_length);

    // Handle inbound SYN (without ACK) on an open TCP port.
    if ((flags & 0x12u) == 0x02u)
    {
        struct lbr_flow *flow = find_flow(population, host_index, peer_ip, sport, dport);
        
        // Retransmit the cached SYN-ACK when the client resends the same SYN.
        if (flow && flow->state == FLOW_SYN_RCVD && flow->client_next == seg_seq + 1u && flow->pending_len)
        {
            memcpy(output, flow->pending, flow->pending_len);
            *output_length = flow->pending_len;
            flow->updated_us = now_us;
            return LBR_REPLY;
        }
    
        bool has_sack = false, has_ts = false;
        uint32_t peer_ts = 0;
        parse_peer_opts(tcp, hdr_len, &has_sack, &has_ts, &peer_ts);
        size_t p_idx = 0;
        uint8_t out_flags = 0x12u;
        
        // Select the ECN or Nmap SYN probe slot (O1-O6/W1-W6) matching the incoming flags and window.
        if ((flags & 0xc0u) != 0)
        {
            if (!profile->ecn_enabled) return LBR_DROP;

            p_idx = 6;

            if (profile->ecn_cc == 'Y') out_flags |= 0x40u;
            else if (profile->ecn_cc == 'S') out_flags |= 0xc0u;
        }
        
        // Fingerprint Nmap's six OS-detection SYN probes (TSval=0xFFFFFFFF) by window size and SACK to select O1..O6/W1..W6.
        else if (has_ts && peer_ts == 0xffffffffu)
        {
            if (win == 1) p_idx = 0;
            else if (win == 63) p_idx = 1;
            else if (win == 4) p_idx = has_sack ? 3 : 2;
            else if (win == 16) p_idx = 4;
            else if (win == 512) p_idx = 5;
        }

        uint32_t isn = next_isn(population, host_index, now_us);
        uint32_t ts_now = (uint32_t)(now_us / profile->tcp_timestamp_tick_us) + 100000u + (uint32_t)host_index * 37u;
        uint8_t opts[40];
        size_t opt_len = 0;

        // Drop the SYN if the profile's TCP option specification fails to encode.
        if (!lbr_encode_tcp_options(profile->ops[p_idx], ts_now, peer_ts, opts, &opt_len)) return LBR_DROP;

        if (!flow) flow = alloc_flow(population, now_us);

        lbr_rdp_flow_close(population, flow);
        
        //short explain *flow
        *flow = (struct lbr_flow){
            .used = true,
            .state = FLOW_SYN_RCVD,
            .host_index = (uint16_t)host_index,
            .client_ip = peer_ip,
            .client_port = sport,
            .server_port = dport,
            .server_seq = isn + 1u,
            .client_next = seg_seq + 1u,
            .updated_us = now_us
        };

        *output_length = build_tcp_frame(host, profile, input + 6, peer_ip, dport, sport, isn, seg_seq + 1u, out_flags, profile->win[p_idx], profile->ttl, profile->df_tcp, opts, opt_len, NULL, 0, output);
        remember_reply(flow, output, *output_length, now_us);

        return *output_length ? LBR_REPLY : LBR_DROP;
    }

    struct lbr_flow *flow = find_flow(population, host_index, peer_ip, sport, dport);
    if (!flow)
    {
        // Unsolicited ACK on an open port without an active flow -> reply using Nmap T4 probe rules.
        if (flags & 0x10u)
            return send_tprobe(host, profile, &profile->tprobes[4], input + 6, peer_ip, dport, sport, seg_seq, seg_ack, app_len, flags, output, output_length);

        return send_tprobe(host, profile, &profile->tprobes[2], input + 6, peer_ip, dport, sport, seg_seq, seg_ack, app_len, flags, output, output_length);
    }


    if (flow->state == FLOW_SYN_RCVD)
    {
        // Complete the three-way handshake only on an exact in-window ACK for our SYN-ACK.
        if (!(flags & 0x10u) || seg_ack != flow->server_seq || seg_seq != flow->client_next) return LBR_DROP;

        flow->state = FLOW_ESTABLISHED;
        flow->pending_len = 0;
    }
    
    // Drop established-flow packets lacking ACK or acknowledging unsent future sequence numbers.
    else if (!(flags & 0x10u) || (int32_t)(seg_ack - flow->server_seq) > 0) return LBR_DROP;
    
    // Clear the retransmission buffer once the peer acknowledges our latest reply.
    else if (seg_ack == flow->server_seq) flow->pending_len = 0;
    
    flow->updated_us = now_us;

    // Handle peer FIN (0x01) by closing the flow and replying with FIN+ACK (0x11).
    if (flags & 0x01u)
    {
        // Ignore out-of-order FIN segments until prior data arrives.
        if (seg_seq != flow->client_next) return LBR_DROP;

        uint32_t ack = seg_seq + (uint32_t)app_len + 1u;
        uint32_t seq = flow->server_seq;
        drop_flow(population, flow);
        *output_length = build_tcp_frame(host, profile, input + 6, peer_ip, dport, sport, seq, ack, 0x11u, profile->win[0], profile->ttl, profile->df_tcp, NULL, 0, NULL, 0, output);
        return *output_length ? LBR_REPLY : LBR_DROP;
    }

    if (app_len == 0) return LBR_DROP;

    // Handle out-of-order or retransmitted client data segments.
    if (seg_seq != flow->client_next)
    {
        // Resend our cached service reply when the client retransmits an already-processed request.
        if (flow->pending_len && (int32_t)(seg_seq - flow->client_next) < 0)
        {
            memcpy(output, flow->pending, flow->pending_len);
            *output_length = flow->pending_len;
            return LBR_REPLY;
        }

        *output_length = build_tcp_frame(host, profile, input + 6, peer_ip, dport, sport, flow->server_seq, flow->client_next, 0x10u, profile->win[0], profile->ttl, profile->df_tcp, NULL, 0, NULL, 0, output);
        return *output_length ? LBR_REPLY : LBR_DROP;
    }

    if (flow->pending_len)
    {
        memcpy(output, flow->pending, flow->pending_len);
        *output_length = flow->pending_len;
        return LBR_REPLY;
    }

    if (app_len > LBR_TCP_REQUEST_MAX - flow->request_len)
    {
        drop_flow(population, flow);
        *output_length = build_tcp_frame(host, profile, input + 6, peer_ip, dport, sport, flow->server_seq, flow->client_next, 0x14u, 0, profile->ttl, profile->df_tcp, NULL, 0, NULL, 0, output);
        return *output_length ? LBR_REPLY : LBR_DROP;
    }

    memcpy(flow->request + flow->request_len, app, app_len);
    flow->request_len += app_len;
    flow->client_next += (uint32_t)app_len;
    
    // Nmap reconnects TLS on a fresh RDP TCP flow after the initial X.224 probe.
    enum lbr_handler handler = lbr_port_handler(profile, false, dport);
    if (handler == LBR_HANDLER_RDP && !flow->rdp_negotiated && flow->request_len && flow->request[0] == 0x16) flow->rdp_negotiated = true;

    //short explain if statment
    size_t frame_len = (handler == LBR_HANDLER_RDP && flow->rdp_negotiated) ? flow->request_len : request_frame_length(handler, flow->request, flow->request_len);
    if (frame_len == 0)
    {
        *output_length = build_tcp_frame(host, profile, input + 6, peer_ip, dport, sport, flow->server_seq, flow->client_next, 0x10u, profile->win[0], profile->ttl, profile->df_tcp, NULL, 0, NULL, 0, output);
        return *output_length ? LBR_REPLY : LBR_DROP;
    }
    
    //short explain if statement
    if (frame_len == SIZE_MAX || frame_len < (handler == LBR_HANDLER_RDP && flow->rdp_negotiated ? 1u : handler == LBR_HANDLER_RPC ? 16u : 4u) || frame_len > LBR_TCP_REQUEST_MAX || frame_len < flow->request_len)
    {
        drop_flow(population, flow);
        *output_length = build_tcp_frame(host, profile, input + 6, peer_ip, dport, sport, flow->server_seq, flow->client_next, 0x14u, 0, profile->ttl, profile->df_tcp, NULL, 0, NULL, 0, output);
        return *output_length ? LBR_REPLY : LBR_DROP;
    }
    
    if (frame_len > flow->request_len)
    {
        *output_length = build_tcp_frame(host, profile, input + 6, peer_ip, dport, sport, flow->server_seq, flow->client_next, 0x10u, profile->win[0], profile->ttl, profile->df_tcp, NULL, 0, NULL, 0, output);
        return *output_length ? LBR_REPLY : LBR_DROP;
    }

    uint8_t reply_app[1400];
    bool close_after = false;
    size_t reply_len = handler == LBR_HANDLER_RDP && flow->rdp_negotiated
        ? lbr_rdp_exchange(population, flow, flow->request, flow->request_len, reply_app, sizeof reply_app, &close_after)
        : service_response(population, host, flow, handler, flow->request, flow->request_len, reply_app, sizeof reply_app, &close_after);

    if (handler == LBR_HANDLER_RDP && reply_len == 19 && !flow->rdp_negotiated) flow->rdp_negotiated = true;
    
    flow->request_len = 0;
    uint32_t send_seq = flow->server_seq;

    if (reply_len == 0 && close_after)
    {
        drop_flow(population, flow);
        *output_length = build_tcp_frame(host, profile, input + 6, peer_ip, dport, sport, send_seq, flow->client_next, 0x14u, 0, profile->ttl, profile->df_tcp, NULL, 0, NULL, 0, output);
        return *output_length ? LBR_REPLY : LBR_DROP;
    }

    uint8_t reply_flags = reply_len ? (close_after ? 0x19u : 0x18u) : 0x10u;
    flow->server_seq += (uint32_t)reply_len + (close_after ? 1u : 0u);

    if (close_after) drop_flow(population, flow);

    *output_length = build_tcp_frame(host, profile, input + 6, peer_ip, dport, sport, send_seq, flow->client_next, reply_flags, profile->win[0], profile->ttl, profile->df_tcp, NULL, 0, reply_len ? reply_app : NULL, reply_len, output);
    
    if (!close_after) remember_reply(flow, output, reply_len ? *output_length : 0, now_us);
    return *output_length ? LBR_REPLY : LBR_DROP;
}
