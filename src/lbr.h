#ifndef LBR_H
#define LBR_H

#include <arpa/inet.h>
#include <net/if.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define LBR_FRAME_MAX 1514u
#define LBR_EXCLUSIONS_MAX 64u
#define LBR_RATE 100u
#define LBR_TCP_RATE 1000u
#define LBR_HOSTS_MAX 1024u
#define LBR_FLOWS_MAX 512u
#define LBR_TCP_REQUEST_MAX 2048u
#define LBR_CONFIG_MAX 65536u
#define LBR_LOG_LINE 512u
#define LBR_LOG_FILES_MAX 32u
#define LBR_PORTS_MAX 32u
#define LBR_GROUPS_MAX 64u
#define LBR_SEGMENTS_MAX 8u

enum lbr_port_state { LBR_PORT_CLOSED, LBR_PORT_OPEN, LBR_PORT_FILTERED };
enum lbr_handler { LBR_HANDLER_NONE, LBR_HANDLER_TCP_PROBE, LBR_HANDLER_RPC, LBR_HANDLER_NETBIOS_SESSION, LBR_HANDLER_SMB, LBR_HANDLER_RDP, LBR_HANDLER_NBSTAT, LBR_HANDLER_HP_HTTP, LBR_HANDLER_HP_PJL, LBR_HANDLER_IIS10_HTTP };
enum lbr_ip_id_mode { LBR_IP_ID_INCREMENT, LBR_IP_ID_BROKEN_INCREMENT, LBR_IP_ID_ZERO };

struct lbr_port_rule
{
    uint16_t port;
    bool udp;
    enum lbr_port_state state;
    enum lbr_handler handler;
};

// Token refill intervals must divide one second exactly.
_Static_assert(LBR_RATE > 0 && LBR_RATE <= 1000 && 1000 % LBR_RATE == 0, "reply rate must divide 1000 ms");
_Static_assert(LBR_TCP_RATE > 0 && LBR_TCP_RATE <= 1000 && 1000 % LBR_TCP_RATE == 0, "TCP reply rate must divide 1000 ms");


struct lbr_config
{
    char interface[IFNAMSIZ];
    char control_interface[IFNAMSIZ];
    uint32_t network;
    unsigned prefix;
    uint32_t ip;
    uint8_t mac[6];
    uint32_t exclusions[LBR_EXCLUSIONS_MAX];
    size_t exclusion_count;
};


enum lbr_result
{
    LBR_DROP,
    LBR_REPLY,
    LBR_CONFLICT
};

// Explicit millisecond time makes the token ceiling testable without sleeping.
struct lbr_limiter
{
    uint64_t updated_ms;
    unsigned tokens;
};

//short explain struct
struct lbr_tprobe
{
    bool reply;
    bool df;
    uint8_t ttl;
    uint16_t win;
    char seq;
    char ack;
    uint8_t flags;
};


struct lbr_profile
{
    bool active;
    char host_type[16];
    enum lbr_ip_id_mode ip_id_mode;
    uint32_t tcp_isn_rate_per_us;
    int32_t tcp_isn_jitter[6];
    uint32_t tcp_timestamp_tick_us;
    uint8_t ntlm_major;
    uint8_t ntlm_minor;
    uint16_t ntlm_build;
    bool ntlm_version_set;
    char id[64];
    char name[96];
    uint8_t ttl;
    bool df_tcp;
    bool df_icmp;
    bool df_icmp_same;
    bool icmp_echo_code_same;
    uint8_t icmp_echo_code;
    bool df_u1;
    bool u1_enabled;
    uint16_t u1_quote;
    uint16_t u1_quoted_ip_id;
    bool u1_zero_udp_checksum;
    bool ecn_enabled;
    char ecn_cc;
    uint16_t win[7];
    char ops[7][48];
    struct lbr_tprobe tprobes[8];
    struct lbr_port_rule ports[LBR_PORTS_MAX];
    size_t port_count;
};

struct lbr_flow
{
    bool used;
    uint8_t state;
    uint16_t host_index;
    uint32_t client_ip;
    uint16_t client_port;
    uint16_t server_port;
    uint32_t server_seq;
    uint32_t client_next;
    uint64_t updated_us;
    uint64_t retry_at_us;
    size_t request_len;
    size_t pending_len;
    uint8_t retries;
    bool rdp_negotiated;
    bool smb_311;
    uint8_t smb_preauth[64];
    void *rdp_tls;
    uint8_t request[LBR_TCP_REQUEST_MAX];
    uint8_t pending[LBR_FRAME_MAX];
};

struct lbr_host
{
    uint32_t ip;
    uint8_t mac[6];
    bool enabled;
    uint8_t profile_index;
    uint8_t segment_index;
    uint16_t local_index;
    uint16_t ip_id;
    uint32_t isn_counter;
    char hostname[16];
};

struct lbr_segment
{
    struct lbr_config binding;
    char id[33];
    char type[33];
    unsigned vlan_id;
    bool has_vlan_id;
    size_t first_host;
    size_t host_count;
};

struct lbr_population
{
    struct lbr_config binding;
    char instance[33];
    char segment[33];
    char segment_type[33];
    unsigned vlan_id;
    bool has_vlan_id;
    struct lbr_segment segments[LBR_SEGMENTS_MAX];
    size_t segment_count;
    char dns_domain[254];
    char netbios_domain[16];
    char log_file[512];
    size_t log_max_bytes;
    unsigned log_max_files;
    unsigned events_per_second;
    unsigned status_seconds;
    size_t count;
    struct lbr_host hosts[LBR_HOSTS_MAX];
    struct lbr_profile profiles[LBR_GROUPS_MAX];
    char group_ids[LBR_GROUPS_MAX][33];
    size_t profile_count;
    struct lbr_flow flows[LBR_FLOWS_MAX];
    void *rdp_tls_ctx;
    void *rdp_tls_key;
    void *rdp_certs[LBR_HOSTS_MAX];
    size_t rdp_tls_active;
};

static inline const struct lbr_profile *lbr_host_profile(const struct lbr_population *population, size_t host_index)
{
    return &population->profiles[population->hosts[host_index].profile_index];
}

enum lbr_protocol
{
    LBR_NONE,
    LBR_ARP,
    LBR_ICMP,
    LBR_TCP,
    LBR_UDP
};

struct lbr_event
{
    enum lbr_protocol protocol;
    uint32_t source;
    uint16_t source_port;
    uint16_t destination_port;
    uint8_t flags;
};

struct lbr_log
{
    int fd;
    int pid;
    uint64_t dropped;
};

// Read a 16-bit big-endian value from wire bytes.
static inline uint16_t lbr_get16be(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] << 8 | p[1]);
}

// Read a 32-bit big-endian value from wire bytes.
static inline uint32_t lbr_get32be(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

// Read a 16-bit little-endian value from wire bytes.
static inline uint16_t lbr_get16le(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[1] << 8 | p[0]);
}

// Read a 32-bit little-endian value from wire bytes.
static inline uint32_t lbr_get32le(const uint8_t *p)
{
    return (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | p[0];
}

// Read a 64-bit little-endian value from wire bytes.
static inline uint64_t lbr_get64le(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

// Write a 16-bit value in big-endian wire order.
static inline void lbr_put16be(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

// Write a 32-bit value in big-endian wire order.
static inline void lbr_put32be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

// Write a 16-bit value in little-endian wire order.
static inline void lbr_put16le(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

// Write a 32-bit value in little-endian wire order.
static inline void lbr_put32le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

// Write a 64-bit value in little-endian wire order.
static inline void lbr_put64le(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (i * 8));
}

// Parse a dotted-quad IPv4 string into a 32-bit host-order address.
static inline bool lbr_parse_ipv4(const char *text, uint32_t *value)
{
    struct in_addr addr;
    if (inet_pton(AF_INET, text, &addr) != 1) return false;
    *value = ntohl(addr.s_addr);
    return true;
}



uint16_t lbr_checksum(const uint8_t *data, size_t length);

// Compute the IPv4 pseudo-header TCP or UDP checksum.
static inline uint16_t lbr_transport_checksum(uint32_t src_ip, uint32_t dst_ip, uint8_t proto, const uint8_t *segment, size_t length)
{
    uint8_t pseudo[12] = {0};
    lbr_put32be(pseudo, src_ip);
    lbr_put32be(pseudo + 4, dst_ip);
    pseudo[9] = proto;
    lbr_put16be(pseudo + 10, (uint16_t)length);
    uint32_t sum = (uint16_t)~lbr_checksum(pseudo, sizeof pseudo) + (uint32_t)(uint16_t)~lbr_checksum(segment, length);
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    uint16_t res = (uint16_t)~sum;
    return (proto == 17 && res == 0) ? 0xffffu : res;
}

// Validate an incoming IPv4 TCP or UDP checksum, allowing unchecksummed UDP and partial-checksum seeds.
static inline bool lbr_transport_checksum_valid(uint32_t src_ip, uint32_t dst_ip, uint8_t proto, const uint8_t *segment, size_t length, uint16_t header_csum, bool csum_partial)
{
    if (proto == 17 && header_csum == 0) return true;
    uint8_t pseudo[12] = {0};
    lbr_put32be(pseudo, src_ip);
    lbr_put32be(pseudo + 4, dst_ip);
    pseudo[9] = proto;
    lbr_put16be(pseudo + 10, (uint16_t)length);
    uint16_t seed = (uint16_t)~lbr_checksum(pseudo, sizeof pseudo);
    uint32_t sum = seed + (uint32_t)(uint16_t)~lbr_checksum(segment, length);
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    return sum == 0xffffu || (csum_partial && header_csum == seed);
}


int lbr_control_main(int argc, char **argv);

enum lbr_result lbr_packet(const struct lbr_config *config, const uint8_t *input, size_t input_length, uint8_t output[LBR_FRAME_MAX], size_t *output_length);
enum lbr_port_state lbr_port_policy(const struct lbr_profile *profile, bool udp, uint16_t port);
enum lbr_handler lbr_port_handler(const struct lbr_profile *profile, bool udp, uint16_t port);
enum lbr_result lbr_packet_info(const struct lbr_config *config, const uint8_t *input, size_t input_length, uint8_t output[LBR_FRAME_MAX], size_t *output_length, struct lbr_event *event);
enum lbr_result lbr_dispatch(struct lbr_population *population, const uint8_t *input, size_t input_length, uint8_t output[LBR_FRAME_MAX], size_t *output_length, size_t *host, struct lbr_event *event);
enum lbr_result lbr_dispatch_time(struct lbr_population *population, const uint8_t *input, size_t input_length, uint64_t now_us, bool csum_partial, uint8_t output[LBR_FRAME_MAX], size_t *output_length, size_t *host, struct lbr_event *event);
enum lbr_result lbr_dispatch_segment_time(struct lbr_population *population, size_t segment_index, const uint8_t *input, size_t input_length, uint64_t now_us, bool csum_partial, uint8_t output[LBR_FRAME_MAX], size_t *output_length, size_t *host, struct lbr_event *event);
enum lbr_result lbr_profile_packet(struct lbr_population *population, size_t host_index, const uint8_t *input, size_t input_length, uint64_t now_us, bool csum_partial, uint8_t output[LBR_FRAME_MAX], size_t *output_length, struct lbr_event *event);

bool lbr_parse(int argc, char **argv, struct lbr_config *config, char *error, size_t error_size);
bool lbr_allow(struct lbr_limiter *limiter, uint64_t now_ms);
bool lbr_allow_rate(struct lbr_limiter *limiter, uint64_t now_ms, unsigned rate);
bool lbr_load(const char *path, struct lbr_population *population, char *error, size_t error_size);
bool lbr_inventory(const struct lbr_population *population);
bool lbr_dns_export(const struct lbr_population *population);
bool lbr_profile_load(const char *spec, struct lbr_profile *profile, char *error, size_t error_size);
bool lbr_profile_set_port(struct lbr_profile *profile, bool udp, uint16_t port, enum lbr_port_state state, const char *handler_name, bool replace);
bool lbr_profile_retry(struct lbr_population *population, uint64_t now_us, uint8_t output[LBR_FRAME_MAX], size_t *output_length, size_t *flow_index);
bool lbr_encode_tcp_options(const char *spec, uint32_t ts_val, uint32_t ts_ecr, uint8_t out[40], size_t *out_len);
bool lbr_log_start(struct lbr_log *log, const struct lbr_population *population);
bool lbr_log_send(struct lbr_log *log, const char *line);

size_t lbr_ntlm_challenge(const struct lbr_population *population, const struct lbr_host *host, uint8_t *out, size_t cap);
size_t lbr_nbstat_response(const struct lbr_population *population, const struct lbr_host *host, const uint8_t *udp_data, size_t udp_data_len, uint8_t *out, size_t out_cap);
size_t lbr_smb_response(const struct lbr_population *population, const struct lbr_host *host, struct lbr_flow *flow, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap, bool *close_after);
size_t lbr_netbios_session_response(const struct lbr_population *population, const struct lbr_host *host, struct lbr_flow *flow, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap, bool *close_after);
size_t lbr_rdp_handshake_response(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap, bool *close_after);
size_t lbr_rpc_response(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap, bool *close_after);
size_t lbr_http_frame_length(const uint8_t *in, size_t in_len);
size_t lbr_hp_http_response(const uint8_t *in, size_t in_len, uint8_t *out, size_t cap, bool *close_after);
size_t lbr_iis10_http_response(const uint8_t *in, size_t in_len, uint8_t *out, size_t cap, bool *close_after);
size_t lbr_hp_pjl_response(const uint8_t *in, size_t in_len, uint8_t *out, size_t cap, bool *close_after);
size_t lbr_rdp_exchange(struct lbr_population *population, struct lbr_flow *flow, const uint8_t *in, size_t in_len, uint8_t *out, size_t cap, bool *close_after);

void lbr_rdp_flow_close(struct lbr_population *population, struct lbr_flow *flow);
void lbr_rdp_cleanup(struct lbr_population *population);
void lbr_profile_retry_result(struct lbr_population *population, size_t flow_index, uint64_t now_us, bool sent);
void lbr_log_stop(struct lbr_log *log);

char *lbr_inventory_json(const struct lbr_population *population);

#endif
