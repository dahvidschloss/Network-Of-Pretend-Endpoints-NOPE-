#include "lbr.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <ifaddrs.h>
#include <inttypes.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/rtnetlink.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stopping;

static void stop(int signal_number)
{
    (void)signal_number;
    stopping = 1;
}

static uint64_t microseconds(void)
{
    struct timespec time;
    if (clock_gettime(CLOCK_MONOTONIC, &time) != 0) 
    {
        perror("clock_gettime");
        stopping = 1;
        return 0;
    }
    return (uint64_t)time.tv_sec * UINT64_C(1000000) + (uint64_t)time.tv_nsec / 1000u;
}

static uint64_t milliseconds(void)
{
    return microseconds() / 1000u;
}

// Read a single unsigned sysctl value for a network interface.
static bool setting(const char *family, const char *interface, const char *key, unsigned *value)
{
    char path[128], extra;
    snprintf(path, sizeof path, "/proc/sys/net/%s/conf/%s/%s", family, interface, key);
    FILE *file = fopen(path, "r");
    if (!file) 
    { 
        perror(path); 
        return false; 
    }

    int fields = fscanf(file, "%u %c", value, &extra);
    bool ok = fields == 1 && !ferror(file);
    fclose(file);
    if (!ok) fprintf(stderr, "cannot read interface setting: %s\n", path);
    return ok;
}

// Verify the exercise interface is standalone with no bridge, bond, upper, or lower links.
static bool dedicated_link(const char *interface)
{
    char path[64];
    snprintf(path, sizeof path, "/sys/class/net/%s", interface);
    DIR *directory = opendir(path);
    if (!directory) { perror(path); return false; }
    bool ok = true;
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(directory))) 
    {
        const char *name = entry->d_name;
        if (strcmp(name, "master") == 0 || 
            strcmp(name, "bridge") == 0 || 
            strcmp(name, "bonding") == 0 ||
            strncmp(name, "upper_", 6) == 0 || 
            strncmp(name, "lower_", 6) == 0)
            ok = false;
    }

    if (errno) 
    { 
        perror("interface topology"); 
        ok = false; 
    }

    closedir(directory);
    if (!ok) fprintf(stderr, "exercise interface must be a dedicated link without master, upper or lower devices\n");
    return ok;
}


static bool kernel_routes_clear(unsigned index)
{
    // rp_filter can admit host traffic if a reverse route uses this addressless interface.
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) 
    { 
        perror("route socket"); 
        return false; 
    }

    struct timeval timeout = {0, 100000};
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    struct { struct nlmsghdr header; struct rtmsg route; } request = {0};
    
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof request.route);
    request.header.nlmsg_type = RTM_GETROUTE;
    request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.header.nlmsg_seq = 1;
    request.route.rtm_family = AF_INET;
    
    bool ok = false;
    
    // Apply a receive timeout and request the kernel IPv4 routing table dump.
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) != 0 ||
        sendto(fd, &request, request.header.nlmsg_len, 0, (struct sockaddr *)&kernel, sizeof kernel) < 0)
        goto done;
        
    for (unsigned batch = 0; batch < 64; ++batch) 
    {
        // Align the raw receive buffer for safe netlink header traversal.
        union { struct nlmsghdr alignment; unsigned char bytes[8192]; } buffer;
        struct sockaddr_nl source = {0};
    
        socklen_t source_size = sizeof source;
    
        ssize_t length = recvfrom(fd, buffer.bytes, sizeof buffer.bytes, MSG_TRUNC, (struct sockaddr *)&source, &source_size);
    
        if (length <= 0 || (size_t)length > sizeof buffer.bytes || source.nl_pid != 0) goto done;
        
        // Walk each netlink message in the received route dump batch.
        int remaining = (int)length;
        for (struct nlmsghdr *h = (struct nlmsghdr *)buffer.bytes; NLMSG_OK(h, remaining); h = NLMSG_NEXT(h, remaining)) 
        {
            if (h->nlmsg_seq != 1 || (h->nlmsg_flags & NLM_F_DUMP_INTR)) goto done;
            if (h->nlmsg_type == NLMSG_DONE) 
            {
                if (h->nlmsg_len >= NLMSG_LENGTH(sizeof(int))) 
                {
                    int error;
                    memcpy(&error, NLMSG_DATA(h), sizeof error);
                    if (error) goto done;
                }
                ok = true;
                goto done;
            }

            // Abort on unexpected netlink message types or truncated route headers.
            if (h->nlmsg_type != RTM_NEWROUTE || h->nlmsg_len < NLMSG_LENGTH(sizeof(struct rtmsg))) goto done;
            
            const struct rtmsg *route = NLMSG_DATA(h);
            if (route->rtm_family != AF_INET) goto done;
            
            // Inspect route attributes to reject routes using the exercise interface.
            int attributes = RTM_PAYLOAD(h);
            for (struct rtattr *a = RTM_RTA(route); RTA_OK(a, attributes); a = RTA_NEXT(a, attributes)) 
            {
                if (a->rta_type == RTA_OIF) 
                {
                    unsigned output;
                    if (RTA_PAYLOAD(a) != sizeof output) goto done;
                    memcpy(&output, RTA_DATA(a), sizeof output);
                    if (output == index) goto done;
                }
                // shortcut: complex next-hop objects are unsupported; add resolved checks when required by deployment.
                if (a->rta_type == RTA_MULTIPATH || a->rta_type == RTA_NH_ID) goto done;
            }
            if (attributes != 0) goto done;
        }
        if (remaining != 0) goto done;
    }
done:
    close(fd);
    if (!ok) fprintf(stderr, "unsafe or unreadable IPv4 routes: no exercise-interface route or complex next hops allowed\n");
    return ok;
}

// Verify interface isolation, sysctls, link state, and host IP/MAC non-overlap.
static bool usable(const struct lbr_population *population, size_t segment_index, unsigned index)
{
    const struct lbr_config *config = population->segment_count ? &population->segments[segment_index].binding : &population->binding;
    unsigned control = if_nametoindex(config->control_interface);
    if (index == 0 || 
        if_nametoindex(config->interface) != index ||
        control == 0 || 
        control == index) 
    {
        fprintf(stderr, "interfaces missing, changed, or shared with control\n");
        return false;
    }
    
    unsigned ipv6, rp_all, rp_interface, arp_all, arp_interface;
    if (!setting("ipv6", config->interface, "disable_ipv6", &ipv6) || ipv6 != 1) 
    {
        fprintf(stderr, "exercise interface requires disable_ipv6=1\n");
        return false;
    }

    if (!setting("ipv4", "all", "rp_filter", &rp_all) ||
        !setting("ipv4", config->interface, "rp_filter", &rp_interface) || 
        rp_all > 2 || 
        rp_interface > 2 || 
        (rp_all == 0 && rp_interface == 0)) 
    {
        fprintf(stderr, "exercise interface requires effective rp_filter=1 or 2\n");
        return false;
    }
    unsigned effective_rp = rp_all > rp_interface ? rp_all : rp_interface;
    
    if (!dedicated_link(config->interface)) return false;
    
    // Open a control socket to query interface flags, MAC address, and MTU.
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) 
    { 
        perror("interface socket"); 
        return false; 
    }

    struct ifreq request = {0};
    memcpy(request.ifr_name, config->interface, strlen(config->interface) + 1);
    
    bool ok = false, shared_subnet = false;
    if (ioctl(fd, SIOCGIFFLAGS, &request) != 0 || !(request.ifr_flags & IFF_UP) || (request.ifr_flags & IFF_LOOPBACK)) goto done;

    // Require an Ethernet NIC whose hardware MAC does not match the legacy decoy MAC.
    if (ioctl(fd, SIOCGIFHWADDR, &request) != 0 ||
        request.ifr_hwaddr.sa_family != ARPHRD_ETHER ||
        memcmp(request.ifr_hwaddr.sa_data, config->mac, 6) == 0)
        goto done;
        
    // Ensure no generated decoy MAC collides with the host NIC's hardware MAC.
    for (size_t i = 0; i < population->count; ++i)
        if (memcmp(request.ifr_hwaddr.sa_data, population->hosts[i].mac, 6) == 0) 
        goto done;
    
    if (ioctl(fd, SIOCGIFMTU, &request) != 0 || request.ifr_mtu < 1500)
        goto done;

    struct ifaddrs *addresses = NULL;
    if (getifaddrs(&addresses) != 0) goto done;
    
    ok = true;
    
    // Check all host interface addresses for exercise-link IPs or subnet conflicts.
    for (const struct ifaddrs *a = addresses; a; a = a->ifa_next) 
    {
        if (!a->ifa_addr) continue;
    
        if (a->ifa_addr->sa_family == AF_INET6 && strcmp(a->ifa_name, config->interface) == 0) ok = false;
    
        if (a->ifa_addr->sa_family != AF_INET) continue;
    
        uint32_t ip = ntohl(((const struct sockaddr_in *)a->ifa_addr)->sin_addr.s_addr);
        if (strcmp(a->ifa_name, config->interface) == 0 || ip == config->ip) ok = false;

        for (size_t i = 0; i < population->count; ++i)
            if (ip == population->hosts[i].ip) ok = false;
    
        // Verify other host interfaces only share the exercise CIDR when explicitly excluded.
        if (strcmp(a->ifa_name, config->interface) != 0) 
        {
            if (!a->ifa_netmask || a->ifa_netmask->sa_family != AF_INET) 
            {
                ok = false;
                continue;
            }

            uint32_t mask = ntohl(((const struct sockaddr_in *)a->ifa_netmask)->sin_addr.s_addr);
            uint32_t exercise_mask = ~(UINT32_MAX >> config->prefix);
            if ((ip & exercise_mask) == config->network || (config->network & mask) == (ip & mask)) 
            {
                bool excluded = false;
                for (size_t i = 0; i < config->exclusion_count; ++i)
                    if (config->exclusions[i] == ip) excluded = true;

                // Allow a second NIC on the same CIDR when its host IP is excluded and the faker port blocks ARP/RP leaks.
                if ((ip & exercise_mask) != config->network || !excluded) 
                {
                    fprintf(stderr, "host and exercise IPv4 subnets overlap on %s without excluded host IP\n", a->ifa_name);
                    ok = false;
                }
                shared_subnet = true;
            }
        }
    }
    
    freeifaddrs(addresses);
    
    // Require strict rp_filter and arp_ignore when another host NIC shares the exercise CIDR.
    if (ok && shared_subnet) 
    {
        if (!setting("ipv4", "all", "arp_ignore", &arp_all) ||
            !setting("ipv4", config->interface, "arp_ignore", &arp_interface) ||
            arp_all > 8 ||
            arp_interface > 8 ||
            effective_rp != 1 ||
            (arp_all == 0 && arp_interface == 0)) 
        {
            fprintf(stderr, "host and exercise IPv4 subnets overlap: shared-CIDR faker interface requires effective rp_filter=1 and arp_ignore>=1\n");
            ok = false;
        }
    }
done:
    close(fd);
    if (!ok)
        fprintf(stderr, "exercise interface must be up Ethernet, MTU >=1500, without IPv4/IPv6; decoy IP/MAC must not belong to this Linux host\n");
    return ok && kernel_routes_clear(index);
}

static int packet_socket(unsigned index)
{
    int fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

    // Fail early when raw packet socket privileges are unavailable.
    if (fd < 0) 
    { 
        perror("packet socket (requires CAP_NET_RAW)"); 
        return -1; 
    }

    // Prepare socket buffer sizes, promiscuous membership, and interface bind parameters.
    int buffer = 65536, enabled = 1;
    struct packet_mreq membership = {0};
    membership.mr_ifindex = (int)index;
    membership.mr_type = PACKET_MR_PROMISC;
    struct sockaddr_ll address = {0};
    address.sll_family = AF_PACKET;
    address.sll_protocol = htons(ETH_P_ALL);
    address.sll_ifindex = (int)index;

    // Configure auxiliary packet metadata, promiscuous capture, and interface binding.
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buffer, sizeof buffer) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buffer, sizeof buffer) != 0 ||
        setsockopt(fd, SOL_PACKET, PACKET_AUXDATA, &enabled, sizeof enabled) != 0 ||
        setsockopt(fd, SOL_PACKET, PACKET_IGNORE_OUTGOING, &enabled, sizeof enabled) != 0 ||
        setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &membership, sizeof membership) != 0 ||
        bind(fd, (struct sockaddr *)&address, sizeof address) != 0) 
    {
        perror("packet socket setup");
        close(fd);
        return -1;
    }
    return fd;
}

// Format and emit a structured packet activity log entry.
static void activity(struct lbr_log *log, const struct lbr_population *population, size_t host, const struct lbr_event *event, const char *action, size_t bytes)
{
    static const char *const protocols[] = {"none", "arp", "icmp", "tcp", "udp"};
    char source[16], target[16], line[LBR_LOG_LINE];
    struct in_addr address = {htonl(event->source)};
    inet_ntop(AF_INET, &address, source, sizeof source);
    address.s_addr = htonl(population->hosts[host].ip);
    inet_ntop(AF_INET, &address, target, sizeof target);
    
    const struct lbr_host *identity = &population->hosts[host];
    const char *segment = population->segment_count ? population->segments[identity->segment_index].id : population->segment;
    snprintf(line, sizeof line, "event=packet_activity segment=%s host=h%04u source=%s:%u target=%s:%u protocol=%s flags=0x%02x action=%s reply_bytes=%zu",
             segment, identity->local_index, source, event->source_port, target, event->destination_port,
             protocols[event->protocol], event->flags, action, bytes);
    
    lbr_log_send(log, line);
}

static bool send_frame(int fd, unsigned index, const uint8_t *frame, size_t length)
{
    struct sockaddr_ll destination = {0};
    destination.sll_family = AF_PACKET;
    destination.sll_ifindex = (int)index;
    destination.sll_halen = 6;
    destination.sll_protocol = htons(lbr_get16be(frame + 12));
    memcpy(destination.sll_addr, frame, 6);
    return sendto(fd, frame, length, MSG_DONTWAIT, (struct sockaddr *)&destination, sizeof destination) == (ssize_t)length;
}

static int run(struct lbr_population *population, bool legacy)
{
    const struct lbr_config *config = &population->binding;
    size_t segment_count = population->segment_count ? population->segment_count : 1;
    unsigned indexes[LBR_SEGMENTS_MAX] = {0};
    int fds[LBR_SEGMENTS_MAX];
    unsigned socket_indexes[LBR_SEGMENTS_MAX];
    size_t segment_socket[LBR_SEGMENTS_MAX], socket_count = 0;
    for (size_t s = 0; s < segment_count; ++s)
    {
        const struct lbr_config *binding = population->segment_count ? &population->segments[s].binding : config;
        indexes[s] = if_nametoindex(binding->interface);
        if (!usable(population, s, indexes[s])) return 1;
        size_t socket = 0;
        while (socket < socket_count && socket_indexes[socket] != indexes[s]) ++socket;
        if (socket == socket_count) socket_indexes[socket_count++] = indexes[s];
        segment_socket[s] = socket;
    }

    struct sigaction action = {0};
    action.sa_handler = stop;
    sigemptyset(&action.sa_mask);

    if (sigaction(SIGINT, &action, NULL) != 0 || sigaction(SIGTERM, &action, NULL) != 0) 
    {
        perror("sigaction");
        return 1;
    }

    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) 
    { 
        perror("SIGPIPE"); 
        return 1; 
    }
    // Initialize the async logger state with inactive file descriptor and child PID.
    struct lbr_log log = {.fd = -1, .pid = -1};
    if (!legacy && !lbr_log_start(&log, population)) return 1;
    
    for (size_t s = 0; s < socket_count; ++s)
    {
        fds[s] = packet_socket(socket_indexes[s]);
        if (fds[s] < 0)
        {
            for (size_t prior = 0; prior < s; ++prior) close(fds[prior]);
            lbr_log_stop(&log);
            return 1;
        }
    }

    const char *ready_fd = getenv("LBR_READY_FD");
    if (ready_fd)
    {
        char *end = NULL;
        long value = strtol(ready_fd, &end, 10);
        if (end != ready_fd && *end == '\0' && value >= 3 && value <= 1024)
        {
            int signal_fd = (int)value;
            (void)write(signal_fd, "R", 1);
            close(signal_fd);
        }
    }

    // Initialize packet counters, protocol rate limiters, timers, and frame buffers.
    uint64_t received = 0, sent = 0, dropped = 0, limited = 0, send_errors = 0;
    uint64_t ignored = 0, tcp_observed = 0, udp_observed = 0, event_suppressed = 0;
    size_t active = population->count;
    struct lbr_limiter limiter = {milliseconds(), LBR_RATE};
    struct lbr_limiter arp_limiter = limiter;
    struct lbr_limiter tcp_limiter = {limiter.updated_ms, LBR_TCP_RATE};
    const char *profile_label = population->profile_count > 1 ? "mixed" :
                                population->profiles[0].active ? population->profiles[0].id : "generic_arp_icmp";
    bool profiled = false;
    for (size_t p = 0; p < population->profile_count; ++p)
        if (population->profiles[p].active) profiled = true;
    uint64_t checked = limiter.updated_ms;
    uint64_t last_status = checked, event_second = checked / 1000;
    unsigned events = 0;
    uint8_t input[LBR_FRAME_MAX], output[LBR_FRAME_MAX];
    int status = 0;
    size_t next_segment = 0;

    if (legacy) puts("ready: one untagged ARP/ICMP identity; no TCP or device profile");
    // Print the startup readiness summary for a configured population.
    else 
    {
        for (size_t s = 0; s < segment_count; ++s)
        {
            const struct lbr_segment *segment = &population->segments[s];
            struct in_addr network = {htonl(segment->binding.network)};
            char subnet[16];
            inet_ntop(AF_INET, &network, subnet, sizeof subnet);
            printf("ready: instance=%s segment=%s subnet=%s/%u interface=%s hosts=%zu profile=%s log=%s\n",
                   population->instance, segment->id, subnet, segment->binding.prefix, segment->binding.interface,
                   segment->host_count, profile_label, population->log_file[0] ? population->log_file : "console_only");
        }
    }

    fflush(stdout);
    
    // Emit the initial ready event to the structured log in population mode.
    if (!legacy) 
    {
        char line[LBR_LOG_LINE];
        snprintf(line, sizeof line, "event=ready instance=%s segments=%zu configured=%zu active=%zu profile=%s",
                 population->instance, segment_count, population->count, active, profile_label);
        lbr_log_send(&log, line);
    }

    while (!stopping) 
    {
        uint64_t now = milliseconds();
        if (now - checked >= 1000) 
        {
            for (size_t s = 0; s < segment_count; ++s)
                if (!usable(population, s, indexes[s])) { status = 1; break; }
            if (status) break;
            checked = now;
        }

        // Periodically log cumulative packet, rate-limit, and drop counters.
        if (!legacy && now - last_status >= (uint64_t)population->status_seconds * 1000) 
        {
            char line[LBR_LOG_LINE];
            snprintf(line, sizeof line, "event=status segments=%zu configured=%zu active=%zu received=%" PRIu64
                     " sent=%" PRIu64 " dropped=%" PRIu64 " ignored=%" PRIu64 " limited=%" PRIu64
                     " tcp_observed=%" PRIu64 " udp_observed=%" PRIu64 " event_suppressed=%" PRIu64 " log_dropped=%" PRIu64,
                     segment_count, population->count, active, received, sent, dropped, ignored, limited,
                     tcp_observed, udp_observed, event_suppressed, log.dropped);
            lbr_log_send(&log, line);
            last_status = now;
        }

        // Retransmit a due unacknowledged TCP frame within the TCP rate limit.
        size_t retry_length, retry_flow;
        uint64_t retry_now = microseconds();
        if (profiled && lbr_profile_retry(population, retry_now, output, &retry_length, &retry_flow))
        {
            bool allowed = lbr_allow_rate(&tcp_limiter, retry_now / 1000u, LBR_TCP_RATE);
            size_t retry_segment = population->hosts[population->flows[retry_flow].host_index].segment_index;
            bool transmitted = allowed && send_frame(fds[segment_socket[retry_segment]], indexes[retry_segment], output, retry_length);
            lbr_profile_retry_result(population, retry_flow, retry_now, transmitted);
            if (transmitted) ++sent;
            else if (allowed) ++send_errors;
            else ++limited;
        }

        // Wait for incoming frames while waking up in time for health checks and TCP retries.
        struct pollfd watched[LBR_SEGMENTS_MAX];
        for (size_t s = 0; s < socket_count; ++s) watched[s] = (struct pollfd){fds[s], POLLIN, 0};
        now = milliseconds();
        uint64_t elapsed = now - checked;
        int timeout = elapsed >= 1000 ? 0 : (int)(1000 - elapsed);
        if (profiled && timeout > 50) timeout = 50;
        int ready = poll(watched, socket_count, timeout);
        if (ready < 0) 
        {
            if (errno == EINTR) continue;
            perror("poll"); 
            status = 1; 
            break;
        }

        if (ready == 0) continue;
        
        size_t socket_index = socket_count;
        for (size_t offset = 0; offset < socket_count; ++offset)
        {
            size_t candidate = (next_segment + offset) % socket_count;
            if (watched[candidate].revents) { socket_index = candidate; break; }
        }
        if (socket_index == socket_count) continue;
        next_segment = (socket_index + 1) % socket_count;
        if (watched[socket_index].revents & (POLLERR | POLLHUP | POLLNVAL))
        {
            fprintf(stderr, "packet socket unavailable\n"); 
            status = 1; 
            break;
        }

        int fd = fds[socket_index];
        unsigned index = socket_indexes[socket_index];
        struct sockaddr_ll source = {0};
        struct iovec iov = {input, sizeof input};
        
        // Align ancillary control storage for reading packet auxiliary metadata.
        union 
        {
            struct cmsghdr alignment;
            unsigned char bytes[CMSG_SPACE(sizeof(struct tpacket_auxdata))];
        } ancillary;

        // Bind source address, frame buffer, and ancillary buffer into the recvmsg header.
        struct msghdr message = {0};
        message.msg_name = &source;
        message.msg_namelen = sizeof source;
        message.msg_iov = &iov;
        message.msg_iovlen = 1;
        message.msg_control = ancillary.bytes;
        message.msg_controllen = sizeof ancillary.bytes;
        
        ssize_t length = recvmsg(fd, &message, MSG_TRUNC);
        if (length < 0) 
        {
            if (errno == EAGAIN || errno == EINTR) continue;
            perror("recvmsg"); 
            status = 1; 
            break;
        }
        
        ++received;
        bool tagged = false, csum_partial = false;
        
        // Extract VLAN tag and partial-checksum flags from packet auxiliary metadata.
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&message); c; c = CMSG_NXTHDR(&message, c)) 
        {
            if (c->cmsg_level == SOL_PACKET && c->cmsg_type == PACKET_AUXDATA && c->cmsg_len >= CMSG_LEN(sizeof(struct tpacket_auxdata))) 
            {
                struct tpacket_auxdata aux;
                memcpy(&aux, CMSG_DATA(c), sizeof aux);
                tagged = (aux.tp_status & TP_STATUS_VLAN_VALID) != 0;
                csum_partial = (aux.tp_status & TP_STATUS_CSUMNOTREADY) != 0;
            }
        }

        // VLAN offload can remove a tag from the bytes but leave it in metadata.
        if ((message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) || 
            tagged ||
            source.sll_ifindex != (int)index || 
            source.sll_hatype != ARPHRD_ETHER ||
            source.sll_pkttype == PACKET_OUTGOING || 
            (size_t)length > sizeof input) 
        {
            ++dropped;
            continue;
        }

        size_t output_length;
        size_t host;
        struct lbr_event observed;
        uint64_t packet_us = microseconds();
        enum lbr_result result = LBR_DROP;
        for (size_t s = 0; s < segment_count; ++s)
        {
            if (segment_socket[s] != socket_index) continue;
            result = lbr_dispatch_segment_time(population, s, input, (size_t)length, packet_us,
                                               csum_partial, output, &output_length, &host, &observed);
            if (host != SIZE_MAX) break;
        }
        if (result == LBR_CONFLICT) 
        {
            population->hosts[host].enabled = false;
            --active;
            if (!legacy) activity(&log, population, host, &observed, "disabled_address_conflict", 0);
            if (legacy || active == 0) 
            {
                fprintf(stderr, "address conflict observed: stopping decoy\n");
                status = 3;
                break;
            }
            continue;
        }

        bool report = false;
        
        if (!legacy && observed.protocol != LBR_NONE) 
        {
            if (now / 1000 != event_second) 
            { 
                event_second = now / 1000;
                events = 0; 
            }
            if (events < population->events_per_second) 
            { 
                ++events; 
                report = true; 
            }
            else ++event_suppressed;
        }
        if (observed.protocol == LBR_TCP) ++tcp_observed;
        if (observed.protocol == LBR_UDP) ++udp_observed;

        if (result != LBR_REPLY) 
        {
            if (observed.protocol == LBR_NONE) ++dropped;
            else ++ignored;
            if (report)
            {
                const char *why = observed.protocol == LBR_ARP ? "ignored_address_probe" :
                                  (lbr_host_profile(population, host)->active ? "transport_no_reply" : "ignored_unsupported_transport");
                activity(&log, population, host, &observed, why, 0);
            }
            continue;
        }

        // Select the ARP, TCP, or default rate limiter for the outgoing reply.
        bool allowed;
        if (output[12] == 0x08 && output[13] == 0x06) allowed = lbr_allow(&arp_limiter, packet_us / 1000u);
        else if (observed.protocol == LBR_TCP) allowed = lbr_allow_rate(&tcp_limiter, packet_us / 1000u, LBR_TCP_RATE);
        else allowed = lbr_allow(&limiter, packet_us / 1000u);

        if (!allowed) 
        {
            ++limited;
            if (report) activity(&log, population, host, &observed, "rate_limited_no_reply", 0);
            continue;
        }

        if (!send_frame(fd, index, output, output_length))
        {
            ++send_errors;
            if (report) activity(&log, population, host, &observed, "send_failed", 0);
        } 
        else 
        {
            ++sent;
            if (report)
            {
                const char *what = observed.protocol == LBR_ARP ? "arp_reply_sent" :
                                   observed.protocol == LBR_TCP ? "tcp_reply_sent" :
                                   observed.protocol == LBR_UDP ? "udp_reply_sent" : "icmp_echo_reply_sent";
                activity(&log, population, host, &observed, what, output_length);
            }
        }
    }

    unsigned kernel_drops = 0;
    for (size_t s = 0; s < socket_count; ++s)
    {
        struct tpacket_stats statistics = {0};
        socklen_t size = sizeof statistics;
        if (getsockopt(fds[s], SOL_PACKET, PACKET_STATISTICS, &statistics, &size) != 0)
        {
            perror("packet statistics");
            status = 1;
        }
        kernel_drops += statistics.tp_drops;
        close(fds[s]);
    }
    if (!legacy) 
    {
        char line[LBR_LOG_LINE];
        snprintf(line, sizeof line, "event=stopped segments=%zu active=%zu configured=%zu status=%d log_dropped=%" PRIu64,
                 segment_count, active, population->count, status, log.dropped);
        lbr_log_send(&log, line);
    }

    lbr_log_stop(&log);
    fprintf(stderr, "received=%" PRIu64 " sent=%" PRIu64 " dropped=%" PRIu64
                    " limited=%" PRIu64 " send_errors=%" PRIu64 " kernel_drops=%u active=%zu ignored=%" PRIu64
                    " tcp_observed=%" PRIu64 " udp_observed=%" PRIu64 " event_suppressed=%" PRIu64 " log_dropped=%" PRIu64 "\n",
            received, sent, dropped, limited, send_errors, kernel_drops, active, ignored,
            tcp_observed, udp_observed, event_suppressed, log.dropped);
    return status;
}

int main(int argc, char **argv)
{
    if (argc > 1 && (strcmp(argv[1], "--serve") == 0 || strcmp(argv[1], "ctl") == 0))
        return lbr_control_main(argc, argv);
    if (argc == 2 && strcmp(argv[1], "--help") == 0) 
    {
        puts("Usage: lbr [--check] --interface NAME --control-interface NAME "
             "--cidr NETWORK/PREFIX --ip ADDRESS --mac LOCAL-UNICAST-MAC "
             "--exclude ADDRESS [--exclude ADDRESS ...]\n"
             "All values are explicit. --check validates arguments without opening sockets.\n"
             "Runtime requires an addressless dedicated link, disable_ipv6=1, and effective rp_filter=1 or 2. "
             "Legacy mode supports one untagged decoy.\n"
             "Population: lbr [--check|--inventory|--dns|--interfaces] --config FILE\n"
             "Population mode loads a discovery, workstation, or printer subnet and prints bounded activity/status logs.\n"
             "Management: lbr --serve --config FILE --socket PATH; lbr ctl health|inventory|get-config --socket PATH.\n"
             "Use lbr ctl enable|disable --revision HASH --socket PATH or lbr ctl apply FILE --revision HASH --socket PATH.");
        return 0;
    }

    bool inventory = argc > 1 && strcmp(argv[1], "--inventory") == 0;
    bool dns = argc > 1 && strcmp(argv[1], "--dns") == 0;
    bool interfaces = argc > 1 && strcmp(argv[1], "--interfaces") == 0;
    bool check = argc > 1 && strcmp(argv[1], "--check") == 0;
    if ((argc == 3 && strcmp(argv[1], "--config") == 0) || (argc == 4 && (check || inventory || dns || interfaces) && strcmp(argv[2], "--config") == 0)) 
    {
        struct lbr_population *population = calloc(1, sizeof *population);
        if (!population) 
        { 
            perror("population"); 
            return 1; 
        }
        char error[160];
        int result = 2;
        if (!lbr_load(argv[argc - 1], population, error, sizeof error)) fprintf(stderr, "configuration: %s\n", error);
        else if (inventory) result = lbr_inventory(population) ? 0 : 1;
        else if (dns) result = lbr_dns_export(population) ? 0 : 1;
        else if (interfaces)
        {
            for (size_t s = 0; s < population->segment_count; ++s)
            {
                const char *name = population->segments[s].binding.interface;
                bool seen = false;
                for (size_t prior = 0; prior < s; ++prior)
                    if (strcmp(name, population->segments[prior].binding.interface) == 0) seen = true;
                if (!seen) puts(name);
            }
            result = 0;
        }
        else if (check) 
        { 
            printf("valid: hosts=%zu; binding readiness not checked\n", population->count); 
            result = 0; 
        }
        else result = run(population, false);
        lbr_rdp_cleanup(population);
        free(population);
        return result;
    }

    if (check) 
    { 
        --argc; 
        ++argv; 
    }

    struct lbr_config config;
    char error[160];
    if (!lbr_parse(argc, argv, &config, error, sizeof error)) 
    {
        fprintf(stderr, "configuration: %s (see --help)\n", error);
        return 2;
    }

    if (check) 
    { 
        puts("valid: arguments only; binding readiness not checked"); 
        return 0; 
    }

    struct lbr_population *population = calloc(1, sizeof *population);
    if (!population) 
    { 
        perror("population"); 
        return 1; 
    }
    
    population->binding = config;
    population->count = 1;
    population->hosts[0].ip = config.ip;
    memcpy(population->hosts[0].mac, config.mac, 6);
    population->hosts[0].enabled = true;
    int result = run(population, true);
    lbr_rdp_cleanup(population);
    free(population);
    return result;
}
