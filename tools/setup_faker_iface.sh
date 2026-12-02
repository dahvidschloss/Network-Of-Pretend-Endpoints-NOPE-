#!/bin/sh
# Prepare a dedicated addressless LBR faker interface (safe alongside a same-CIDR control NIC).
set -eu

if [ "$#" -ne 2 ]; then
    echo "Usage: $0 <faker-interface> <control-interface>" >&2
    exit 2
fi

IFACE="$1"
CONTROL="$2"
for name in "$IFACE" "$CONTROL"; do
    case "$name" in ''|*[!a-zA-Z0-9_.-]*) echo "invalid interface name" >&2; exit 1;; esac
done
if [ "$IFACE" = "$CONTROL" ]; then
    echo "faker and control interfaces must differ" >&2
    exit 1
fi
if [ ! -d "/sys/class/net/$IFACE" ] || [ ! -d "/sys/class/net/$CONTROL" ]; then
    echo "faker or control interface not found" >&2
    exit 1
fi
addresses=$(ip -o -4 addr show dev "$IFACE") || exit 1
routes=$(ip -o -4 route show table all dev "$IFACE") || exit 1
global_ipv6=$(ip -o -6 addr show dev "$IFACE" scope global) || exit 1
if [ -n "$addresses" ] || [ -n "$routes" ] || [ -n "$global_ipv6" ]; then
    echo "faker interface has an address or IPv4 route; refusing to change it" >&2
    exit 1
fi

# Stop any DHCP client accidentally started on the faker interface only.
if [ -f "/var/run/udhcpc.$IFACE.pid" ]; then
    kill "$(cat "/var/run/udhcpc.$IFACE.pid")" 2>/dev/null || true
fi

sysctl -qw "net.ipv6.conf.$IFACE.disable_ipv6=1"
sysctl -qw "net.ipv4.conf.$IFACE.rp_filter=1"
sysctl -qw "net.ipv4.conf.$IFACE.arp_ignore=2"
sysctl -qw "net.ipv4.conf.$IFACE.arp_announce=2"
ip link set dev "$IFACE" up
echo "faker interface ready: $IFACE (addressless, disable_ipv6=1, rp_filter=1, arp_ignore=2)"
