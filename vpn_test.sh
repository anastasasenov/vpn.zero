#!/usr/bin/env bash
set -u

IFACE="${1:-tun0}"
TARGET_IP="${2:-}"
COUNT="${3:-20}"
IPERF_PORT="${4:-5201}"

usage() {
    echo "Using: $0 [interface] <IP_of_remote_machine_via_VPN> [number_of_pings] [iperf_port]"
    echo "Example: $0 tun0 10.99.0.2 30 5201"
    exit 1
}

if [[ -z "$TARGET_IP" ]]; then
    usage
fi

echo "VPN Tunnel Test ($IFACE -> $TARGET_IP) "
echo "Begin: $(date '+%Y-%m-%d %H:%M:%S')"
echo

echo "* Interface check '$IFACE'..."
if ! ip link show "$IFACE" >/dev/null 2>&1; then
    echo "ERROR: Interface '$IFACE' does not exist."
    exit 2
fi

STATE=$(ip -br link show "$IFACE" | awk '{print $2}')
LOCAL_ADDRS=$(ip -br addr show "$IFACE" | awk '{$1=$2=""; print $0}' | xargs)
echo "Status: ${STATE:-UNKNOWN} | Local addresses: ${LOCAL_ADDRS:-NONE}"

echo
echo "* Check route to $TARGET_IP..."
ROUTE_INFO=$(ip route get "$TARGET_IP" 2>/dev/null || true)
if [[ -z "$ROUTE_INFO" ]]; then
    echo "WARNING: No route found to $TARGET_IP."
else
    echo "$ROUTE_INFO"
    if ! echo "$ROUTE_INFO" | grep -q "dev $IFACE"; then
        echo "WARNING: Traffic to $TARGET_IP does not pass through '$IFACE'!"
    fi
fi

echo
echo "* Ping test through '$IFACE' ($COUNT packets to $TARGET_IP)..."
PING_OUT=$(ping -I "$IFACE" -c "$COUNT" -W 2 "$TARGET_IP" 2>&1) || true
echo "$PING_OUT" | tail -n 3

LOSS=$(echo "$PING_OUT" | grep -oE '[0-9]+(\.[0-9]+)?% packet loss' || echo "N/A")
RTT=$(echo "$PING_OUT" | awk -F'/' '/rtt|round-trip/ {print "min=" $4 "ms avg=" $5 "ms max=" $6 "ms mdev=" $7}')
echo "SUMMARY: Loss = $LOSS | ${RTT:-RTT inaccessible}"

echo
echo "* Throughput Test (iperf3)..."
if command -v iperf3 >/dev/null 2>&1; then
    if timeout 2 bash -c "</dev/tcp/$TARGET_IP/$IPERF_PORT" 2>/dev/null; then
        iperf3 -c "$TARGET_IP" -p "$IPERF_PORT" --bind-dev "$IFACE" -t 10
    else
        echo "iperf3 skipping: the remote machine is not listening on $TARGET_IP:$IPERF_PORT."
        echo "On the opposite machine, launch: iperf3 -s -p $IPERF_PORT -B $TARGET_IP"
    fi
else
    echo "iperf3 is not installed. (Optional: sudo apt install iperf3 / dnf install iperf3)"
fi

echo
echo "End: $(date '+%Y-%m-%d %H:%M:%S')"
