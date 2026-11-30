#!/bin/sh
set -eu

role=$1
shift
if [ "$role" = floor ]; then
    sysctl -qw net.ipv6.conf.all.disable_ipv6=1
    if ! ip link show dev br0 >/dev/null 2>&1; then
        ip link add name br0 type bridge vlan_filtering 1 vlan_default_pvid 0
    fi
    ip link set dev br0 up
    ip link set dev eth1 master br0
    ip link set dev eth1 up
fi

while [ "$#" -gt 0 ]; do
    port=$1
    vlan=$2
    shift 2
    ip link set dev "$port" master br0
    ip link set dev "$port" up
    bridge vlan add dev eth1 vid "$vlan"
    if [ "$role" = floor ]; then
        bridge vlan add dev "$port" vid "$vlan" pvid untagged
    else
        bridge vlan add dev "$port" vid "$vlan"
    fi
done
