#!/bin/sh
set -eu

while [ "$#" -gt 0 ]; do
    vlan=$1
    gateway=$2
    shift 2
    if ! ip link show dev "eth1.$vlan" >/dev/null 2>&1; then
        ip link add link eth1 name "eth1.$vlan" type vlan id "$vlan"
    fi
    ip link set dev "eth1.$vlan" up
    ip address replace "$gateway" dev "eth1.$vlan"
done
nft -c -f /condonet/expanded.nft
nft -f /condonet/expanded.nft
