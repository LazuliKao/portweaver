#!/bin/sh
# Usage: sh tests/fw4-netns.sh /absolute/path/to/Linux-JSON+nftables-build
# Requires root, unshare, nft, iproute2 and the libnftables development symlink.
set -eu
if [ "${1:-}" != --inside ]; then
    exec unshare -mn --propagation private sh "$0" --inside "$(realpath "$1")"
fi
bin=$2
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /run
unset XDG_RUNTIME_DIR
nft -f - <<'NFT'
table inet fw4 {
 chain input_wan {}
 chain output_lan {}
 chain input { type filter hook input priority filter; policy drop; iifname "uplink0" jump input_wan comment "!fw4: Handle wan IPv4/IPv6 input traffic"; }
 chain output { type filter hook output priority filter; policy accept; oifname "inside0" ip daddr 10.0.0.0/24 jump output_lan comment "!fw4: Handle lan IPv4 output traffic"; }
 chain forward { type filter hook forward priority filter; policy drop; ct status dnat accept; }
 chain dstnat { type nat hook prerouting priority dstnat; }
 chain srcnat { type nat hook postrouting priority srcnat; masquerade; }
}
NFT
cd /tmp
lib=$(ldconfig -p | awk '/libnftables\.so\.1 / {print $NF; exit}')
ln -s "$lib" libnftables.so
cat >project.json <<'JSON'
{"use_nftables":true,"watch_config":false,"projects":[{"section_name":"web","target_address":"10.0.0.2","family":"ipv4","listen_port":4200,"target_port":80,"protocol":"tcp","preserve_source_ip":true,"enable_app_forward":false,"enable_firewall_stats":true}]}
JSON
run() {
    "$bin" -c project.json >daemon.log 2>&1 & pid=$!
    for i in $(seq 1 50); do
        grep -q 'PortWeaver started successfully' daemon.log && break
        kill -0 "$pid" 2>/dev/null || break
        sleep .1
    done
    kill -TERM "$pid" 2>/dev/null || :
    wait "$pid" || :
    cat daemon.log
}
run
nft list table inet fw4 >before
grep 'ct original proto-dst 4200' before | grep 'dport 80' | grep 'inside0' | grep 'accept' >/dev/null
grep 'tcp dport 4200.*dnat ip to 10.0.0.2:80' before >/dev/null
grep 'portweaver:v1:local-guard' before >/dev/null
run
nft list table inet fw4 | cmp before -
# A rejected replacement must not remove the working generation.
sed -i 's/"family":"ipv4"/"src_zone":["missing"],"family":"ipv4"/' project.json
run
grep -q ZoneNotDispatched daemon.log
nft list table inet fw4 | cmp before -
echo 'fw4 namespace checks passed'
