#!/bin/sh
# Run as Linux root with an x86-64 OpenWrt rootfs.tar.gz and UCI+nftables binary.
# Isolate mounts, network, and processes. Only the disposable tmpfs is modified.
set -eu
if [ "${1:-}" != --inside ]; then
    exec unshare -mnpf --mount-proc --propagation private sh "$0" --inside "$(realpath "$1")" "$(realpath "$2")"
fi
exec 3<"$2" 4<"$3"
unset XDG_RUNTIME_DIR
mount -t tmpfs tmpfs /tmp
r=/tmp/openwrt
mkdir "$r"
tar xzf - -C "$r" <&3
cat <&4 >"$r/bin/portweaver"
chmod +x "$r/bin/portweaver"
mount -t proc proc "$r/proc"
mount -t tmpfs tmpfs "$r/dev"
mknod -m 666 "$r/dev/null" c 1 3
mknod -m 444 "$r/dev/urandom" c 1 9
mkdir -p "$r/tmp/run/ubus" "$r/tmp/lock"
ln -s /proc/self/fd "$r/dev/fd"
ln -s /proc/self/fd/0 "$r/dev/stdin"
ln -s /proc/self/fd/1 "$r/dev/stdout"
ln -s /proc/self/fd/2 "$r/dev/stderr"
ow() { chroot "$r" /bin/busybox env PATH=/usr/sbin:/usr/bin:/sbin:/bin "$@"; }
# Two peers separated by the router namespace; no host routes are touched.
unshare -n sleep 300 & client=$!
unshare -n sleep 300 & server=$!
for peer in "$client" "$server"; do
    for n in $(seq 1 100); do [ "$(readlink /proc/$$/ns/net)" != "$(readlink /proc/$peer/ns/net)" ] && break; sleep .02; done
done
link() {
    ip link add "$1" type veth peer name peer0
    ip link set peer0 netns "$2"
    ip addr add "$3.1/24" dev "$1"; ip link set "$1" up
    nsenter -t "$2" -n ip addr add "$3.2/24" dev peer0
    nsenter -t "$2" -n ip link set peer0 up
    nsenter -t "$2" -n ip route add default via "$3.1"
}
link uplink0 "$client" 192.0.2
link inside0 "$server" 10.0.0
sysctl -qw net.ipv4.ip_forward=1
cat >"$r/etc/config/firewall" <<'CFG'
config defaults
 option input DROP
 option output ACCEPT
 option forward DROP
config zone
 option name wan
 list device uplink0
 option input DROP
 option output ACCEPT
 option forward DROP
config zone
 option name lan
 list device inside0
 option input ACCEPT
 option output ACCEPT
 option forward ACCEPT
 option masq 1
config rule
 option name PORTWEAVER_unrelated
 option src '*'
 option proto tcp
 option dest_port 4990
 option target ACCEPT
CFG
cat >"$r/etc/config/portweaver" <<'CFG'
config global 'global'
 option use_nftables 0
config project 'web'
 option listen_port 4200
 option target_address 10.0.0.2
 option target_port 80
 option family ipv4
 option protocol tcp
 option add_firewall_forward 1
 option open_firewall_port 1
 option enable_app_forward 0
 option preserve_source_ip 0
CFG
ow ubusd &
for n in $(seq 1 50); do [ ! -S "$r/var/run/ubus/ubus.sock" ] || break; sleep .1; done
ow fw4 start
start() {
    chroot "$r" /bin/portweaver >"$r/tmp/daemon.log" 2>&1 & pid=$!
    for n in $(seq 1 100); do grep -q 'PortWeaver started successfully' "$r/tmp/daemon.log" && break; sleep .05; done
    cat "$r/tmp/daemon.log"
    grep -q 'PortWeaver started successfully' "$r/tmp/daemon.log"
}
setmode() { ow uci set portweaver.global.use_nftables="$1"; ow uci commit portweaver; }
start
wait "$pid"
ow uci show firewall | grep -q "portweaver_project='web'"
nft list table inet fw4 | grep -q 'PORTWEAVER_4200'
setmode 1
ow uci set portweaver.web.preserve_source_ip=1; ow uci commit portweaver
nft add table inet portweaver
start
nft list table inet fw4 | grep -q 'portweaver:v1:'
if nft list tables | grep -q 'inet portweaver'; then exit 1; fi
if nft list table inet fw4 | grep -q 'PORTWEAVER_4200'; then exit 1; fi
if ow uci show firewall | grep -q portweaver_project; then exit 1; fi
nft list table inet fw4 | grep -q PORTWEAVER_unrelated
nsenter -t "$server" -n python3 -c 'import socket,sys; s=socket.socket(); s.bind(("10.0.0.2",80)); s.listen(); open(sys.argv[1],"w").close(); c,a=s.accept(); c.sendall(a[0].encode()); c.close()' "$r/tmp/ready" & listener=$!
for n in $(seq 1 100); do [ ! -e "$r/tmp/ready" ] || break; sleep .02; done
nsenter -t "$client" -n python3 -c 'import socket; s=socket.create_connection(("192.0.2.1",4200),3); assert s.recv(64)==b"192.0.2.2"'
wait "$listener"
ow fw4 reload
for n in $(seq 1 100); do nft list table inet fw4 | grep -q 'portweaver:v1:' && break; sleep .05; done
nft list table inet fw4 | grep -q 'portweaver:v1:'
setmode 0
# A UCI handoff must not silently drop a native source-preservation guarantee.
kill -HUP "$pid"
for n in $(seq 1 100); do grep -q SourcePreservationRequiresNativeFirewall "$r/tmp/daemon.log" && break; sleep .05; done
grep -q SourcePreservationRequiresNativeFirewall "$r/tmp/daemon.log"
if ow uci show firewall | grep -q portweaver_project; then exit 1; fi
nft list table inet fw4 | grep -q 'portweaver:v1:'
ow uci set portweaver.web.preserve_source_ip=0; ow uci commit portweaver
# Simulate a reload wrapper reporting success without changing the kernel.
mv "$r/etc/init.d/firewall" "$r/etc/init.d/real-firewall"
printf '#!/bin/sh\nexit 0\n' >"$r/etc/init.d/firewall"
chmod +x "$r/etc/init.d/firewall"
kill -HUP "$pid"
for n in $(seq 1 100); do grep -q NativeRulesStillActive "$r/tmp/daemon.log" && break; sleep .05; done
grep -q NativeRulesStillActive "$r/tmp/daemon.log"
nft list table inet fw4 | grep -q 'portweaver:v1:'
mv "$r/etc/init.d/real-firewall" "$r/etc/init.d/firewall"
kill -HUP "$pid"
for n in $(seq 1 100); do nft list table inet fw4 | grep -q PORTWEAVER_4200 && break; sleep .05; done
cat "$r/tmp/daemon.log"
nft list table inet fw4 | grep -q PORTWEAVER_4200
if nft list table inet fw4 | grep -q 'portweaver:v1:'; then exit 1; fi
nft list table inet fw4 | grep -q PORTWEAVER_unrelated
echo 'OpenWrt fw4 handoff checks passed'
