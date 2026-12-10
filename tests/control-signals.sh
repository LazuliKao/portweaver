#!/bin/sh
# Run with the OpenWrt x86_64 rootfs and a UCI+UBUS+nftables musl build.
set -eu
if [ "${1:-}" != --inside ]; then
    exec timeout 45 unshare -mnpf --mount-proc --propagation private sh "$0" --inside "$(realpath "$1")" "$(realpath "$2")"
fi
exec 3<"$2" 4<"$3"
unset XDG_RUNTIME_DIR
mount -t tmpfs tmpfs /tmp
r=/tmp/openwrt
mkdir "$r"; tar xzf - -C "$r" <&3
cat <&4 >"$r/bin/portweaver"; chmod +x "$r/bin/portweaver"
mount -t proc proc "$r/proc"
mount -t tmpfs tmpfs "$r/dev"
mknod -m 666 "$r/dev/null" c 1 3
mknod -m 444 "$r/dev/urandom" c 1 9
mkdir -p "$r/tmp/run/ubus" "$r/tmp/lock"
ip link set lo up
ow() { chroot "$r" /bin/busybox env PATH=/usr/sbin:/usr/bin:/sbin:/bin "$@"; }
cfg=$r/etc/config/portweaver
log=$r/tmp/daemon.log
trap 'rc=$?; if [ "$rc" != 0 ]; then cat "$log" >&2; fi' EXIT
cat >"$cfg" <<'CFG'
config global 'global'
 option use_nftables 0
config project 'local'
 option listen_port 44200
 option target_address '127.0.0.1'
 option target_port 44201
 option family ipv4
 option protocol tcp
 option enable_app_forward 1
 option open_firewall_port 0
 option add_firewall_forward 0
config project 'collision'
 option enabled 0
 option target_address '127.0.0.1'
 list port_mapping '44201-44202:44801-44802/tcp'
 option family ipv4
 option enable_app_forward 1
 option open_firewall_port 0
 option add_firewall_forward 0
config project 'busy'
 option enabled 0
 option listen_port 44201
 option target_address '127.0.0.1'
 option target_port 44803
 option protocol tcp
 option family ipv4
 option enable_app_forward 1
 option open_firewall_port 0
 option add_firewall_forward 0
CFG
cp "$cfg" /tmp/valid
cat >>"$cfg" <<'CFG'
config rathole_client_service 'orphan'
 option node 'missing'
 option local_address 'localhost'
 option local_port 80
CFG
cp "$cfg" /tmp/invalid
if chroot "$r" /bin/portweaver >"$log" 2>&1; then exit 1; fi
grep -q 'Global configuration validation error' "$log"
if grep -Ei 'panic|segmentation|double free|memory address.*leaked' "$log"; then exit 1; fi
cp /tmp/valid "$cfg"
ow ubusd &
for n in $(seq 1 100); do [ -S "$r/var/run/ubus/ubus.sock" ] && break; sleep .05; done
ow fw4 start
python3 -m http.server 44201 --bind 127.0.0.1 --directory /tmp >/dev/null 2>&1 &
for n in $(seq 1 100); do curl --noproxy '*' -fsS http://127.0.0.1:44201/valid >/dev/null 2>&1 && break; sleep .05; done
chroot "$r" /bin/portweaver >"$log" 2>&1 & pid=$!
for n in $(seq 1 100); do grep -q 'PortWeaver started successfully' "$log" && break; sleep .05; done
probe() { curl --noproxy '*' -fsS --max-time 2 http://127.0.0.1:44200/valid | cmp /tmp/valid -; }
generation() { ow ubus call portweaver get_full_status | python3 -c 'import json,sys; print(json.load(sys.stdin)["generation"])'; }
probe; before=$(generation)
submit() { ow ubus call portweaver reload_config | python3 -c 'import json,sys; x=json.load(sys.stdin); assert x["success"]; print(x["operation_id"])'; }
result() { ow ubus call portweaver get_reload_result "{\"operation_id\":\"$1\"}"; }
await_status() {
    for n in $(seq 1 100); do
        result "$1" >/tmp/result
        state=$(python3 -c 'import json; print(json.load(open("/tmp/result"))["status"])')
        case "$state" in pending|applying) sleep .05;; *) test "$state" = "$2"; return;; esac
    done
    return 1
}
printf "\nconfig project 'bad'\n option listen_port 'invalid'\n" >>"$cfg"
invalid_id=$(submit); await_status "$invalid_id" rejected
python3 -c 'import json,sys; x=json.load(open("/tmp/result")); assert x["reason"] == "invalid_project" and x["generation"] == int(sys.argv[1]), x' "$before"
probe; cp /tmp/valid "$cfg"
ok_id=$(submit); await_status "$ok_id" applied; before=$(generation)
cp /tmp/valid "$cfg"; ow uci set portweaver.busy.enabled=1; ow uci commit portweaver
partial_id=$(submit); await_status "$partial_id" degraded
python3 -c 'import json; x=json.load(open("/tmp/result")); assert x["failed_projects"] >= 1 and x["reason"] == "activation_failed", x'
cp /tmp/valid "$cfg"; await_status "$(submit)" applied; before=$(generation)
await_status "$ok_id" applied; await_status "$invalid_id" rejected
await_status absent unknown
cp /tmp/invalid "$cfg"; kill -HUP "$pid"
for n in $(seq 1 100); do grep -q 'failed to load new config' "$log" && break; sleep .05; done
grep -q 'failed to load new config' "$log"
test "$(generation)" = "$before"; probe
cp /tmp/valid "$cfg"
for n in $(seq 1 100); do kill -HUP "$pid"; touch "$r/tmp/run/fw4.state"; done
for n in $(seq 1 100); do [ "$(generation)" -gt "$before" ] && break; sleep .05; done
test "$(generation)" -gt "$before"; probe
action() {
    ow ubus call portweaver "$1" "$2" | python3 -c 'import json,sys; v=json.load(sys.stdin); assert v["listener_status"] == sys.argv[1], v' "$3"
}
action restart_project '{"id":0}' success
action set_enabled '{"id":1,"enabled":true}' partial
action restart_project '{"id":1}' partial
action set_enabled '{"id":1,"enabled":false}' disabled
action set_enabled '{"id":2,"enabled":true}' failed
ow ubus call portweaver get_full_status | python3 -c 'import json,sys; p=json.load(sys.stdin)["projects"][2]; assert p["enabled"] and p["status"] == p["startup_status"] == "failed", p'
action set_enabled '{"id":2,"enabled":false}' disabled
probe
kill -HUP "$pid"; kill -TERM "$pid"; wait "$pid"
test ! -e "$r/tmp/portweaver.pid"
echo 'Rejected startup/reload, live TCP forwarding, HUP storm and graceful termination passed.'
