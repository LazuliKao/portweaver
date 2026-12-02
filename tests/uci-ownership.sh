#!/bin/sh
# Build: zig build test-binary -Dtarget=x86_64-linux-musl -Duci=true -Dtest-libuci=true '-Dtest-filter=libuci candidate ownership'
# Run: sh tests/uci-ownership.sh <OpenWrt x86_64 rootfs.tar.gz> zig-out/bin/portweaver-tests
set -eu
if [ "${1:-}" != --inside ]; then
    exec unshare -mn --propagation private sh "$0" --inside "$(realpath "$1")" "$(realpath "$2")"
fi
exec 3<"$2" 4<"$3"
mount -t tmpfs tmpfs /tmp
r=/tmp/openwrt
mkdir "$r"
tar xzf - -C "$r" <&3
cat <&4 >"$r/bin/ownership-tests"
chmod +x "$r/bin/ownership-tests"
mount -t proc proc "$r/proc"
chroot "$r" /bin/ownership-tests
