#!/bin/sh
# Linux: pass the source tree of the libuv revision pinned in build.zig.zon.
set -eu
uv=${1:?usage: sh tests/libuv-lifetime.sh /path/to/libuv}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fwd=src/impl/app_forward/forwarder
flags='-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined'
cmake -S "$uv" -B "$tmp/build" -DBUILD_TESTING=OFF -DLIBUV_BUILD_TESTS=OFF -DCMAKE_C_FLAGS="$flags"
cmake --build "$tmp/build" --target uv_a -j4
cc $flags -I"$uv/include" -I"$fwd" tests/libuv-lifetime.c "$fwd/impl_libuv/runtime.c" \
    "$fwd/impl_libuv/tcp_forwarder.c" "$fwd/impl_libuv/udp_forwarder.c" "$fwd/udp_budget.c" \
    "$tmp/build/libuv.a" -Wl,--wrap=uv_tcp_init \
    -lpthread -ldl -lrt -lm -o "$tmp/test"
ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 timeout 25 "$tmp/test"
