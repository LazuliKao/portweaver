/* POSIX sanitizer regression: partial initialization, listener recovery, and
 * owner destruction while a live connection still has deferred callbacks. */
#include "forwarder.h"
#include <uv.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

extern uv_loop_t *forwarder_runtime_get_loop(forwarder_runtime_t *);
extern int __real_uv_tcp_init(uv_loop_t *, uv_tcp_t *);
static int fail_after;
static int drop_next_allocation;
int __wrap_uv_tcp_init(uv_loop_t *loop, uv_tcp_t *handle)
{
    if (fail_after && --fail_after == 0) return UV_ENOMEM;
    return __real_uv_tcp_init(loop, handle);
}

static void *allocate(void *ctx, size_t n)
{
    if (drop_next_allocation) { drop_next_allocation = 0; return NULL; }
    void *p = malloc(n);
    if (p) ++*(size_t *)ctx;
    return p;
}

static void release(void *ctx, void *p)
{
    assert(p && *(size_t *)ctx);
    --*(size_t *)ctx;
    free(p);
}

static void bound_address(uv_handle_t *h, void *arg)
{
    if (h->type != UV_TCP) return;
    int size = sizeof(struct sockaddr_in);
    assert(uv_tcp_getsockname((uv_tcp_t *)h, arg, &size) == 0);
}

static void udp_address(uv_handle_t *h, void *arg)
{
    if (h->type != UV_UDP) return;
    int size = sizeof(struct sockaddr_in);
    assert(uv_udp_getsockname((uv_udp_t *)h, arg, &size) == 0);
}

int main(void)
{
    size_t live = 0;
    forwarder_allocator_t allocator = {.ctx = &live, .malloc_cb = allocate, .free_cb = release};
    forwarder_runtime_t *rt = forwarder_runtime_alloc();
    assert(rt && forwarder_runtime_init(rt, NULL, NULL, allocator) == 0);
    uv_loop_t *loop = forwarder_runtime_get_loop(rt);
    for (int round = 0; round < 50; round++) {
        int err;
        int peer = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in dst = {0};
        socklen_t size = sizeof(dst);
        assert(peer >= 0 && uv_ip4_addr("127.0.0.1", 0, &dst) == 0);
        assert(bind(peer, (struct sockaddr *)&dst, size) == 0 && listen(peer, 4) == 0);
        assert(getsockname(peer, (struct sockaddr *)&dst, &size) == 0);
        tcp_forwarder_t *tcp = tcp_forwarder_create_on_runtime(rt, 0, "127.0.0.1", ntohs(dst.sin_port), ADDR_FAMILY_IPV4, 1, 1000, 0, &err);
        assert(tcp && tcp_forwarder_start(tcp) == FORWARDER_OK);
        uv_walk(loop, bound_address, &dst);
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        const size_t baseline = live;
        int first = socket(AF_INET, SOCK_STREAM, 0);
        fail_after = 1 + round % 2; /* Fail client or target handle init. */
        assert(connect(first, (struct sockaddr *)&dst, size) == 0);
        while (fail_after || live != baseline) uv_run(loop, UV_RUN_NOWAIT);
        close(first);
        int second = socket(AF_INET, SOCK_STREAM, 0);
        assert(connect(second, (struct sockaddr *)&dst, size) == 0);
        while (!tcp_forwarder_get_stats(tcp).active_sessions) uv_run(loop, UV_RUN_NOWAIT);
        udp_forwarder_t *udp = udp_forwarder_create_on_runtime(rt, 0, "127.0.0.1", ntohs(dst.sin_port), ADDR_FAMILY_IPV4, 1, 0, 0, &err);
        assert(udp && udp_forwarder_start(udp) == FORWARDER_OK);
        uv_walk(loop, udp_address, &dst);
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int client = socket(AF_INET, SOCK_DGRAM, 0);
        assert(client >= 0 && connect(client, (struct sockaddr *)&dst, size) == 0);
        drop_next_allocation = 1;
        assert(send(client, "discard", 7, 0) == 7);
        while (drop_next_allocation) uv_run(loop, UV_RUN_NOWAIT);
        assert(send(client, "a", 1, 0) == 1);
        while (!udp_forwarder_get_stats(udp).active_sessions) uv_run(loop, UV_RUN_NOWAIT);
        tcp_forwarder_request_stop(tcp);
        tcp_forwarder_destroy(tcp);
        assert(send(client, "b", 1, 0) == 1);
        while (udp_forwarder_get_stats(udp).bytes_in < 2) uv_run(loop, UV_RUN_NOWAIT);
        assert(udp_forwarder_get_stats(udp).bytes_in == 2);
        udp_forwarder_request_stop(udp);
        udp_forwarder_destroy(udp);
        while (live) uv_run(loop, UV_RUN_NOWAIT);
        close(client);
        close(second);
        close(peer);
    }
    forwarder_runtime_close_wake(rt);
    assert(forwarder_runtime_run(rt) == 0 && forwarder_runtime_close(rt) == 0);
    forwarder_runtime_free(rt);
}
