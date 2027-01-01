const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const build_options = @import("build_options");
const compat = @import("compat.zig");
const config = @import("config/types.zig");
const external_config = @import("impl/external_config.zig");
const runtime_controller = @import("runtime_controller.zig");
const frpc_forward = if (build_options.frpc_mode) @import("impl/frpc_forward.zig") else struct {};
const frps_forward = if (build_options.frps_mode) @import("impl/frps_forward.zig") else struct {};
const frps_lib = if (build_options.frps_mode) @import("impl/frps/libfrps.zig") else struct {};
const frpc_lib = if (build_options.frpc_mode) @import("impl/frpc/libfrpc.zig") else struct {};

/// Absolute, forward-slash root accepted by the external configuration path
/// rules on every host, including Windows drive-qualified paths.
const TestRoot = struct {
    tmp: std.testing.TmpDir,
    root: []u8,
    allocator: std.mem.Allocator,

    fn create(allocator: std.mem.Allocator) !TestRoot {
        const io = testing.io;
        const tmp = std.testing.tmpDir(.{});
        const cwd = try std.process.currentPathAlloc(io, allocator);
        defer allocator.free(cwd);
        const slashes = try allocator.dupe(u8, cwd);
        defer allocator.free(slashes);
        for (slashes) |*byte| {
            if (byte.* == 92) byte.* = '/';
        }
        const root = try std.fmt.allocPrint(allocator, "{s}/.zig-cache/tmp/{s}", .{ slashes, tmp.sub_path });
        return .{ .tmp = tmp, .root = root, .allocator = allocator };
    }

    fn path(self: *const TestRoot, name: []const u8) ![]u8 {
        return std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ self.root, name });
    }

    fn write(self: *const TestRoot, name: []const u8, content: []const u8) !void {
        var file = try self.tmp.dir.createFile(testing.io, name, .{});
        defer file.close(testing.io);
        try file.writeStreamingAll(testing.io, content);
    }

    fn deinit(self: *TestRoot) void {
        self.allocator.free(self.root);
        self.tmp.cleanup();
    }
};

fn makeBaseConfig(allocator: std.mem.Allocator) !config.Config {
    const projects = try allocator.alloc(config.Project, 0);
    errdefer allocator.free(projects);
    const client_services = try allocator.alloc(config.RatholeClientService, 0);
    errdefer allocator.free(client_services);
    const server_services = try allocator.alloc(config.RatholeServerService, 0);
    errdefer allocator.free(server_services);
    const ddns_configs = try allocator.alloc(config.DdnsConfig, 0);
    errdefer allocator.free(ddns_configs);
    const log_path = try allocator.dupe(u8, "");
    errdefer allocator.free(log_path);

    return .{
        .projects = projects,
        .frpc_nodes = std.StringHashMap(config.FrpcNode).init(allocator),
        .frps_nodes = std.StringHashMap(config.FrpsNode).init(allocator),
        .rathole_client_nodes = std.StringHashMap(config.RatholeClientNode).init(allocator),
        .rathole_client_services = client_services,
        .rathole_server_nodes = std.StringHashMap(config.RatholeServerNode).init(allocator),
        .rathole_server_services = server_services,
        .ddns_configs = ddns_configs,
        .wol_targets = std.StringHashMap(config.WolTarget).init(allocator),
        .log_config = .{ .enabled = false, .file_path = log_path, .max_size = 0, .max_files = 0 },
    };
}

fn addExternalFrpcNode(
    allocator: std.mem.Allocator,
    nodes: *std.StringHashMap(config.FrpcNode),
    name: []const u8,
    path: []const u8,
) !void {
    const key = try allocator.dupe(u8, name);
    errdefer allocator.free(key);
    const owned_path = try allocator.dupe(u8, path);
    errdefer allocator.free(owned_path);
    try nodes.put(key, .{ .source = .{ .mode = .external_file, .format = .toml, .path = owned_path } });
}

fn putEntry(
    contents: *external_config.Contents,
    kind: external_config.Kind,
    name: []const u8,
    content: []const u8,
) !void {
    const key = try contents.allocator.dupe(u8, name);
    errdefer contents.allocator.free(key);
    const owned = try contents.allocator.dupe(u8, content);
    errdefer contents.allocator.free(owned);
    const map = switch (kind) {
        .frpc => &contents.frpc,
        .frps => &contents.frps,
        .rathole_client => &contents.rathole_client,
        .rathole_server => &contents.rathole_server,
    };
    try map.put(key, .{ .content = owned, .digest = external_config.digestOf(owned) });
}

test "external configuration digests change only when content changes" {
    const allocator = testing.allocator;
    var before = external_config.Contents.init(allocator);
    defer before.deinit();
    try putEntry(&before, .frpc, "node", "serverAddr = \"127.0.0.1\"\n");

    var after = external_config.Contents.init(allocator);
    defer after.deinit();
    try putEntry(&after, .frpc, "node", "serverAddr = \"127.0.0.2\"\n");

    var applied = external_config.Digests.init(allocator);
    defer applied.deinit();
    try applied.replaceFrom(&before);

    var changed = std.StringHashMap(void).init(allocator);
    defer changed.deinit();

    try before.collectChanged(&applied, .frpc, &changed);
    try testing.expectEqual(@as(usize, 0), changed.count());

    try after.collectChanged(&applied, .frpc, &changed);
    try testing.expect(changed.contains("node"));
    try testing.expectEqual(@as(usize, 1), changed.count());
}

test "external configuration digests ignore untouched kinds" {
    const allocator = testing.allocator;
    var before = external_config.Contents.init(allocator);
    defer before.deinit();
    try putEntry(&before, .frpc, "client", "serverAddr = \"127.0.0.1\"\n");
    try putEntry(&before, .frps, "server", "bindPort = 7000\n");

    var after = external_config.Contents.init(allocator);
    defer after.deinit();
    try putEntry(&after, .frpc, "client", "serverAddr = \"127.0.0.1\"\n");
    try putEntry(&after, .frps, "server", "bindPort = 7001\n");

    var applied = external_config.Digests.init(allocator);
    defer applied.deinit();
    try applied.replaceFrom(&before);

    var changed = std.StringHashMap(void).init(allocator);
    defer changed.deinit();
    try after.collectChanged(&applied, .frps, &changed);
    try testing.expect(changed.contains("server"));
    try testing.expectEqual(@as(usize, 1), changed.count());
}

test "strict load rejects an unreadable external configuration and lenient load skips it" {
    if (!build_options.frpc_mode) return error.SkipZigTest;

    const allocator = testing.allocator;
    var root = try TestRoot.create(allocator);
    defer root.deinit();
    try root.write("present.toml", "serverAddr = \"127.0.0.1\"\nserverPort = 7000\n");

    var cfg = try makeBaseConfig(allocator);
    defer cfg.deinit(allocator);
    cfg.frp_config_root = try allocator.dupe(u8, root.root);

    const present_path = try root.path("present.toml");
    defer allocator.free(present_path);
    const missing_path = try root.path("missing.toml");
    defer allocator.free(missing_path);
    try addExternalFrpcNode(allocator, &cfg.frpc_nodes, "present", present_path);
    try addExternalFrpcNode(allocator, &cfg.frpc_nodes, "missing", missing_path);

    var strict = external_config.Contents.init(allocator);
    defer strict.deinit();
    try testing.expectError(error.FileNotFound, strict.load(&cfg, .strict));

    var lenient = external_config.Contents.init(allocator);
    defer lenient.deinit();
    try lenient.load(&cfg, .lenient);
    try testing.expectEqual(@as(usize, 1), lenient.count());
    try testing.expect(lenient.get(.frpc, "present") != null);
    try testing.expect(lenient.get(.frpc, "missing") == null);
}

test "strict load rejects invalid external content" {
    if (!build_options.frpc_mode) return error.SkipZigTest;

    const allocator = testing.allocator;
    var root = try TestRoot.create(allocator);
    defer root.deinit();
    try root.write("broken.toml", "serverAddr = = = broken\n");

    var cfg = try makeBaseConfig(allocator);
    defer cfg.deinit(allocator);
    cfg.frp_config_root = try allocator.dupe(u8, root.root);
    const broken_path = try root.path("broken.toml");
    defer allocator.free(broken_path);
    try addExternalFrpcNode(allocator, &cfg.frpc_nodes, "broken", broken_path);

    var contents = external_config.Contents.init(allocator);
    defer contents.deinit();
    try testing.expectError(error.InvalidExternalConfig, contents.load(&cfg, .strict));
}

const EchoServer = struct {
    port: u16,
    ready: std.atomic.Value(bool) = .init(false),
    stop: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,

    fn start(self: *EchoServer) !void {
        self.thread = try std.Thread.spawn(.{}, run, .{self});
        var attempts: usize = 0;
        while (!self.ready.load(.acquire) and attempts < 300) : (attempts += 1) {
            compat.sleepNanos(10 * std.time.ns_per_ms);
        }
        if (!self.ready.load(.acquire)) return error.EchoServerNotReady;
    }

    fn run(self: *EchoServer) void {
        const io = compat.io();
        var address = std.Io.net.IpAddress.parseIp4("127.0.0.1", self.port) catch return;
        var server = address.listen(io, .{ .reuse_address = true, .mode = .stream, .protocol = .tcp }) catch return;
        defer server.deinit(io);
        self.ready.store(true, .release);
        while (!self.stop.load(.acquire)) {
            const connection = server.accept(io) catch return;
            if (self.stop.load(.acquire)) {
                connection.close(io);
                return;
            }
            serve(connection, io);
        }
    }

    fn serve(connection: std.Io.net.Stream, io: std.Io) void {
        defer connection.close(io);
        var write_buffer: [1024]u8 = undefined;
        var writer = connection.writer(io, &write_buffer);
        while (true) {
            var chunk: [1024]u8 = undefined;
            var buffers = [_][]u8{&chunk};
            // readSliceShort would block until the whole chunk is filled.
            const read_len = connection.read(io, &buffers) catch return;
            if (read_len == 0) return;
            writer.interface.writeAll(chunk[0..read_len]) catch return;
            writer.interface.flush() catch return;
        }
    }

    fn shutdown(self: *EchoServer) void {
        self.stop.store(true, .release);
        if (builtin.os.tag == .macos) {
            // Go's runtime can interrupt connect with a signal. On macOS the
            // retry may report EISCONN after the connection already succeeded;
            // Zig 0.17.1's Threaded IO treats that result as a panic.
            const fd = std.c.socket(std.c.AF.INET, std.c.SOCK.STREAM, 0);
            if (fd >= 0) {
                defer _ = std.c.close(fd);
                const address: std.c.sockaddr.in = .{
                    .port = std.mem.nativeToBig(u16, self.port),
                    .addr = std.mem.nativeToBig(u32, 0x7f000001),
                };
                while (true) {
                    const rc = std.c.connect(fd, @ptrCast(&address), @sizeOf(@TypeOf(address)));
                    switch (std.posix.errno(rc)) {
                        .SUCCESS, .ISCONN => break,
                        .INTR => continue,
                        else => |err| {
                            std.log.warn("Failed to wake echo server: {t}", .{err});
                            break;
                        },
                    }
                }
            } else {
                std.log.warn("Failed to create echo server wake socket", .{});
            }
            if (self.thread) |thread| thread.join();
            return;
        }
        const io = compat.io();
        if (std.Io.net.IpAddress.parseIp4("127.0.0.1", self.port)) |address| {
            if (address.connect(io, .{ .mode = .stream, .protocol = .tcp })) |stream| {
                stream.close(io);
            } else |_| {}
        } else |_| {}
        if (self.thread) |thread| thread.join();
    }
};

fn tunnelRoundTrip(port: u16, message: []const u8) !void {
    const io = compat.io();
    const address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", port);
    const stream = try address.connect(io, .{ .mode = .stream, .protocol = .tcp });
    defer stream.close(io);

    var write_buffer: [256]u8 = undefined;
    var writer = stream.writer(io, &write_buffer);
    try writer.interface.writeAll(message);
    try writer.interface.flush();

    var read_buffer: [256]u8 = undefined;
    var reader = stream.reader(io, &read_buffer);
    var received: [128]u8 = undefined;
    var total: usize = 0;
    while (total < message.len) {
        const read_len = try reader.interface.readSliceShort(received[total..message.len]);
        if (read_len == 0) return error.EndOfStream;
        total += read_len;
    }
    try testing.expectEqualStrings(message, received[0..message.len]);
}

fn waitForTunnel(port: u16, message: []const u8) !void {
    var attempt: usize = 0;
    while (attempt < 100) : (attempt += 1) {
        if (tunnelRoundTrip(port, message)) |_| return else |_| {}
        compat.sleepNanos(100 * std.time.ns_per_ms);
    }
    return error.TunnelNotReady;
}

fn canConnect(port: u16) bool {
    const io = compat.io();
    const address = std.Io.net.IpAddress.parseIp4("127.0.0.1", port) catch return false;
    const stream = address.connect(io, .{ .mode = .stream, .protocol = .tcp }) catch return false;
    stream.close(io);
    return true;
}

fn waitForConnect(port: u16) !void {
    var attempt: usize = 0;
    while (attempt < 100) : (attempt += 1) {
        if (canConnect(port)) return;
        compat.sleepNanos(100 * std.time.ns_per_ms);
    }
    return error.PortNotListening;
}

fn waitForRefused(port: u16) !void {
    var attempt: usize = 0;
    while (attempt < 100) : (attempt += 1) {
        if (!canConnect(port)) return;
        compat.sleepNanos(100 * std.time.ns_per_ms);
    }
    return error.PortStillListening;
}

fn frpcToml(allocator: std.mem.Allocator, server_port: u16, token: []const u8) ![]u8 {
    return std.fmt.allocPrint(
        allocator,
        "serverAddr = \"127.0.0.1\"\nserverPort = {d}\nauth.method = \"token\"\nauth.token = \"{s}\"\n",
        .{ server_port, token },
    );
}

fn frpsToml(allocator: std.mem.Allocator, bind_port: u16, token: []const u8) ![]u8 {
    return std.fmt.allocPrint(
        allocator,
        "bindAddr = \"127.0.0.1\"\nbindPort = {d}\nauth.method = \"token\"\nauth.token = \"{s}\"\n",
        .{ bind_port, token },
    );
}

const ForwardSpec = struct { node_name: []const u8, remote_port: u16 };

fn makeTunnelProject(
    allocator: std.mem.Allocator,
    section_name: []const u8,
    target_port: []const u8,
    specs: []const ForwardSpec,
) !config.Project {
    const section = try allocator.dupe(u8, section_name);
    const remark = try allocator.dupe(u8, "external-config-full-chain");
    const target_address = try allocator.dupe(u8, "127.0.0.1");

    const mappings = try allocator.alloc(config.PortMapping, 1);
    const listen_port = try allocator.dupe(u8, target_port);
    const owned_target_port = try allocator.dupe(u8, target_port);
    const forwards = try allocator.alloc(config.FrpcForward, specs.len);
    for (specs, 0..) |spec, index| {
        forwards[index] = .{ .node_name = try allocator.dupe(u8, spec.node_name), .remote_port = spec.remote_port };
    }
    mappings[0] = .{
        .listen_port = listen_port,
        .target_port = owned_target_port,
        .protocol = .tcp,
        .frpc = forwards,
    };

    return .{
        .section_name = section,
        .remark = remark,
        .enabled = true,
        .listen_port = 0,
        .target_address = target_address,
        .target_port = 0,
        .open_firewall_port = false,
        .add_firewall_forward = false,
        .enable_app_forward = false,
        .port_mappings = mappings,
    };
}

fn addExternalFrpsNode(
    allocator: std.mem.Allocator,
    nodes: *std.StringHashMap(config.FrpsNode),
    name: []const u8,
    path: []const u8,
) !void {
    const key = try allocator.dupe(u8, name);
    errdefer allocator.free(key);
    const owned_path = try allocator.dupe(u8, path);
    errdefer allocator.free(owned_path);
    try nodes.put(key, .{ .source = .{ .mode = .external_file, .format = .toml, .path = owned_path } });
}

const echo_port: u16 = 32000;
const frps_one_port: u16 = 22000;
const frps_two_port: u16 = 22001;
const alpha_remote_one: u16 = 22100;
const alpha_remote_two: u16 = 22200;
const beta_remote: u16 = 22101;
const frps_external_one: u16 = 22300;
const frps_external_two: u16 = 22301;

fn buildTunnelConfig(
    allocator: std.mem.Allocator,
    root_path: []const u8,
    alpha_path: []const u8,
    beta_path: []const u8,
    srv_one_path: []const u8,
    srv_two_path: []const u8,
    alpha_remote: u16,
) !config.Config {
    var cfg = try makeBaseConfig(allocator);
    cfg.frp_config_root = try allocator.dupe(u8, root_path);

    const echo_port_text = try std.fmt.allocPrint(allocator, "{d}", .{echo_port});
    const projects = try allocator.alloc(config.Project, 2);
    projects[0] = try makeTunnelProject(allocator, "alpha-tunnel", echo_port_text, &.{.{ .node_name = "alpha", .remote_port = alpha_remote }});
    projects[1] = try makeTunnelProject(allocator, "beta-tunnel", echo_port_text, &.{.{ .node_name = "beta", .remote_port = beta_remote }});
    cfg.projects = projects;

    try addExternalFrpcNode(allocator, &cfg.frpc_nodes, "alpha", alpha_path);
    try addExternalFrpcNode(allocator, &cfg.frpc_nodes, "beta", beta_path);
    try addExternalFrpsNode(allocator, &cfg.frps_nodes, "srv1", srv_one_path);
    try addExternalFrpsNode(allocator, &cfg.frps_nodes, "srv2", srv_two_path);
    return cfg;
}

const FrpsCounts = struct { clients: usize, proxies: usize };

fn waitForFrpsCounts(allocator: std.mem.Allocator, one: FrpsCounts, two: FrpsCounts) !void {
    for (0..100) |_| {
        const summaries = try frps_forward.getAllServerSummaries(allocator);
        defer {
            for (summaries) |summary| {
                allocator.free(summary.name);
                allocator.free(summary.status);
                allocator.free(summary.last_error);
            }
            allocator.free(summaries);
        }
        try testing.expectEqual(@as(usize, 2), summaries.len);
        var matches: usize = 0;
        for (summaries) |summary| {
            try testing.expectEqualStrings("running", summary.status);
            try testing.expectEqual(@as(usize, 1), summary.server_count);
            const expected = if (std.mem.eql(u8, summary.name, "srv1")) one else expected: {
                try testing.expectEqualStrings("srv2", summary.name);
                break :expected two;
            };
            if (summary.client_count == expected.clients and summary.proxy_count == expected.proxies) matches += 1;
        }
        if (matches == 2) {
            const total = try frps_lib.getServerStats(allocator);
            defer allocator.free(total.status);
            defer allocator.free(total.last_error);
            if (total.client_count == one.clients + two.clients and
                total.proxy_count == one.proxies + two.proxies and total.server_count == 2) return;
        }
        compat.sleepNanos(100 * std.time.ns_per_ms);
    }
    std.debug.print("FRPS counts did not converge to srv1={any}, srv2={any}\n", .{ one, two });
    return error.FrpsCountsDidNotConverge;
}

test "full chain: rewritten FRPC external config moves the tunnel and preserves unrelated nodes" {
    if (!build_options.frpc_mode or !build_options.frps_mode) return error.SkipZigTest;

    const backing = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(backing);
    defer arena_state.deinit();
    const allocator = arena_state.allocator();

    var root = try TestRoot.create(backing);
    defer root.deinit();
    const alpha_path = try root.path("alpha.toml");
    defer backing.free(alpha_path);
    const beta_path = try root.path("beta.toml");
    defer backing.free(beta_path);
    const srv_one_path = try root.path("srv1.toml");
    defer backing.free(srv_one_path);
    const srv_two_path = try root.path("srv2.toml");
    defer backing.free(srv_two_path);

    const alpha_v1 = try frpcToml(allocator, frps_one_port, "token-one");
    const beta_v1 = try frpcToml(allocator, frps_one_port, "token-one");
    try root.write("alpha.toml", alpha_v1);
    try root.write("beta.toml", beta_v1);
    try root.write("srv1.toml", try frpsToml(allocator, frps_one_port, "token-one"));
    try root.write("srv2.toml", try frpsToml(allocator, frps_two_port, "token-two"));

    var echo = EchoServer{ .port = echo_port };
    try echo.start();
    defer echo.shutdown();

    const cfg = try buildTunnelConfig(allocator, root.root, alpha_path, beta_path, srv_one_path, srv_two_path, alpha_remote_one);
    var controller = try runtime_controller.RuntimeController.init(allocator, cfg);
    defer controller.deinit();
    _ = try controller.start();

    try waitForTunnel(alpha_remote_one, "alpha-through-server-one");
    try waitForTunnel(beta_remote, "beta-through-server-one");
    const one_busy: FrpsCounts = .{ .clients = 2, .proxies = 2 };
    const idle: FrpsCounts = .{ .clients = 0, .proxies = 0 };
    try waitForFrpsCounts(backing, one_busy, idle);

    // A named session without proxies still counts as a client. Disconnecting
    // retains its registry record, but it must stop counting until reconnection.
    const named_config = try std.fmt.allocPrint(allocator, "{s}clientID = \"status-client\"\n", .{try frpcToml(allocator, frps_two_port, "token-two")});
    for (0..2) |_| {
        var client = try frpc_lib.FrpcClient.initFromContent(allocator, named_config, "toml", "status-client", false, false);
        defer client.deinit();
        try client.start();
        try waitForFrpsCounts(backing, one_busy, .{ .clients = 1, .proxies = 0 });
        try client.stop();
        try waitForFrpsCounts(backing, one_busy, idle);
    }

    const beta_digest_before = controller.external_digests.get(.frpc, "beta").?;

    const alpha_v2 = try frpcToml(allocator, frps_two_port, "token-two");
    try root.write("alpha.toml", alpha_v2);

    var candidate = try buildTunnelConfig(allocator, root.root, alpha_path, beta_path, srv_one_path, srv_two_path, alpha_remote_two);
    const report = controller.applyConfig(&candidate);
    try testing.expect(report.status != .rejected);

    try waitForTunnel(alpha_remote_two, "alpha-through-server-two");
    try waitForTunnel(beta_remote, "beta-through-server-one");
    const active: FrpsCounts = .{ .clients = 1, .proxies = 1 };
    try waitForFrpsCounts(backing, active, active);

    const alpha_digest = controller.external_digests.get(.frpc, "alpha").?;
    try testing.expectEqualSlices(u8, &external_config.digestOf(alpha_v2), &alpha_digest);
    const beta_digest_after = controller.external_digests.get(.frpc, "beta").?;
    try testing.expectEqualSlices(u8, &beta_digest_before, &beta_digest_after);
}

const status_frps_port: u16 = 22600;
const status_remote: u16 = 22601;
const multi_frps_port: u16 = 22700;
const multi_remote_one: u16 = 22701;
const multi_remote_two: u16 = 22702;
const rebind_remote: u16 = 22302;

fn addBuiltinFrpsNode(
    allocator: std.mem.Allocator,
    nodes: *std.StringHashMap(config.FrpsNode),
    name: []const u8,
    bind_port: u16,
    token: []const u8,
) !void {
    try nodes.put(try allocator.dupe(u8, name), .{
        .bind_addr = try allocator.dupe(u8, "127.0.0.1"),
        .bind_port = bind_port,
        .auth_token = try allocator.dupe(u8, token),
    });
}

fn addSingleTunnelProject(
    allocator: std.mem.Allocator,
    cfg: *config.Config,
    section_name: []const u8,
    node_name: []const u8,
    remote_port: u16,
) !void {
    const echo_port_text = try std.fmt.allocPrint(allocator, "{d}", .{echo_port});
    const projects = try allocator.alloc(config.Project, 1);
    projects[0] = try makeTunnelProject(allocator, section_name, echo_port_text, &.{.{ .node_name = node_name, .remote_port = remote_port }});
    cfg.projects = projects;
}

test "full chain: rewritten FRPS external config rebinds the server" {
    if (build_options.frpc_mode and build_options.frps_mode) {
        const backing = testing.allocator;
        var arena_state = std.heap.ArenaAllocator.init(backing);
        defer arena_state.deinit();
        const allocator = arena_state.allocator();

        var root = try TestRoot.create(backing);
        defer root.deinit();
        const server_path = try root.path("frps.toml");
        defer backing.free(server_path);
        const client_path = try root.path("frpc.toml");
        defer backing.free(client_path);

        try root.write("frps.toml", try frpsToml(allocator, frps_external_one, "token-one"));
        try root.write("frpc.toml", try frpcToml(allocator, frps_external_one, "token-one"));

        var echo = EchoServer{ .port = echo_port };
        try echo.start();
        defer echo.shutdown();

        var cfg = try makeBaseConfig(allocator);
        cfg.frp_config_root = try allocator.dupe(u8, root.root);
        try addExternalFrpsNode(allocator, &cfg.frps_nodes, "external", server_path);
        try addExternalFrpcNode(allocator, &cfg.frpc_nodes, "alpha", client_path);
        try addSingleTunnelProject(allocator, &cfg, "alpha-tunnel", "alpha", rebind_remote);

        var controller = try runtime_controller.RuntimeController.init(allocator, cfg);
        defer controller.deinit();
        _ = try controller.start();

        try waitForConnect(frps_external_one);
        try waitForTunnel(rebind_remote, "before-rebind");

        try root.write("frps.toml", try frpsToml(allocator, frps_external_two, "token-one"));
        try root.write("frpc.toml", try frpcToml(allocator, frps_external_two, "token-one"));

        var candidate = try makeBaseConfig(allocator);
        candidate.frp_config_root = try allocator.dupe(u8, root.root);
        try addExternalFrpsNode(allocator, &candidate.frps_nodes, "external", server_path);
        try addExternalFrpcNode(allocator, &candidate.frpc_nodes, "alpha", client_path);
        try addSingleTunnelProject(allocator, &candidate, "alpha-tunnel", "alpha", rebind_remote);

        const report = controller.applyConfig(&candidate);
        try testing.expect(report.status != .rejected);

        try waitForConnect(frps_external_two);
        try waitForTunnel(rebind_remote, "after-rebind");
        try waitForRefused(frps_external_one);
    } else {
        return error.SkipZigTest;
    }
}

test "full chain: client and server status reflect a live tunnel" {
    if (build_options.frpc_mode and build_options.frps_mode) {
        const backing = testing.allocator;
        var arena_state = std.heap.ArenaAllocator.init(backing);
        defer arena_state.deinit();
        const allocator = arena_state.allocator();

        var root = try TestRoot.create(backing);
        defer root.deinit();
        const client_path = try root.path("frpc.toml");
        defer backing.free(client_path);
        try root.write("frpc.toml", try frpcToml(allocator, status_frps_port, "token-status"));

        var cfg = try makeBaseConfig(allocator);
        cfg.frp_config_root = try allocator.dupe(u8, root.root);
        try addBuiltinFrpsNode(allocator, &cfg.frps_nodes, "srv1", status_frps_port, "token-status");
        try addExternalFrpcNode(allocator, &cfg.frpc_nodes, "alpha", client_path);
        try addSingleTunnelProject(allocator, &cfg, "alpha-tunnel", "alpha", status_remote);

        var echo = EchoServer{ .port = echo_port };
        try echo.start();
        defer echo.shutdown();

        var controller = try runtime_controller.RuntimeController.init(allocator, cfg);
        defer controller.deinit();
        _ = try controller.start();

        try waitForTunnel(status_remote, "status-check");

        const client_status = try frpc_forward.getClientStatus(allocator, "alpha");
        try testing.expectEqualStrings("connected", client_status.status);
        try testing.expectEqualStrings("", client_status.last_error);

        const server_status = try frps_forward.getServerStatus(allocator, "srv1");
        try testing.expectEqualStrings("running", server_status.status);

        const stats = try frpc_forward.getProxyStats(allocator, "alpha");
        try testing.expect(std.mem.indexOf(u8, stats, "error") == null);
        try testing.expect(std.mem.indexOf(u8, stats, "proj_alpha-tunnel_22601_tcp") != null);
        try testing.expect(std.mem.indexOf(u8, stats, "running") != null);
    } else {
        return error.SkipZigTest;
    }
}

test "full chain: one client serves proxies for several projects" {
    if (build_options.frpc_mode and build_options.frps_mode) {
        const backing = testing.allocator;
        var arena_state = std.heap.ArenaAllocator.init(backing);
        defer arena_state.deinit();
        const allocator = arena_state.allocator();

        var root = try TestRoot.create(backing);
        defer root.deinit();
        const client_path = try root.path("frpc.toml");
        defer backing.free(client_path);
        try root.write("frpc.toml", try frpcToml(allocator, multi_frps_port, "token-multi"));

        var cfg = try makeBaseConfig(allocator);
        cfg.frp_config_root = try allocator.dupe(u8, root.root);
        try addBuiltinFrpsNode(allocator, &cfg.frps_nodes, "srv1", multi_frps_port, "token-multi");
        try addExternalFrpcNode(allocator, &cfg.frpc_nodes, "alpha", client_path);
        const echo_port_text = try std.fmt.allocPrint(allocator, "{d}", .{echo_port});
        const projects = try allocator.alloc(config.Project, 2);
        projects[0] = try makeTunnelProject(allocator, "alpha-tunnel", echo_port_text, &.{.{ .node_name = "alpha", .remote_port = multi_remote_one }});
        projects[1] = try makeTunnelProject(allocator, "beta-tunnel", echo_port_text, &.{.{ .node_name = "alpha", .remote_port = multi_remote_two }});
        cfg.projects = projects;

        var echo = EchoServer{ .port = echo_port };
        try echo.start();
        defer echo.shutdown();

        var controller = try runtime_controller.RuntimeController.init(allocator, cfg);
        defer controller.deinit();
        _ = try controller.start();

        try waitForTunnel(multi_remote_one, "multi-one");
        try waitForTunnel(multi_remote_two, "multi-two");

        const stats_before = try frpc_forward.getProxyStats(allocator, "alpha");
        try testing.expect(std.mem.indexOf(u8, stats_before, "proj_alpha-tunnel_22701_tcp") != null);
        try testing.expect(std.mem.indexOf(u8, stats_before, "proj_beta-tunnel_22702_tcp") != null);

        var candidate = try makeBaseConfig(allocator);
        candidate.frp_config_root = try allocator.dupe(u8, root.root);
        try addBuiltinFrpsNode(allocator, &candidate.frps_nodes, "srv1", multi_frps_port, "token-multi");
        try addExternalFrpcNode(allocator, &candidate.frpc_nodes, "alpha", client_path);
        try addSingleTunnelProject(allocator, &candidate, "alpha-tunnel", "alpha", multi_remote_one);

        const report = controller.applyConfig(&candidate);
        try testing.expect(report.status != .rejected);

        try waitForTunnel(multi_remote_one, "multi-one-after-removal");
        try waitForRefused(multi_remote_two);

        const stats_after = try frpc_forward.getProxyStats(allocator, "alpha");
        try testing.expect(std.mem.indexOf(u8, stats_after, "proj_alpha-tunnel_22701_tcp") != null);
        try testing.expect(std.mem.indexOf(u8, stats_after, "proj_beta-tunnel_22702_tcp") == null);
    } else {
        return error.SkipZigTest;
    }
}

const late_frps_port: u16 = 22800;
const late_remote: u16 = 22801;

test "full chain: external client reconnects when its server starts late" {
    if (build_options.frpc_mode and build_options.frps_mode) {
        const backing = testing.allocator;
        var arena_state = std.heap.ArenaAllocator.init(backing);
        defer arena_state.deinit();
        const allocator = arena_state.allocator();

        var root = try TestRoot.create(backing);
        defer root.deinit();
        const client_path = try root.path("frpc.toml");
        defer backing.free(client_path);
        try root.write("frpc.toml", try frpcToml(allocator, late_frps_port, "token-late"));

        var cfg = try makeBaseConfig(allocator);
        cfg.frp_config_root = try allocator.dupe(u8, root.root);
        try addExternalFrpcNode(allocator, &cfg.frpc_nodes, "alpha", client_path);
        try addSingleTunnelProject(allocator, &cfg, "alpha-tunnel", "alpha", late_remote);

        var echo = EchoServer{ .port = echo_port };
        try echo.start();
        defer echo.shutdown();

        var controller = try runtime_controller.RuntimeController.init(allocator, cfg);
        defer controller.deinit();
        _ = try controller.start();

        // Let the client fail at least one login before the server exists.
        compat.sleepNanos(1000 * std.time.ns_per_ms);

        var server = try frps_lib.FrpsServer.init(allocator, .{
            .bind_addr = "127.0.0.1",
            .bind_port = late_frps_port,
            .auth_token = "token-late",
        }, "late-srv");
        defer server.deinit();
        defer {
            server.stop() catch |err| std.log.warn("late FRPS stop failed: {any}", .{err});
        }
        try server.start();

        try waitForTunnel(late_remote, "late-server");
    } else {
        return error.SkipZigTest;
    }
}

const tls_frps_port: u16 = 22900;
const tls_remote: u16 = 22901;

fn addBuiltinFrpcNode(
    allocator: std.mem.Allocator,
    nodes: *std.StringHashMap(config.FrpcNode),
    name: []const u8,
    server: []const u8,
    port: u16,
    token: []const u8,
    tls_enable: bool,
) !void {
    try nodes.put(try allocator.dupe(u8, name), .{
        .server = try allocator.dupe(u8, server),
        .port = port,
        .token = try allocator.dupe(u8, token),
        .tls_enable = tls_enable,
    });
}

fn make_feature_switch_config(allocator: std.mem.Allocator, frpc_enabled: bool, frps_enabled: bool, ddns_enabled: bool) !config.Config {
    var cfg = try makeBaseConfig(allocator);
    errdefer cfg.deinit(allocator);
    cfg.frpc_enabled = frpc_enabled;
    cfg.frps_enabled = frps_enabled;
    cfg.ddns_enabled = ddns_enabled;
    try addBuiltinFrpsNode(allocator, &cfg.frps_nodes, "srv", 23000, "switch-test");
    try addBuiltinFrpcNode(allocator, &cfg.frpc_nodes, "cli", "127.0.0.1", 23000, "switch-test", true);
    try addSingleTunnelProject(allocator, &cfg, "switch-tunnel", "cli", 23001);
    const project = &cfg.projects[0];
    project.enable_app_forward = true;
    const app_listen_port = try allocator.dupe(u8, "23002");
    allocator.free(project.port_mappings[0].listen_port);
    project.port_mappings[0].listen_port = app_listen_port;
    const source: config.DdnsConfig = .{
        .name = "switch-test",
        .dns_provider = "alidns",
        .ipv4 = .{ .enable = false },
        .ipv6 = .{ .enable = false },
    };
    const ddns_cfg = try allocator.alloc(config.DdnsConfig, 1);
    errdefer allocator.free(ddns_cfg);
    ddns_cfg[0] = try source.clone(allocator);
    cfg.ddns_configs = ddns_cfg;
    return cfg;
}

test "builtin FRPC node starts without projects and follows the global switch" {
    if (!build_options.frpc_mode) return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var initial = try makeBaseConfig(allocator);
    try addBuiltinFrpcNode(allocator, &initial.frpc_nodes, "standalone", "127.0.0.1", 23010, "", true);
    var controller = try runtime_controller.RuntimeController.init(allocator, initial);
    defer controller.deinit();
    _ = try controller.start();
    try testing.expect(frpc_forward.hasStartedServices());

    var disabled = try makeBaseConfig(allocator);
    disabled.frpc_enabled = false;
    try addBuiltinFrpcNode(allocator, &disabled.frpc_nodes, "standalone", "127.0.0.1", 23010, "", true);
    const disabled_report = controller.applyConfig(&disabled);
    if (build_options.uci_mode) {
        try testing.expect(disabled_report.status != .rejected);
    } else {
        try testing.expectEqual(runtime_controller.ApplyStatus.success, disabled_report.status);
    }
    try testing.expect(!frpc_forward.hasStartedServices());

    var enabled = try makeBaseConfig(allocator);
    try addBuiltinFrpcNode(allocator, &enabled.frpc_nodes, "standalone", "127.0.0.1", 23010, "", true);
    const enabled_report = controller.applyConfig(&enabled);
    if (build_options.uci_mode) {
        try testing.expect(enabled_report.status != .rejected);
    } else {
        try testing.expectEqual(runtime_controller.ApplyStatus.success, enabled_report.status);
    }
    try testing.expect(frpc_forward.hasStartedServices());
}

test "full chain: global feature switches stop and restore only their own services" {
    if (!build_options.frpc_mode or !build_options.frps_mode or !build_options.ddns_mode) return error.SkipZigTest;
    const ddns = @import("impl/ddns_manager.zig");
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var echo = EchoServer{ .port = echo_port };
    try echo.start();
    defer echo.shutdown();
    var controller = try runtime_controller.RuntimeController.init(allocator, try make_feature_switch_config(allocator, false, false, false));
    defer controller.deinit();
    _ = try controller.start();
    try waitForTunnel(23002, "app-forward-at-startup");
    try waitForRefused(23000);
    try testing.expect(!frpc_forward.hasStartedServices());
    try testing.expect(!ddns.hasStartedServices());

    for ([_]struct { frpc: bool, frps: bool, ddns: bool }{
        .{ .frpc = true, .frps = true, .ddns = true },
        .{ .frpc = false, .frps = true, .ddns = true },
        .{ .frpc = true, .frps = true, .ddns = false },
        .{ .frpc = false, .frps = false, .ddns = true },
        .{ .frpc = true, .frps = true, .ddns = true },
    }) |flags| {
        var candidate = try make_feature_switch_config(allocator, flags.frpc, flags.frps, flags.ddns);
        const report = controller.applyConfig(&candidate);
        // UCI builds may run without an OpenWrt firewall on the test host.
        if (build_options.uci_mode) {
            try testing.expect(report.status != .rejected);
        } else {
            try testing.expectEqual(runtime_controller.ApplyStatus.success, report.status);
        }
        try testing.expectEqual(@as(u32, 0), report.changed_projects);
        try waitForTunnel(23002, "app-forward-after-reload");
        if (flags.frps) try waitForConnect(23000) else try waitForRefused(23000);
        if (flags.frpc) try waitForTunnel(23001, "frp-tunnel-after-reload") else try waitForRefused(23001);
        try testing.expectEqual(flags.ddns, ddns.hasStartedServices());
    }
}

test "full chain: builtin transport TLS options control plaintext and forced-TLS connections" {
    if (build_options.frpc_mode and build_options.frps_mode) {
        const backing = testing.allocator;
        var arena_state = std.heap.ArenaAllocator.init(backing);
        defer arena_state.deinit();
        const allocator = arena_state.allocator();

        var echo = EchoServer{ .port = echo_port };
        try echo.start();
        defer echo.shutdown();

        // 1. Default builtin client (tls_enable = true) connects to default builtin server (tls_force = null).
        var cfg = try makeBaseConfig(allocator);
        try addBuiltinFrpsNode(allocator, &cfg.frps_nodes, "srv", tls_frps_port, "token-tls");
        try addBuiltinFrpcNode(allocator, &cfg.frpc_nodes, "cli", "127.0.0.1", tls_frps_port, "token-tls", true);
        try addSingleTunnelProject(allocator, &cfg, "tls-tunnel", "cli", tls_remote);

        var controller = try runtime_controller.RuntimeController.init(allocator, cfg);
        defer controller.deinit();
        _ = try controller.start();
        try waitForTunnel(tls_remote, "default-tls-on");

        // 2. Client with tls_enable = false connects to server with tls_force = false.
        var plain_cfg = try makeBaseConfig(allocator);
        try plain_cfg.frps_nodes.put(try allocator.dupe(u8, "srv"), .{
            .bind_addr = try allocator.dupe(u8, "127.0.0.1"),
            .bind_port = tls_frps_port,
            .auth_token = try allocator.dupe(u8, "token-tls"),
            .tls_force = false,
        });
        try addBuiltinFrpcNode(allocator, &plain_cfg.frpc_nodes, "cli", "127.0.0.1", tls_frps_port, "token-tls", false);
        try addSingleTunnelProject(allocator, &plain_cfg, "tls-tunnel", "cli", tls_remote);

        const plain_report = controller.applyConfig(&plain_cfg);
        try testing.expect(plain_report.status != .rejected);
        try waitForTunnel(tls_remote, "plain-allowed");

        // 3. Server with tls_force = true rejects client with tls_enable = false.
        var mismatch_cfg = try makeBaseConfig(allocator);
        try mismatch_cfg.frps_nodes.put(try allocator.dupe(u8, "srv"), .{
            .bind_addr = try allocator.dupe(u8, "127.0.0.1"),
            .bind_port = tls_frps_port,
            .auth_token = try allocator.dupe(u8, "token-tls"),
            .tls_force = true,
        });
        try addBuiltinFrpcNode(allocator, &mismatch_cfg.frpc_nodes, "cli", "127.0.0.1", tls_frps_port, "token-tls", false);
        try addSingleTunnelProject(allocator, &mismatch_cfg, "tls-tunnel", "cli", tls_remote);

        const mismatch_report = controller.applyConfig(&mismatch_cfg);
        try testing.expect(mismatch_report.status != .rejected);
        try waitForRefused(tls_remote);
        compat.sleepNanos(1000 * std.time.ns_per_ms);
        try testing.expect(!canConnect(tls_remote));

        // 4. Reloading client back to tls_enable = true restores the tunnel against the forced-TLS server.
        var restored_cfg = try makeBaseConfig(allocator);
        try restored_cfg.frps_nodes.put(try allocator.dupe(u8, "srv"), .{
            .bind_addr = try allocator.dupe(u8, "127.0.0.1"),
            .bind_port = tls_frps_port,
            .auth_token = try allocator.dupe(u8, "token-tls"),
            .tls_force = true,
        });
        try addBuiltinFrpcNode(allocator, &restored_cfg.frpc_nodes, "cli", "127.0.0.1", tls_frps_port, "token-tls", true);
        try addSingleTunnelProject(allocator, &restored_cfg, "tls-tunnel", "cli", tls_remote);

        const restored_report = controller.applyConfig(&restored_cfg);
        try testing.expect(restored_report.status != .rejected);
        try waitForTunnel(tls_remote, "forced-tls-restored");
    } else {
        return error.SkipZigTest;
    }
}
