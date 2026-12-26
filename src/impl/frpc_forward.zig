const std = @import("std");
const types = @import("../config/types.zig");
const project_status = @import("project_status.zig");
const libfrp = @import("frpc/libfrpc.zig");
const common = @import("app_forward/common.zig");
const frp_common = @import("frp_common.zig");
const event_log = @import("../event_log.zig");
const build_options = @import("build_options");
const compat = @import("../compat.zig");
const external_config = @import("external_config.zig");

const ClientHolder = struct {
    client: libfrp.FrpcClient,
    started: bool = false,
    lock: std.Io.Mutex = .init,
};

var clients: ?std.StringHashMap(*ClientHolder) = null;
var clients_allocator: ?std.mem.Allocator = null;
var clients_lock: std.Io.Mutex = .init;

/// Includes reconnecting clients: successful start owns a long-lived worker.
pub fn hasStartedServices() bool {
    clients_lock.lockUncancelable(compat.io());
    defer clients_lock.unlock(compat.io());
    const map = if (clients) |*value| value else return false;
    var it = map.valueIterator();
    while (it.next()) |holder| {
        holder.*.lock.lockUncancelable(compat.io());
        const started = holder.*.started;
        holder.*.lock.unlock(compat.io());
        if (started) return true;
    }
    return false;
}

/// Initialize the process-wide FRPC client registry.
/// `allocator` owns every client, key, and registry allocation until `stopAll`.
/// Call this during service startup, before adding project-generated proxies.
pub fn initialize(allocator: std.mem.Allocator) void {
    clients_lock.lockUncancelable(compat.io());
    defer clients_lock.unlock(compat.io());

    if (clients != null) return;
    clients = std.StringHashMap(*ClientHolder).init(allocator);
    clients_allocator = allocator;
}

pub fn flushAllClients() !void {
    clients_lock.lockUncancelable(compat.io());
    defer clients_lock.unlock(compat.io());

    const map = if (clients) |*value| value else return;
    var first_error: ?anyerror = null;
    var it = map.iterator();
    while (it.next()) |entry| {
        const node_name = entry.key_ptr.*;
        const holder = entry.value_ptr.*;

        holder.lock.lockUncancelable(compat.io());
        flushFrpcClient(holder, node_name) catch |err| {
            if (first_error == null) first_error = err;
            std.log.warn("[FRPC] Failed to activate client {s}: {any}", .{ node_name, err });
        };
        holder.lock.unlock(compat.io());
    }
    if (first_error) |err| return err;
}

pub fn flushClients(node_names: *const std.StringHashMap(void)) !void {
    clients_lock.lockUncancelable(compat.io());
    defer clients_lock.unlock(compat.io());

    const map = if (clients) |*value| value else return;
    var first_error: ?anyerror = null;
    var it = map.iterator();
    while (it.next()) |entry| {
        const holder = entry.value_ptr.*;
        if (!node_names.contains(entry.key_ptr.*) and holder.started) continue;
        holder.lock.lockUncancelable(compat.io());
        flushFrpcClient(holder, entry.key_ptr.*) catch |err| {
            if (first_error == null) first_error = err;
            std.log.warn("[FRPC] Failed to activate client {s}: {any}", .{ entry.key_ptr.*, err });
        };
        holder.lock.unlock(compat.io());
    }
    if (first_error) |err| return err;
}
fn flushFrpcClient(holder: *ClientHolder, node_name: []const u8) !void {
    if (holder.started) {
        std.log.debug("[FRPC] Client {s} already started, flushing changes", .{node_name});
        try holder.client.flush();
    } else {
        try holder.client.start();
        holder.started = true;
        std.log.info("[FRPC] Client {s} started successfully", .{node_name});
    }
}

fn getOrCreateClient(
    node_name: []const u8,
    node: types.FrpcNode,
    contents: ?*const external_config.Contents,
) !*ClientHolder {
    clients_lock.lockUncancelable(compat.io());
    defer clients_lock.unlock(compat.io());

    const allocator = clients_allocator orelse return error.FrpcNotInitialized;
    const map = if (clients) |*value| value else return error.FrpcNotInitialized;
    if (map.get(node_name)) |holder_ptr| {
        return holder_ptr;
    }

    const holder = try allocator.create(ClientHolder);
    errdefer allocator.destroy(holder);

    const client = switch (node.source.mode) {
        .builtin => blk: {
            const token_opt: ?[]const u8 = if (node.token.len == 0) null else node.token;
            const log_level_opt: ?[]const u8 = if (node.log_level.len == 0) null else node.log_level;
            break :blk try libfrp.FrpcClient.initWithConfig(allocator, .{
                .server_addr = node.server,
                .server_port = node.port,
                .token = token_opt,
                .log_level = log_level_opt,
                .client_name = node_name,
                .use_encryption = node.use_encryption,
                .use_compression = node.use_compression,
                .tls_enable = node.tls_enable,
                .dashboard_addr = node.dashboard_addr,
                .dashboard_port = node.dashboard_port,
                .dashboard_user = node.dashboard_user,
                .dashboard_pwd = node.dashboard_pwd,
            });
        },
        .external_file => blk: {
            if (contents) |provided| {
                if (provided.get(.frpc, node_name)) |entry| {
                    break :blk try libfrp.FrpcClient.initFromContent(allocator, entry.content, node.source.format.toString(), node_name, node.use_encryption, node.use_compression);
                }
            }
            break :blk try libfrp.FrpcClient.initFromFile(allocator, node.source.path, node.source.format.toString(), node_name, node.use_encryption, node.use_compression);
        },
        .external_uci => try libfrp.FrpcClient.initFromContent(allocator, node.source.content, node.source.format.toString(), node_name, node.use_encryption, node.use_compression),
    };
    errdefer {
        var owned_client = client;
        owned_client.deinit();
    }
    holder.* = .{
        .client = client,
        .started = false,
        .lock = .init,
    };

    const key = try allocator.dupe(u8, node_name);
    errdefer allocator.free(key);
    try map.put(key, holder);
    return holder;
}

/// Create configured clients using the allocator established by `initialize`.
pub fn startConfiguredClients(
    nodes: *const std.StringHashMap(types.FrpcNode),
    contents: ?*const external_config.Contents,
) !void {
    var it = nodes.iterator();
    while (it.next()) |entry| {
        const node_name = entry.key_ptr.*;
        const node = entry.value_ptr.*;
        if (!node.enabled or node.source.mode == .builtin) continue;
        _ = try getOrCreateClient(node_name, node, contents);
    }
    try flushAllClients();
}

pub fn startConfiguredClientsForNodes(
    nodes: *const std.StringHashMap(types.FrpcNode),
    node_names: *const std.StringHashMap(void),
    contents: ?*const external_config.Contents,
) !void {
    var it = node_names.iterator();
    while (it.next()) |entry| {
        const node_name = entry.key_ptr.*;
        const node = nodes.get(node_name) orelse continue;
        if (!node.enabled or node.source.mode == .builtin) continue;
        _ = try getOrCreateClient(node_name, node, contents);
    }
    try flushClients(node_names);
}

fn addProxyForPorts(
    holder: *ClientHolder,
    mapping: types.PortMapping,
    local_ip: []const u8,
    local_port: u16,
    remote_port: u16,
    project_name: []const u8,
) !void {
    const allocator = holder.client.allocator;
    switch (mapping.protocol) {
        .tcp => {
            const proxy_name = try std.fmt.allocPrint(allocator, "proj_{s}_{d}_{s}", .{ project_name, remote_port, @tagName(mapping.protocol) });
            defer allocator.free(proxy_name);
            try holder.client.addTcpProxy(proxy_name, local_ip, local_port, remote_port);
        },
        .udp => {
            const proxy_name = try std.fmt.allocPrint(allocator, "proj_{s}_{d}_{s}", .{ project_name, remote_port, @tagName(mapping.protocol) });
            defer allocator.free(proxy_name);
            try holder.client.addUdpProxy(proxy_name, local_ip, local_port, remote_port);
        },
        .both => {
            const proxy_name_tcp = try std.fmt.allocPrint(allocator, "proj_{s}_{d}_tcp", .{ project_name, remote_port });
            defer allocator.free(proxy_name_tcp);
            try holder.client.addTcpProxy(proxy_name_tcp, local_ip, local_port, remote_port);

            const proxy_name_udp = try std.fmt.allocPrint(allocator, "proj_{s}_{d}_udp", .{ project_name, remote_port });
            defer allocator.free(proxy_name_udp);
            try holder.client.addUdpProxy(proxy_name_udp, local_ip, local_port, remote_port);
        },
    }
}

fn applyFrpcForMapping(
    handle: *const project_status.ProjectHandle,
    frpc_nodes: *const std.StringHashMap(types.FrpcNode),
    mapping: types.PortMapping,
    node_names: ?*const std.StringHashMap(void),
    contents: ?*const external_config.Contents,
) !void {
    std.log.debug("[FRPC] applyFrpcForMapping started for project {d}, mapping listen_port={s}, target_port={s}", .{ handle.id + 1, mapping.listen_port, mapping.target_port });

    if (mapping.frpc.len == 0) {
        std.log.debug("[FRPC] applyFrpcForMapping: no FRPC entries for this mapping, skipping", .{});
        return;
    }

    const listen_range = try common.parsePortRange(mapping.listen_port);
    const target_range = try common.parsePortRange(mapping.target_port);

    const listen_count: u32 = listen_range.end - listen_range.start + 1;
    const target_count: u32 = target_range.end - target_range.start + 1;
    if (listen_count != target_count) {
        std.log.warn("[FRPC] Port range mismatch listen={d}-{d} target={d}-{d}", .{ listen_range.start, listen_range.end, target_range.start, target_range.end });
        return;
    }

    var first_error: ?anyerror = null;
    for (mapping.frpc) |fwd| {
        if (node_names) |names| {
            if (!names.contains(fwd.node_name)) continue;
        }
        std.log.debug("[FRPC] Processing FRPC entry: node_name={s}, remote_port={d}", .{ fwd.node_name, fwd.remote_port });

        const node = frpc_nodes.get(fwd.node_name) orelse {
            std.log.warn("[FRPC] Node '{s}' not found in configuration", .{fwd.node_name});
            continue;
        };
        if (!node.enabled) {
            std.log.info("[FRPC] Node '{s}' is disabled, skipping", .{fwd.node_name});
            continue;
        }
        const remote_start: u16 = if (fwd.remote_port != 0) fwd.remote_port else target_range.start;
        if (@as(u32, remote_start) + (listen_count - 1) > 65535) {
            std.log.warn("[FRPC] Remote port range overflow starting at {d} (count {d})", .{ remote_start, listen_count });
            continue;
        }

        const holder = try getOrCreateClient(fwd.node_name, node, contents);

        holder.lock.lockUncancelable(compat.io());
        defer holder.lock.unlock(compat.io());

        var idx: u32 = 0;
        while (idx < listen_count) : (idx += 1) {
            const offset: u16 = @as(u16, @intCast(idx));
            const local_port: u16 = target_range.start + offset;
            const remote_port: u16 = remote_start + offset;
            std.log.debug("[FRPC] Adding proxy: local_port={d}, remote_port={d}, node={s}", .{ local_port, remote_port, fwd.node_name });

            addProxyForPorts(holder, mapping, handle.cfg.target_address, local_port, remote_port, handle.cfg.section_name) catch |err| {
                std.log.warn("[FRPC] Failed to add proxy for node {s} port {d}: {any}", .{ fwd.node_name, remote_port, err });
                if (first_error == null) first_error = err;
                continue;
            };
        }
        // flushFrpcClient(holder, fwd.node_name);
    }

    if (first_error) |err| return err;
    std.log.debug("[FRPC] applyFrpcForMapping completed for project {d}", .{handle.id + 1});
}

pub fn startForwarding(
    handle: *const project_status.ProjectHandle,
    frpc_nodes: *const std.StringHashMap(types.FrpcNode),
    contents: ?*const external_config.Contents,
) !void {
    var first_error: ?anyerror = null;
    for (handle.cfg.port_mappings) |mapping| {
        applyFrpcForMapping(handle, frpc_nodes, mapping, null, contents) catch |err| {
            std.log.warn("[FRPC] Failed to apply mapping: {any}", .{err});
            if (first_error == null) first_error = err;
        };
    }
    if (first_error) |err| return err;
}

pub fn startForwardingForNodes(
    handle: *const project_status.ProjectHandle,
    frpc_nodes: *const std.StringHashMap(types.FrpcNode),
    node_names: *const std.StringHashMap(void),
    contents: ?*const external_config.Contents,
) !void {
    var first_error: ?anyerror = null;
    for (handle.cfg.port_mappings) |mapping| {
        applyFrpcForMapping(handle, frpc_nodes, mapping, node_names, contents) catch |err| {
            std.log.warn("[FRPC] Failed to apply filtered mapping: {any}", .{err});
            if (first_error == null) first_error = err;
        };
    }
    if (first_error) |err| return err;
}

pub fn removeClient(node_name: []const u8) bool {
    clients_lock.lockUncancelable(compat.io());
    defer clients_lock.unlock(compat.io());

    const allocator = clients_allocator orelse {
        std.log.err("[FRPC] Client registry has no allocator", .{});
        return false;
    };
    const map = if (clients) |*value| value else return true;
    const removed = map.fetchRemove(node_name) orelse return true;
    const holder = removed.value;
    defer allocator.destroy(holder);
    holder.lock.lockUncancelable(compat.io());
    defer holder.lock.unlock(compat.io());
    var success = true;
    if (holder.started) {
        holder.client.stop() catch |err| {
            success = false;
            std.log.warn("[FRPC] Failed to stop client {s}: {any}", .{ node_name, err });
        };
    }
    holder.client.deinit();
    allocator.free(removed.key);
    return success;
}

pub fn removeClients(node_names: *const std.StringHashMap(void)) u32 {
    var failures: u32 = 0;
    var it = node_names.iterator();
    while (it.next()) |entry| {
        if (!removeClient(entry.key_ptr.*)) failures += 1;
    }
    return failures;
}

pub fn stopAll() void {
    if (clients == null) return;
    clients_lock.lockUncancelable(compat.io());
    defer clients_lock.unlock(compat.io());

    var map = &clients.?;
    const allocator = clients_allocator orelse {
        std.log.err("[FRPC] Client registry has no allocator", .{});
        return;
    };

    var it = map.iterator();
    while (it.next()) |entry| {
        if (entry.value_ptr.*.started) {
            entry.value_ptr.*.client.stop() catch |err| {
                std.log.warn("[FRPC] Failed to stop client {s}: {any}", .{ entry.key_ptr.*, err });
            };
        }
        entry.value_ptr.*.client.deinit();
        allocator.free(entry.key_ptr.*);
        allocator.destroy(entry.value_ptr.*);
    }
    map.deinit();
    clients = null;
    clients_allocator = null;
}

/// Aggregated FRPC client status
pub const FrpcClientStatus = struct {
    status: []const u8,
    last_error: []const u8,
    node_name: []const u8,
};

/// Get the aggregated status of all FRPC clients
/// Returns the "worst" status and the latest error if any
pub fn getAggregatedStatus(allocator: std.mem.Allocator) !struct {
    status: []const u8,
    last_error: []const u8,
    client_count: usize,
} {
    clients_lock.lockUncancelable(compat.io());
    defer clients_lock.unlock(compat.io());

    if (clients == null) {
        return .{
            .status = try allocator.dupe(u8, "stopped"),
            .last_error = try allocator.dupe(u8, ""),
            .client_count = 0,
        };
    }

    var map = clients.?;
    var has_error = false;
    var has_connecting = false;
    var has_connected = false;
    var last_error_msg: []const u8 = "";
    var client_count: usize = 0;

    var it = map.iterator();
    while (it.next()) |entry| {
        client_count += 1;
        const holder = entry.value_ptr.*;

        if (!holder.started) continue;

        // Get status from the FRPC client
        const status_json = holder.client.getStatus(allocator) catch |err| {
            std.log.warn("[FRPC] Failed to get status for client: {any}", .{err});
            continue;
        };
        defer allocator.free(status_json);

        // Parse the status JSON to extract status and last_error
        // Format: {"status":"...","last_error":"..."}
        const parsed = frp_common.parseStatusJson(allocator, status_json) catch |err| {
            std.log.warn("[FRPC] Failed to parse status JSON: {any}", .{err});
            continue;
        };
        defer allocator.free(parsed.status);
        defer allocator.free(parsed.last_error);

        // Track the worst status
        if (std.mem.eql(u8, parsed.status, "error")) {
            has_error = true;
            if (parsed.last_error.len > 0) {
                // Log the error to the event log
                const sanitized_error = frp_common.sanitizeErrorForLog(allocator, parsed.last_error) catch |sanitize_err| blk: {
                    const fallback = "[redacted sensitive frp error]";
                    std.log.warn("[FRPC] Failed to sanitize error for event log: {any}", .{sanitize_err});
                    event_log.logEvent(.frpc_error, fallback, -1);
                    break :blk null;
                };
                if (sanitized_error) |message| {
                    defer allocator.free(message);
                    event_log.logEvent(.frpc_error, message, -1);
                }
                // Keep the latest non-empty error
                if (last_error_msg.len > 0) allocator.free(last_error_msg);
                last_error_msg = allocator.dupe(u8, parsed.last_error) catch "";
            }
        } else if (std.mem.eql(u8, parsed.status, "connecting")) {
            has_connecting = true;
        } else if (std.mem.eql(u8, parsed.status, "connected")) {
            has_connected = true;
        }
    }

    // Determine overall status
    const overall_status = if (has_error)
        "error"
    else if (has_connecting)
        "connecting"
    else if (has_connected)
        "connected"
    else
        "stopped";

    return .{
        .status = try allocator.dupe(u8, overall_status),
        .last_error = if (last_error_msg.len > 0) last_error_msg else try allocator.dupe(u8, ""),
        .client_count = client_count,
    };
}

/// Get the status of a specific FRPC client by node name
/// Caller owns all returned strings and must free them
pub fn getClientStatus(allocator: std.mem.Allocator, node_name: []const u8) !struct {
    status: []const u8,
    last_error: []const u8,
    logs: []const u8,
} {
    clients_lock.lockUncancelable(compat.io());
    defer clients_lock.unlock(compat.io());

    // No clients initialized
    if (clients == null) {
        return .{
            .status = try allocator.dupe(u8, "stopped"),
            .last_error = try allocator.dupe(u8, ""),
            .logs = try allocator.dupe(u8, ""),
        };
    }
    const map = clients.?;

    const holder = map.get(node_name) orelse {
        // Node not found
        return .{
            .status = try allocator.dupe(u8, "stopped"),
            .last_error = try allocator.dupe(u8, ""),
            .logs = try allocator.dupe(u8, ""),
        };
    };

    // Client exists but not started
    if (!holder.started) {
        return .{
            .status = try allocator.dupe(u8, "stopped"),
            .last_error = try allocator.dupe(u8, ""),
            .logs = try allocator.dupe(u8, ""),
        };
    }

    // Client is started - get actual status and logs
    const status_json = try holder.client.getStatus(allocator);
    defer allocator.free(status_json);
    const logs = try holder.client.getLogs(allocator);
    errdefer allocator.free(logs);

    const parsed = try frp_common.parseStatusJson(allocator, status_json);
    // Note: logs is already owned by caller, parsed.status and parsed.last_error also owned

    return .{
        .status = parsed.status,
        .last_error = parsed.last_error,
        .logs = logs,
    };
}

/// Clear the logs of a specific FRP client by node name
/// This is idempotent - returns success if node not found or not started
pub fn clearClientLogs(node_name: []const u8) void {
    clients_lock.lockUncancelable(compat.io());
    defer clients_lock.unlock(compat.io());

    if (clients == null) return;

    const map = clients.?;
    const holder = map.get(node_name) orelse return;

    if (!holder.started) return;

    holder.client.clearLogs();
}

/// Get all proxy statistics for an FRPC client
/// Returns JSON string: [{"name":"...","type":"...","status":"...",...}]
pub fn getProxyStats(allocator: std.mem.Allocator, node_name: []const u8) ![]const u8 {
    clients_lock.lockUncancelable(compat.io());
    defer clients_lock.unlock(compat.io());

    // No clients initialized
    if (clients == null) {
        // Return empty array
        return std.fmt.allocPrint(allocator, "{{\"error\":\"no clients\"}}", .{});
    }

    const map = clients.?;
    const holder = map.get(node_name) orelse {
        // Node not found - return empty array
        return std.fmt.allocPrint(allocator, "{{\"error\":\"node {s} not found\"}}", .{node_name});
    };

    // Client exists but not started
    if (!holder.started) {
        return std.fmt.allocPrint(allocator, "{{\"error\":\"node {s} not started\"}}", .{node_name});
    }

    // Client is started - get all proxy stats
    return holder.client.getProxyTrafficStats(allocator);
}

test "frpc forward: registry retains its service allocator" {
    const allocator = std.testing.allocator;

    stopAll();
    initialize(allocator);
    defer stopAll();

    const registry_allocator = clients_allocator orelse unreachable;
    try std.testing.expectEqual(allocator.ptr, registry_allocator.ptr);
    try std.testing.expect(allocator.vtable == registry_allocator.vtable);
}

test "frpc forward: aggregated status is stopped when no clients exist" {
    const allocator = std.testing.allocator;

    const result = try getAggregatedStatus(allocator);
    defer allocator.free(result.status);
    defer allocator.free(result.last_error);

    try std.testing.expectEqualStrings("stopped", result.status);
    try std.testing.expectEqualStrings("", result.last_error);
    try std.testing.expectEqual(@as(usize, 0), result.client_count);
}

pub const ClientSummary = struct {
    name: []const u8,
    status: []const u8,
    client_count: usize,
    last_error: []const u8,
};

pub fn freeClientSummaries(allocator: std.mem.Allocator, items: []ClientSummary) void {
    for (items) |item| {
        allocator.free(item.name);
        allocator.free(item.status);
        allocator.free(item.last_error);
    }
    allocator.free(items);
}

/// Returns a slice of per-node client summaries. Caller must call freeClientSummaries.
pub fn getAllClientSummaries(allocator: std.mem.Allocator) ![]ClientSummary {
    var node_names = std.array_list.Managed([]const u8).init(allocator);
    defer {
        for (node_names.items) |n| allocator.free(n);
        node_names.deinit();
    }
    {
        clients_lock.lockUncancelable(compat.io());
        defer clients_lock.unlock(compat.io());
        if (clients) |map| {
            var it = map.iterator();
            while (it.next()) |entry| {
                try node_names.append(try allocator.dupe(u8, entry.key_ptr.*));
            }
        }
    }

    var list = std.array_list.Managed(ClientSummary).init(allocator);
    errdefer {
        for (list.items) |item| {
            allocator.free(item.name);
            allocator.free(item.status);
            allocator.free(item.last_error);
        }
        list.deinit();
    }

    for (node_names.items) |name| {
        const result = getClientStatus(allocator, name) catch |err| {
            std.log.warn("[FRPC] getAllClientSummaries: getClientStatus failed for {s}: {any}", .{ name, err });
            continue;
        };
        defer allocator.free(result.logs);
        errdefer allocator.free(result.status);
        errdefer allocator.free(result.last_error);
        const name_copy = try allocator.dupe(u8, name);
        errdefer allocator.free(name_copy);
        try list.append(ClientSummary{
            .name = name_copy,
            .status = result.status,
            .client_count = 1,
            .last_error = result.last_error,
        });
    }

    return list.toOwnedSlice();
}
