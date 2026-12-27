const std = @import("std");
const build_options = @import("build_options");
const compat = @import("../../compat.zig");
const signal_compat = @import("../../signal_compat.zig");
const c = @import("c_golibs");
const dashboard_assets = if (build_options.frps_dashboard_mode) @import("frps_dashboard_assets") else struct {};

pub const FrpsError = error{
    InitFailed,
    CreateServerFailed,
    StartFailed,
    StopFailed,
    DestroyFailed,
    InvalidServerError,
};

var frps_initialized: bool = false;
var frps_init_lock: std.Io.Mutex = .init;

extern fn FrpsSetEmbeddedAssets(data: ?[*]const u8, length: usize) c_int;

fn ensureFrpsInit() !void {
    // Re-apply on every entry because Zig's test runner re-initializes
    // std.Io.Threaded between tests, clearing SA_ONSTACK on SIGPIPE/SIGIO.
    signal_compat.ensureGoSignalHandlersOnStack();

    frps_init_lock.lockUncancelable(compat.io());
    defer frps_init_lock.unlock(compat.io());

    if (frps_initialized) return;

    c.FrpsInit();
    if (comptime build_options.frps_dashboard_mode) {
        if (FrpsSetEmbeddedAssets(dashboard_assets.data.ptr, dashboard_assets.data.len) != 0) {
            std.log.err("[FRPS] Failed to register embedded dashboard assets", .{});
            return FrpsError.InitFailed;
        }
    }
    frps_initialized = true;
}

pub const FrpsServer = struct {
    id: c_int,
    allocator: std.mem.Allocator,

    pub const Config = struct {
        // === ServerConfig fields ===
        bind_addr: ?[]const u8 = null,
        bind_port: ?u16 = null,
        auth_token: ?[]const u8 = null,
        // === WebServerConfig fields (flattened) ===
        dashboard_addr: ?[]const u8 = null,
        dashboard_port: ?u16 = null,
        dashboard_user: ?[]const u8 = null,
        dashboard_pwd: ?[]const u8 = null,
        // === LogConfig fields ===
        log_level: ?[]const u8 = null,
        // === ServerTransportConfig fields (flattened) ===
        max_pool_count: ?u32 = null,
        max_ports_per_client: ?u32 = null,
        tcp_mux: ?bool = null,
        tls_force: ?bool = null,
        // === Access control ===
        allow_ports: ?[]const u8 = null,
    };

    // Keep consistent with Go struct definition
    const CFrpsConfig = extern struct {
        server_name: ?[*:0]const u8,
        bind_addr: ?[*:0]const u8,
        bind_port: ?*c_int,
        auth_token: ?[*:0]const u8,
        dashboard_addr: ?[*:0]const u8,
        dashboard_port: ?*c_int,
        dashboard_user: ?[*:0]const u8,
        dashboard_pwd: ?[*:0]const u8,
        log_level: ?[*:0]const u8,
        max_pool_count: ?*c_int,
        max_ports_per_client: ?*c_int,
        tcp_mux: ?*bool,
        tls_force: ?*bool,
        allow_ports: ?[*:0]const u8,
    };

    // Override the C import signature manually since the header might not be updated yet
    extern fn FrpsCreateServer(config: *const CFrpsConfig) c_int;
    extern fn FrpsCreateServerFromFile(path: [*:0]const u8, format: [*:0]const u8, server_name: [*:0]const u8) c_int;
    extern fn FrpsCreateServerFromContent(content: [*:0]const u8, format: [*:0]const u8, server_name: [*:0]const u8) c_int;
    extern fn FrpsValidateConfig(content: [*:0]const u8, format: [*:0]const u8) [*:0]u8;

    pub fn init(allocator: std.mem.Allocator, config: Config, server_name: []const u8) !FrpsServer {
        try ensureFrpsInit();

        // Helper to duplicate string to C string
        const toCString = struct {
            fn call(alloc: std.mem.Allocator, str: ?[]const u8) !?[*:0]const u8 {
                if (str) |s| {
                    return try alloc.dupeSentinel(u8, s, 0);
                }
                return null;
            }
        }.call;

        // Prepare C config struct
        const c_name = try toCString(allocator, server_name);
        errdefer if (c_name) |p| allocator.free(std.mem.span(p));

        const c_bind_addr = try toCString(allocator, config.bind_addr);
        errdefer if (c_bind_addr) |p| allocator.free(std.mem.span(p));

        const c_token = try toCString(allocator, config.auth_token);
        errdefer if (c_token) |p| allocator.free(std.mem.span(p));

        const c_dash_addr = try toCString(allocator, config.dashboard_addr);
        errdefer if (c_dash_addr) |p| allocator.free(std.mem.span(p));

        const c_dash_user = try toCString(allocator, config.dashboard_user);
        errdefer if (c_dash_user) |p| allocator.free(std.mem.span(p));

        const c_dash_pwd = try toCString(allocator, config.dashboard_pwd);
        errdefer if (c_dash_pwd) |p| allocator.free(std.mem.span(p));

        const c_log_level = try toCString(allocator, config.log_level);
        errdefer if (c_log_level) |p| allocator.free(std.mem.span(p));

        const c_allow_ports = try toCString(allocator, config.allow_ports);
        errdefer if (c_allow_ports) |p| allocator.free(std.mem.span(p));

        // Allocate space for optional integer/bool values
        var bind_port_val: c_int = undefined;
        var dash_port_val: c_int = undefined;
        var max_pool_val: c_int = undefined;
        var max_ports_val: c_int = undefined;
        var tcp_mux_val: bool = undefined;
        var tls_force_val: bool = undefined;

        const c_config = CFrpsConfig{
            .server_name = c_name,
            .bind_addr = c_bind_addr,
            .bind_port = if (config.bind_port) |p| blk: {
                bind_port_val = @intCast(p);
                break :blk &bind_port_val;
            } else null,
            .auth_token = c_token,
            .dashboard_addr = c_dash_addr,
            .dashboard_port = if (config.dashboard_port) |p| blk: {
                dash_port_val = @intCast(p);
                break :blk &dash_port_val;
            } else null,
            .dashboard_user = c_dash_user,
            .dashboard_pwd = c_dash_pwd,
            .log_level = c_log_level,
            .max_pool_count = if (config.max_pool_count) |p| blk: {
                max_pool_val = @intCast(p);
                break :blk &max_pool_val;
            } else null,
            .max_ports_per_client = if (config.max_ports_per_client) |p| blk: {
                max_ports_val = @intCast(p);
                break :blk &max_ports_val;
            } else null,
            .tcp_mux = if (config.tcp_mux) |p| blk: {
                tcp_mux_val = p;
                break :blk &tcp_mux_val;
            } else null,
            .tls_force = if (config.tls_force) |p| blk: {
                tls_force_val = p;
                break :blk &tls_force_val;
            } else null,
            .allow_ports = c_allow_ports,
        };

        const server_id = FrpsCreateServer(&c_config);

        // Cleanup C strings
        if (c_name) |p| allocator.free(std.mem.span(p));
        if (c_bind_addr) |p| allocator.free(std.mem.span(p));
        if (c_token) |p| allocator.free(std.mem.span(p));
        if (c_dash_addr) |p| allocator.free(std.mem.span(p));
        if (c_dash_user) |p| allocator.free(std.mem.span(p));
        if (c_dash_pwd) |p| allocator.free(std.mem.span(p));
        if (c_log_level) |p| allocator.free(std.mem.span(p));
        if (c_allow_ports) |p| allocator.free(std.mem.span(p));

        if (server_id < 0) {
            return FrpsError.CreateServerFailed;
        }

        return FrpsServer{
            .id = server_id,
            .allocator = allocator,
        };
    }

    /// Creates a server from an official FRPS configuration file.
    pub fn initFromFile(
        allocator: std.mem.Allocator,
        path: []const u8,
        format: []const u8,
        server_name: []const u8,
    ) !FrpsServer {
        try ensureFrpsInit();

        const c_path = try allocator.dupeSentinel(u8, path, 0);
        defer allocator.free(c_path);
        const c_format = try allocator.dupeSentinel(u8, format, 0);
        defer allocator.free(c_format);
        const c_name = try allocator.dupeSentinel(u8, server_name, 0);
        defer allocator.free(c_name);

        const server_id = FrpsCreateServerFromFile(c_path.ptr, c_format.ptr, c_name.ptr);
        if (server_id < 0) return FrpsError.CreateServerFailed;
        return .{ .id = server_id, .allocator = allocator };
    }

    /// Creates a server from official FRPS configuration text stored in UCI.
    pub fn initFromContent(
        allocator: std.mem.Allocator,
        content: []const u8,
        format: []const u8,
        server_name: []const u8,
    ) !FrpsServer {
        try ensureFrpsInit();

        const c_content = try allocator.dupeSentinel(u8, content, 0);
        defer allocator.free(c_content);
        const c_format = try allocator.dupeSentinel(u8, format, 0);
        defer allocator.free(c_format);
        const c_name = try allocator.dupeSentinel(u8, server_name, 0);
        defer allocator.free(c_name);

        const server_id = FrpsCreateServerFromContent(c_content.ptr, c_format.ptr, c_name.ptr);
        if (server_id < 0) return FrpsError.CreateServerFailed;
        return .{ .id = server_id, .allocator = allocator };
    }

    pub fn start(self: *FrpsServer) !void {
        signal_compat.ensureGoSignalHandlersOnStack();
        const result = c.FrpsStartServer(self.id);
        if (result < 0) {
            return FrpsError.StartFailed;
        }
    }

    pub fn stop(self: *FrpsServer) !void {
        const result = c.FrpsStopServer(self.id);
        if (result < 0) {
            return FrpsError.StopFailed;
        }
    }

    pub fn deinit(self: *FrpsServer) void {
        _ = c.FrpsDestroyServer(self.id);
    }

    /// Caller owns the returned status and last_error strings.
    pub fn getStats(self: *FrpsServer, allocator: std.mem.Allocator) !ServerStats {
        const c_status = c.FrpsGetStatus(self.id);
        defer c.FrpsFreeString(c_status);

        return parseServerStatsJson(allocator, std.mem.span(c_status));
    }

    pub fn getLogs(self: *FrpsServer, allocator: std.mem.Allocator) ![]const u8 {
        const c_logs = c.FrpsGetLogs(self.id);
        defer c.FrpsFreeString(c_logs);

        const len = std.mem.len(c_logs);
        return try allocator.dupe(u8, c_logs[0..len]);
    }

    pub fn clearLogs(self: *FrpsServer) void {
        c.FrpsClearLogs(self.id);
    }
};

/// Returns an allocated parser error, or an empty slice when configuration is valid.
pub fn validateConfig(allocator: std.mem.Allocator, content: []const u8, format: []const u8) ![]const u8 {
    const c_content = try allocator.dupeSentinel(u8, content, 0);
    defer allocator.free(c_content);
    const c_format = try allocator.dupeSentinel(u8, format, 0);
    defer allocator.free(c_format);

    const c_error = FrpsServer.FrpsValidateConfig(c_content.ptr, c_format.ptr);
    defer c.FrpsFreeString(c_error);
    return allocator.dupe(u8, std.mem.span(c_error));
}

pub fn getVersion(allocator: std.mem.Allocator) ![]const u8 {
    const c_version = c.FrpsGetVersion();
    defer c.FrpsFreeString(c_version);

    const len = std.mem.len(c_version);
    return try allocator.dupe(u8, c_version[0..len]);
}

pub const ServerStats = struct {
    status: []const u8 = "unknown",
    last_error: []const u8 = "",
    client_count: usize = 0,
    proxy_count: usize = 0,
    server_count: usize = 0,
};

pub fn getServerStats(allocator: std.mem.Allocator) !ServerStats {
    const c_stats = c.FrpsGetServerStats();
    defer c.FrpsFreeString(c_stats);

    const len = std.mem.len(c_stats);
    const json_str = c_stats[0..len];

    return parseServerStatsJson(allocator, json_str);
}

fn parseServerStatsJson(allocator: std.mem.Allocator, json: []const u8) !ServerStats {
    const parsed = try std.json.parseFromSlice(ServerStats, allocator, json, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    var stats = parsed.value;
    stats.status = try allocator.dupe(u8, stats.status);
    errdefer allocator.free(stats.status);
    stats.last_error = try allocator.dupe(u8, stats.last_error);
    return stats;
}

pub fn cleanup() void {
    c.FrpsCleanup();
}

test "frps stats: parseServerStatsJson extracts all fields" {
    const allocator = std.testing.allocator;
    const stats = try parseServerStatsJson(
        allocator,
        "{\"status\":\"running\",\"last_error\":\"bind \\\"failed\\\"\",\"client_count\":12,\"proxy_count\":34,\"server_count\":2}",
    );
    defer {
        allocator.free(stats.status);
        allocator.free(stats.last_error);
    }

    try std.testing.expectEqualStrings("running", stats.status);
    try std.testing.expectEqualStrings("bind \"failed\"", stats.last_error);
    try std.testing.expectEqual(@as(usize, 12), stats.client_count);
    try std.testing.expectEqual(@as(usize, 34), stats.proxy_count);
    try std.testing.expectEqual(@as(usize, 2), stats.server_count);
}

test "frps stats: parseServerStatsJson defaults missing fields" {
    const allocator = std.testing.allocator;
    const stats = try parseServerStatsJson(
        allocator,
        "{\"status\":\"degraded\",\"proxy_count\":7}",
    );
    defer {
        allocator.free(stats.status);
        allocator.free(stats.last_error);
    }

    try std.testing.expectEqualStrings("degraded", stats.status);
    try std.testing.expectEqualStrings("", stats.last_error);
    try std.testing.expectEqual(@as(usize, 0), stats.client_count);
    try std.testing.expectEqual(@as(usize, 7), stats.proxy_count);
    try std.testing.expectEqual(@as(usize, 0), stats.server_count);
}
