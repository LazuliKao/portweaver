const std = @import("std");
const build_options = @import("build_options");
const compat = @import("../../compat.zig");
const signal_compat = @import("../../signal_compat.zig");
const c = @import("c_golibs");
const dashboard_assets = if (build_options.frpc_dashboard_mode) @import("frpc_dashboard_assets") else struct {};

pub const FrpcError = error{
    InitFailed,
    CreateClientFailed,
    AddProxyFailed,
    FlushFailed,
    StartFailed,
    StopFailed,
    DestroyFailed,
    InvalidClientID,
};

pub const ProxyType = enum {
    tcp,
    udp,
};

var frpc_initialized: bool = false;
var frpc_init_lock: std.Io.Mutex = .init;

extern fn FrpcSetEmbeddedAssets(data: ?[*]const u8, length: usize) c_int;

fn ensureFrpcInit() !void {
    // Re-apply on every entry because Zig's test runner re-initializes
    // std.Io.Threaded between tests, clearing SA_ONSTACK on SIGPIPE/SIGIO.
    signal_compat.ensureGoSignalHandlersOnStack();

    frpc_init_lock.lockUncancelable(compat.io());
    defer frpc_init_lock.unlock(compat.io());

    if (frpc_initialized) return;

    _ = c.FrpcInit();
    if (comptime build_options.frpc_dashboard_mode) {
        if (FrpcSetEmbeddedAssets(dashboard_assets.data.ptr, dashboard_assets.data.len) != 0) {
            std.log.err("[FRPC] Failed to register embedded dashboard assets", .{});
            return FrpcError.InitFailed;
        }
    }
    frpc_initialized = true;
}

pub const FrpcClient = struct {
    id: c_int,
    allocator: std.mem.Allocator,
    use_encryption: bool,
    use_compression: bool,

    pub const Config = struct {
        server_addr: []const u8,
        server_port: u16,
        token: ?[]const u8 = null,
        log_level: ?[]const u8 = null,
        client_name: ?[]const u8 = null,
        use_encryption: bool = true,
        use_compression: bool = true,
        tls_enable: bool = true,
        dashboard_addr: ?[]const u8 = null,
        dashboard_port: ?u16 = null,
        dashboard_user: ?[]const u8 = null,
        dashboard_pwd: ?[]const u8 = null,
    };

    const CFrpcConfig = extern struct {
        client_name: ?[*:0]const u8,
        server_addr: ?[*:0]const u8,
        server_port: ?*c_int,
        token: ?[*:0]const u8,
        log_level: ?[*:0]const u8,
        use_encryption: ?*bool,
        use_compression: ?*bool,
        tls_enable: ?*bool,
        dashboard_addr: ?[*:0]const u8,
        dashboard_port: ?*c_int,
        dashboard_user: ?[*:0]const u8,
        dashboard_pwd: ?[*:0]const u8,
    };

    extern fn FrpcCreateClientWithConfig(config: *const CFrpcConfig) c_int;
    extern fn FrpcCreateClientFromFile(path: [*:0]const u8, format: [*:0]const u8, client_name: [*:0]const u8) c_int;
    extern fn FrpcCreateClientFromContent(content: [*:0]const u8, format: [*:0]const u8, client_name: [*:0]const u8) c_int;
    extern fn FrpcValidateConfig(content: [*:0]const u8, format: [*:0]const u8) [*:0]u8;

    pub fn init(allocator: std.mem.Allocator, server_addr: []const u8, server_port: u16, token: ?[]const u8, log_level: ?[]const u8, client_name: ?[]const u8, use_encryption: bool, use_compression: bool, tls_enable: bool) !FrpcClient {
        return initWithConfig(allocator, .{
            .server_addr = server_addr,
            .server_port = server_port,
            .token = token,
            .log_level = log_level,
            .client_name = client_name,
            .use_encryption = use_encryption,
            .use_compression = use_compression,
            .tls_enable = tls_enable,
        });
    }

    pub fn initWithConfig(allocator: std.mem.Allocator, config: Config) !FrpcClient {
        try ensureFrpcInit();

        const toCString = struct {
            fn call(alloc: std.mem.Allocator, str: ?[]const u8) !?[*:0]const u8 {
                if (str) |s| {
                    return try alloc.dupeSentinel(u8, s, 0);
                }
                return null;
            }
        }.call;

        const c_name = try toCString(allocator, config.client_name);
        defer if (c_name) |p| allocator.free(std.mem.span(p));

        const c_addr = try allocator.dupeSentinel(u8, config.server_addr, 0);
        defer allocator.free(c_addr);

        const c_token = try toCString(allocator, config.token);
        defer if (c_token) |p| allocator.free(std.mem.span(p));

        const c_log_level = try toCString(allocator, config.log_level);
        defer if (c_log_level) |p| allocator.free(std.mem.span(p));

        const c_dash_addr = try toCString(allocator, config.dashboard_addr);
        defer if (c_dash_addr) |p| allocator.free(std.mem.span(p));

        const c_dash_user = try toCString(allocator, config.dashboard_user);
        defer if (c_dash_user) |p| allocator.free(std.mem.span(p));

        const c_dash_pwd = try toCString(allocator, config.dashboard_pwd);
        defer if (c_dash_pwd) |p| allocator.free(std.mem.span(p));

        var server_port_val: c_int = @intCast(config.server_port);
        var use_encryption_val: bool = config.use_encryption;
        var use_compression_val: bool = config.use_compression;
        var tls_enable_val: bool = config.tls_enable;
        var dash_port_val: c_int = 0;

        const c_config = CFrpcConfig{
            .client_name = c_name,
            .server_addr = c_addr.ptr,
            .server_port = &server_port_val,
            .token = c_token,
            .log_level = c_log_level,
            .use_encryption = &use_encryption_val,
            .use_compression = &use_compression_val,
            .tls_enable = &tls_enable_val,
            .dashboard_addr = c_dash_addr,
            .dashboard_port = if (config.dashboard_port) |p| blk: {
                dash_port_val = @intCast(p);
                break :blk &dash_port_val;
            } else null,
            .dashboard_user = c_dash_user,
            .dashboard_pwd = c_dash_pwd,
        };

        const client_id = FrpcCreateClientWithConfig(&c_config);
        if (client_id < 0) {
            return FrpcError.CreateClientFailed;
        }

        return FrpcClient{
            .id = client_id,
            .allocator = allocator,
            .use_encryption = config.use_encryption,
            .use_compression = config.use_compression,
        };
    }

    pub fn initFromFile(allocator: std.mem.Allocator, path: []const u8, format: []const u8, client_name: []const u8, use_encryption: bool, use_compression: bool) !FrpcClient {
        try ensureFrpcInit();
        const c_path = try allocator.dupeSentinel(u8, path, 0);
        defer allocator.free(c_path);
        const c_format = try allocator.dupeSentinel(u8, format, 0);
        defer allocator.free(c_format);
        const c_name = try allocator.dupeSentinel(u8, client_name, 0);
        defer allocator.free(c_name);

        const client_id = FrpcCreateClientFromFile(c_path.ptr, c_format.ptr, c_name.ptr);
        if (client_id < 0) return FrpcError.CreateClientFailed;
        return .{ .id = client_id, .allocator = allocator, .use_encryption = use_encryption, .use_compression = use_compression };
    }

    pub fn initFromContent(allocator: std.mem.Allocator, content: []const u8, format: []const u8, client_name: []const u8, use_encryption: bool, use_compression: bool) !FrpcClient {
        try ensureFrpcInit();
        const c_content = try allocator.dupeSentinel(u8, content, 0);
        defer allocator.free(c_content);
        const c_format = try allocator.dupeSentinel(u8, format, 0);
        defer allocator.free(c_format);
        const c_name = try allocator.dupeSentinel(u8, client_name, 0);
        defer allocator.free(c_name);

        const client_id = FrpcCreateClientFromContent(c_content.ptr, c_format.ptr, c_name.ptr);
        if (client_id < 0) return FrpcError.CreateClientFailed;
        return .{ .id = client_id, .allocator = allocator, .use_encryption = use_encryption, .use_compression = use_compression };
    }

    pub fn addTcpProxy(self: *FrpcClient, proxy_name: []const u8, local_ip: []const u8, local_port: u16, remote_port: u16) !void {
        const c_name = try self.allocator.dupeSentinel(u8, proxy_name, 0);
        defer self.allocator.free(c_name);

        const c_ip = try self.allocator.dupeSentinel(u8, local_ip, 0);
        defer self.allocator.free(c_ip);

        const result = c.FrpcAddTcpProxy(self.id, c_name.ptr, c_ip.ptr, @intCast(local_port), @intCast(remote_port), if (self.use_encryption) @as(c_int, 1) else @as(c_int, 0), if (self.use_compression) @as(c_int, 1) else @as(c_int, 0));
        if (result < 0) {
            return FrpcError.AddProxyFailed;
        }
    }

    pub fn addUdpProxy(self: *FrpcClient, proxy_name: []const u8, local_ip: []const u8, local_port: u16, remote_port: u16) !void {
        const c_name = try self.allocator.dupeSentinel(u8, proxy_name, 0);
        defer self.allocator.free(c_name);

        const c_ip = try self.allocator.dupeSentinel(u8, local_ip, 0);
        defer self.allocator.free(c_ip);

        const result = c.FrpcAddUdpProxy(self.id, c_name.ptr, c_ip.ptr, @intCast(local_port), @intCast(remote_port), if (self.use_encryption) @as(c_int, 1) else @as(c_int, 0), if (self.use_compression) @as(c_int, 1) else @as(c_int, 0));
        if (result < 0) {
            return FrpcError.AddProxyFailed;
        }
    }

    pub fn flush(self: *FrpcClient) !void {
        const result = c.FrpcFlushClient(self.id);
        if (result < 0) return FrpcError.FlushFailed;
    }

    pub fn start(self: *FrpcClient) !void {
        signal_compat.ensureGoSignalHandlersOnStack();
        const result = c.FrpcStartClient(self.id);
        if (result < 0) {
            return FrpcError.StartFailed;
        }
    }

    pub fn stop(self: *FrpcClient) !void {
        const result = c.FrpcStopClient(self.id);
        if (result < 0) {
            return FrpcError.StopFailed;
        }
    }

    pub fn deinit(self: *FrpcClient) void {
        _ = c.FrpcDestroyClient(self.id);
    }

    pub fn getStatus(self: *FrpcClient, allocator: std.mem.Allocator) ![]const u8 {
        const c_status = c.FrpcGetStatus(self.id);
        defer c.FrpcFreeString(c_status);

        const len = std.mem.len(c_status);
        return try allocator.dupe(u8, c_status[0..len]);
    }

    pub fn getLogs(self: *FrpcClient, allocator: std.mem.Allocator) ![]const u8 {
        const c_logs = c.FrpcGetLogs(self.id);
        defer c.FrpcFreeString(c_logs);

        const len = std.mem.len(c_logs);
        return try allocator.dupe(u8, c_logs[0..len]);
    }

    pub fn clearLogs(self: *FrpcClient) void {
        c.FrpcClearLogs(self.id);
    }

    pub fn getProxyTrafficStats(self: *FrpcClient, allocator: std.mem.Allocator) ![]const u8 {
        const c_result = c.FrpcGetProxyTrafficStats(self.id);
        if (c_result == null) return error.InvalidResponse;
        defer c.FrpcFreeString(c_result);

        const len = std.mem.len(c_result);
        return try allocator.dupe(u8, c_result[0..len]);
    }
};

/// Returns an allocated parser error, or an empty slice when configuration is valid.
pub fn validateConfig(allocator: std.mem.Allocator, content: []const u8, format: []const u8) ![]const u8 {
    const c_content = try allocator.dupeSentinel(u8, content, 0);
    defer allocator.free(c_content);
    const c_format = try allocator.dupeSentinel(u8, format, 0);
    defer allocator.free(c_format);

    const c_error = FrpcClient.FrpcValidateConfig(c_content.ptr, c_format.ptr);
    defer c.FrpcFreeString(c_error);
    return allocator.dupe(u8, std.mem.span(c_error));
}

pub fn getVersion(allocator: std.mem.Allocator) ![]const u8 {
    const c_version = c.FrpcGetVersion();
    defer c.FrpcFreeString(c_version);

    const len = std.mem.len(c_version);
    return try allocator.dupe(u8, c_version[0..len]);
}

pub fn cleanup() void {
    c.FrpcCleanup();
}
