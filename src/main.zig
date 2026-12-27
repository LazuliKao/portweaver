const std = @import("std");
const build_options = @import("build_options");
const config = @import("config/mod.zig");
const ubus_server = if (build_options.ubus_mode) @import("ubus/server.zig") else void;
const uci = if (build_options.uci_mode) @import("uci/mod.zig") else void;
const event_log = @import("event_log.zig");
const process_lock = @import("process_lock.zig");
const file_log = @import("file_log.zig");
const reload = @import("reload.zig");
const version_info = @import("version_info.zig");
const RuntimeController = @import("runtime_controller.zig").RuntimeController;
const signal_compat = @import("signal_compat.zig");
const libddns = if (build_options.ddns_mode) @import("impl/ddns/libddns.zig") else struct {};
const wol = if (build_options.wol_mode) @import("impl/wol.zig") else struct {};

fn handleSignal(signal: std.posix.SIG) callconv(.c) void {
    if (signal == .HUP) process_lock.requestReload() else process_lock.requestShutdown();
}
var global_log_level: std.log.Level = .info;

pub const std_options: std.Options = .{
    .log_level = .debug,
    .logFn = myLogFn,
};

fn myLogFn(
    comptime level: std.log.Level,
    comptime scope: @EnumLiteral(),
    comptime format: []const u8,
    args: anytype,
) void {
    if (@backingInt(level) > @backingInt(global_log_level)) return;

    std.debug.print("[" ++ level.asText() ++ "] " ++ format ++ "\n", args);

    file_log.logToFile(level, scope, format, args);
}

fn handleVersionCommand(arena: std.mem.Allocator, json_mode: bool) !void {
    const info = version_info.collect(arena);
    const io = std.Options.debug_io;
    const stdout_file = std.Io.File.stdout();
    var write_buf: [4096]u8 = undefined;
    var stdout_writer = stdout_file.writer(io, &write_buf);
    const writer = &stdout_writer.interface;

    if (json_mode) {
        try writer.print("{f}", .{std.json.fmt(info, .{})});
        try writer.writeByte('\n');
    } else {
        try writer.print("PortWeaver version: {s}\n", .{info.version});
        try writer.print("  Forwarding backend: {s} ({s})\n", .{ info.forward_backend, info.backend_version });
        if (info.frp_version) |v| {
            try writer.print("  FRP version: {s}\n", .{v});
        }
        if (info.ddns_version) |v| {
            try writer.print("  DDNS version: {s}\n", .{v});
        }
        try writer.print("  Features: uci={any}, ubus={any}, frpc={any}, frps={any}, ddns={any}, nftables={any}, wol={any}\n", .{
            build_options.uci_mode,
            build_options.ubus_mode,
            build_options.frpc_mode,
            build_options.frps_mode,
            build_options.ddns_mode,
            build_options.nftables_mode,
            build_options.wol_mode,
        });
    }
    try stdout_writer.flush();
}

pub fn main(init: std.process.Init) !void {
    // Zig's std.Io.Threaded.init() (invoked by std/start.zig before main)
    // replaces Go's SA_ONSTACK SIGPIPE/SIGIO handlers with flags=0. Restore
    // SA_ONSTACK before any Go c-archive code runs. See src/signal_compat.zig.
    if (build_options.frpc_mode or build_options.frps_mode or build_options.ddns_mode) {
        signal_compat.ensureGoSignalHandlersOnStack();
    }

    const allocator = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());

    if (args.len >= 2 and std.mem.eql(u8, args[1], "version")) {
        const json_mode = args.len >= 3 and std.mem.eql(u8, args[2], "--json");
        try handleVersionCommand(init.arena.allocator(), json_mode);
        return;
    }
    errdefer {
        if (@errorReturnTrace()) |trace| {
            std.debug.dumpErrorReturnTrace(trace);
        }
    }

    // Ensure single instance ownership before starting services.
    try process_lock.ensureSingleInstance(allocator);
    defer process_lock.cleanup();

    // Initialize event logger
    event_log.initGlobal(allocator);
    defer event_log.deinitGlobal();

    if (build_options.wol_mode) {
        try wol.initGlobal(allocator);
    }
    defer if (build_options.wol_mode) wol.deinitGlobal();

    try process_lock.initEventNotifications();
    if (@import("builtin").os.tag != .windows) {
        const act = std.posix.Sigaction{
            .handler = .{ .handler = handleSignal },
            .mask = std.mem.zeroes(std.posix.sigset_t),
            .flags = std.posix.SA.RESTART | std.posix.SA.ONSTACK,
        };
        std.posix.sigaction(std.posix.SIG.HUP, &act, null);
        std.posix.sigaction(std.posix.SIG.TERM, &act, null);
        std.posix.sigaction(std.posix.SIG.INT, &act, null);
    }

    // Determine config source for initial load and future reloads
    const cfg_source: reload.ConfigSource = if (build_options.uci_mode) .uci else .json;
    const cfg_path: ?[]const u8 = if (build_options.uci_mode) null else parseConfigFile(args) catch |err| {
        std.log.err("Failed to parse config file argument: {any}", .{err});
        return err;
    };

    // 加载配置
    const result = try loadConfigFrom(allocator, cfg_source, cfg_path);

    defer file_log.deinitGlobalFileLogger();

    // RuntimeController takes ownership of the live config and every project
    // handle. Reload and UBUS only receive its explicit APIs.
    var runtime = try RuntimeController.init(allocator, result);
    defer runtime.deinit();

    reload.init(allocator, &runtime, cfg_source, cfg_path);
    defer reload.deinit();

    @import("impl/app_forward/forwarder_runtime.zig").logBackendVersion();
    std.log.info("PortWeaver starting with {d} project(s)...", .{runtime.projectCount()});
    if (build_options.frpc_mode) {
        std.log.info("FRPC client mode enabled (build flag)", .{});
    }
    if (build_options.frps_mode) {
        std.log.info("FRPS server mode enabled (build flag)", .{});
    }
    if (build_options.nftables_mode) {
        std.log.info("nftables mode enabled (build flag)", .{});
    }

    // 应用配置并启动服务
    const has_services = try runtime.start();

    const ubus_started = if (build_options.ubus_mode) started: {
        ubus_server.start(allocator, &runtime) catch |err| {
            std.log.warn("Failed to start ubus server: {any}", .{err});
            break :started false;
        };
        break :started true;
    } else false;
    defer if (build_options.ubus_mode and ubus_started) ubus_server.stop();

    std.log.info("PortWeaver started successfully.", .{});

    if (has_services or ubus_started or reload.isWatching()) {
        std.log.info("Runtime services are running. Press Ctrl+C to stop.\n", .{});

        while (true) {
            const event = process_lock.waitForEvent();
            switch (event) {
                .firewall => runtime.refreshNativeFirewall(),
                .shutdown => {
                    if (process_lock.shouldExitForTakeover()) {
                        std.log.info("PortWeaver takeover requested. Stopping services cleanly...", .{});
                    }
                    break;
                },
                .reload, .tracked_reload => reload.apply(event == .tracked_reload),
            }
        }
    }
}
/// 根据配置源类型加载配置
fn loadConfigFrom(allocator: std.mem.Allocator, source: reload.ConfigSource, path: ?[]const u8) !config.Config {
    if (build_options.uci_mode and source == .uci) {
        std.log.info("Loading configuration from UCI...", .{});
        var uci_ctx = try uci.UciContext.alloc();
        defer uci_ctx.free();
        return config.loadFromUci(allocator, uci_ctx, "portweaver");
    } else if (source == .json) {
        const config_file = path orelse "config.json";
        std.log.info("Loading configuration from JSON file: {s}", .{config_file});
        return config.loadFromJsonFile(allocator, config_file);
    } else {
        return config.ConfigError.UnsupportedFeature;
    }
}

/// 解析命令行参数中的配置文件路径
fn parseConfigFile(args: []const []const u8) ![]const u8 {
    for (args[1..], 1..) |arg, i| {
        if (std.mem.eql(u8, arg, "-c")) {
            if (i + 1 < args.len) {
                return args[i + 1];
            }
            std.log.err("-c option requires a config file path", .{});
            return error.MissingConfigFile;
        }
    }

    // 如果没有指定配置文件，使用默认路径
    std.log.info("No config file specified, using default: config.json", .{});
    return "config.json";
}
