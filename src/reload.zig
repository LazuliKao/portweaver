const std = @import("std");
const build_options = @import("build_options");
const config = @import("config/mod.zig");
const RuntimeController = @import("runtime_controller.zig").RuntimeController;
const process_lock = @import("process_lock.zig");
const operations = @import("reload_operations.zig");
var store: operations.Store = .{ .epoch = 0 };

pub fn schedule() !operations.Id {
    const id = try store.enqueue();
    process_lock.requestTrackedReload();
    return id;
}

pub fn lookup(id: []const u8) operations.Result {
    return store.lookup(id);
}

/// UCI or JSON config source. The reload manager owns source metadata only;
/// RuntimeController owns the live configuration and project lifecycle.
pub const ConfigSource = enum {
    uci,
    json,
};

var allocator: ?std.mem.Allocator = null;
var controller: ?*RuntimeController = null;
var config_source: ConfigSource = .uci;
var config_path: ?[]const u8 = null;

extern "c" fn file_watcher_start(path: [*:0]const u8, callback: *const fn (?*anyopaque) callconv(.c) void, user_data: ?*anyopaque) ?*anyopaque;
extern "c" fn file_watcher_stop(handle: ?*anyopaque) void;

var watcher_handle: ?*anyopaque = null;
var fw4_watcher: ?*anyopaque = null;
extern "c" fn fw4_watcher_start(callback: *const fn (?*anyopaque) callconv(.c) void) ?*anyopaque;

fn onFw4Changed(_: ?*anyopaque) callconv(.c) void {
    process_lock.requestFirewallRefresh();
}

/// Main-thread lifecycle query; failed/unsupported watchers do not keep alive.
pub fn isWatching() bool {
    if (watcher_handle != null) return true;
    if (fw4_watcher == null) return false;
    const runtime = controller orelse return false;
    var guard = runtime.acquire();
    defer guard.release();
    return guard.useNftables();
}

fn onFileChanged(user_data: ?*anyopaque) callconv(.c) void {
    _ = user_data;
    std.log.info("Config file changed, triggering reload...", .{});
    process_lock.requestReload();
}

fn startWatcher() void {
    if (config_source != .json) return;
    const runtime = controller orelse return;
    if (!runtime.watchEnabled()) return;
    const path = config_path orelse return;
    const alloc = allocator orelse return;

    const c_path = alloc.dupeSentinel(u8, path, 0) catch |err| {
        std.log.warn("Failed to allocate watcher path: {any}", .{err});
        return;
    };
    defer alloc.free(c_path);

    watcher_handle = file_watcher_start(c_path.ptr, onFileChanged, null);
    if (watcher_handle != null) {
        std.log.info("Config file watcher started for: {s} (event-driven)", .{path});
    } else {
        std.log.warn("Failed to start config file watcher for: {s}", .{path});
    }
}

fn stopWatcher() void {
    if (watcher_handle) |handle| {
        file_watcher_stop(handle);
        watcher_handle = null;
    }
}

/// Initializes source metadata. The controller must outlive this module.
pub fn init(
    alloc: std.mem.Allocator,
    runtime: *RuntimeController,
    source: ConfigSource,
    path: ?[]const u8,
) void {
    allocator = alloc;
    @import("compat.zig").io().random(std.mem.asBytes(&store.epoch));
    controller = runtime;
    config_source = source;
    config_path = path;
    startWatcher();
    if (build_options.nftables_mode and @import("builtin").os.tag == .linux) {
        fw4_watcher = fw4_watcher_start(onFw4Changed);
        if (fw4_watcher == null) std.log.warn("Unable to watch fw4 reloads", .{});
    }
}

pub fn deinit() void {
    if (fw4_watcher) |w| file_watcher_stop(w);
    fw4_watcher = null;
    stopWatcher();
    controller = null;
    allocator = null;
    config_path = null;
}

/// Loads and validates a candidate config outside the control-plane lock, then
/// transfers it to RuntimeController for the serialized lifecycle transition.
pub fn apply(tracked_only: bool) void {
    const has_requests = store.begin();
    if (tracked_only and !has_requests) return;
    const alloc = allocator.?;
    const runtime = controller.?;

    std.log.info("Reload: reading configuration...", .{});
    var new_cfg = loadConfigFromSource(alloc) catch |err| {
        std.log.err("Reload: failed to load new config: {any}", .{err});
        store.finish(.{ .status = .rejected, .generation = runtime.generation, .reason = switch (@as(anyerror, err)) {
            error.OutOfMemory => .out_of_memory,
            error.InvalidProject => .invalid_project,
            else => .load_failed,
        } });
        return;
    };

    const watched_before = runtime.watchEnabled();
    const report = runtime.applyConfig(&new_cfg);
    store.finish(.{
        .status = switch (report.status) {
            .success => .applied,
            .rejected => .rejected,
            .degraded => .degraded,
        },
        .reason = switch (report.status) {
            .success => null,
            .rejected => .plan_failed,
            .degraded => .activation_failed,
        },
        .generation = report.generation,
        .changed_projects = report.changed_projects,
        .failed_projects = report.failed_projects,
        .failed_components = report.failed_components,
    });
    const watched_after = runtime.watchEnabled();
    if (watched_before != watched_after) {
        stopWatcher();
        startWatcher();
    }
}

fn loadConfigFromSource(alloc: std.mem.Allocator) !config.Config {
    if (build_options.uci_mode and config_source == .uci) {
        const uci = @import("uci/mod.zig");
        var uci_ctx = try uci.UciContext.alloc();
        defer uci_ctx.free();
        return @import("config/uci_loader.zig").loadWithPolicy(alloc, uci_ctx, "portweaver", .strict_reload);
    }
    if (config_source == .json) {
        return config.loadFromJsonFile(alloc, config_path orelse "config.json");
    }
    return config.ConfigError.UnsupportedFeature;
}

test "ConfigSource enum values" {
    try std.testing.expectEqual(ConfigSource.uci, ConfigSource.uci);
    try std.testing.expectEqual(ConfigSource.json, ConfigSource.json);
    try std.testing.expect(ConfigSource.uci != ConfigSource.json);
}

test "file watcher callback requests reload" {
    onFileChanged(null);
}
