const std = @import("std");
const build_options = @import("build_options");
const runtime_controller = @import("../runtime_controller.zig");
const RuntimeController = runtime_controller.RuntimeController;
const ubus = @import("libubus.zig");
const ubox = @import("ubox.zig");
const libblobmsg_json = @import("libblobmsg_json.zig");
const c = ubox.c;
const frp_status = if (build_options.frpc_mode or build_options.frps_mode) @import("../impl/frp_status.zig") else struct {};
const frpc_forward = if (build_options.frpc_mode) @import("../impl/frpc_forward.zig") else struct {};
const frps_forward = if (build_options.frps_mode) @import("../impl/frps_forward.zig") else struct {};
const frp_config_file = @import("../impl/frp_config_file.zig");
const rathole_enabled = build_options.rathole_client_mode or build_options.rathole_server_mode;
const rathole_forward = if (rathole_enabled) @import("../impl/rathole_forward.zig") else struct {};
const libfrpc = if (build_options.frpc_mode) @import("../impl/frpc/libfrpc.zig") else struct {};
const libfrps = if (build_options.frps_mode) @import("../impl/frps/libfrps.zig") else struct {};
const ddns_manager = if (build_options.ddns_mode) @import("../impl/ddns_manager.zig") else struct {};
const nftables = if (build_options.nftables_mode) @import("../nftables/mod.zig") else struct {};
const wol = if (build_options.wol_mode) @import("../impl/wol.zig") else struct {
    pub const EnqueueResult = struct {
        queued: u32 = 0,
        skipped: u32 = 0,
        failed: u32 = 0,
    };
    pub const Status = struct {
        queue_depth: u32 = 0,
        active_jobs: u32 = 0,
        pending_count: u32 = 0,
        cooldown_remaining_ms: u64 = 0,
        last_attempt_ms_ago: ?u64 = null,
        last_success_ms_ago: ?u64 = null,
        last_error: ?[]const u8 = null,
    };
    pub fn enqueueGlobal(macs: []const []const u8, cooldown: u64, log_enabled: bool, id: i32) EnqueueResult {
        _ = macs;
        _ = cooldown;
        _ = log_enabled;
        _ = id;
        return .{};
    }
    pub fn statusGlobal(macs: []const []const u8) Status {
        _ = macs;
        return .{};
    }
};
const compat = @import("../compat.zig");
const event_log = @import("../event_log.zig");
const serialization = @import("serialization.zig");
const RawJson = serialization.RawJson;
const wrapHandler = serialization.wrapHandler;
const process_lock = @import("../process_lock.zig");
const version_info = @import("../version_info.zig");
const reload = @import("../reload.zig");
const reload_result_policy = [_]c.blobmsg_policy{.{ .name = "operation_id", .type = c.BLOBMSG_TYPE_STRING }};

const STATUS_RUNNING: [:0]const u8 = "running";
const STATUS_STOPPED: [:0]const u8 = "stopped";
const STATUS_DEGRADED: [:0]const u8 = "degraded";

const RuntimeState = struct {
    allocator: std.mem.Allocator,
    controller: *RuntimeController,
    stopping: std.atomic.Value(bool) = .init(false),

    pub fn init(allocator: std.mem.Allocator, controller: *RuntimeController) !*RuntimeState {
        const state = try allocator.create(RuntimeState);
        errdefer allocator.destroy(state);
        state.* = .{
            .allocator = allocator,
            .controller = controller,
        };
        return state;
    }

    pub fn deinit(self: *RuntimeState) void {
        self.allocator.destroy(self);
    }
};

/// A request-scoped capability. It retains the controller lock while a UBUS
/// handler operates on runtime services, but exposes only controller commands.
pub const RequestContext = struct {
    guard: RuntimeController.Guard,

    pub fn init(state: *RuntimeState) RequestContext {
        return .{ .guard = state.controller.acquire() };
    }

    pub fn deinit(self: *RequestContext) void {
        self.guard.release();
    }
};

pub var g_state: ?*RuntimeState = null;
var g_thread: ?std.Thread = null;
var g_lifecycle_mutex: std.Io.Mutex = .init;

const set_enabled_policy = [_]c.blobmsg_policy{
    .{ .name = "id", .type = c.BLOBMSG_TYPE_INT32 },
    .{ .name = "enabled", .type = c.BLOBMSG_TYPE_BOOL },
};

const frp_info_policy = [_]c.blobmsg_policy{
    .{ .name = "id", .type = c.BLOBMSG_TYPE_STRING },
};

const frp_proxy_stats_policy = [_]c.blobmsg_policy{
    .{ .name = "id", .type = c.BLOBMSG_TYPE_STRING },
};

const frps_info_policy = [_]c.blobmsg_policy{
    .{ .name = "id", .type = c.BLOBMSG_TYPE_STRING },
};

const frps_proxy_stats_policy = [_]c.blobmsg_policy{
    .{ .name = "id", .type = c.BLOBMSG_TYPE_STRING },
};

const ddns_info_policy = [_]c.blobmsg_policy{
    .{ .name = "name", .type = c.BLOBMSG_TYPE_STRING },
};

const wol_project_policy = [_]c.blobmsg_policy{
    .{ .name = "project", .type = c.BLOBMSG_TYPE_STRING },
    .{ .name = "target", .type = c.BLOBMSG_TYPE_STRING },
};

const restart_project_policy = [_]c.blobmsg_policy{
    .{ .name = "id", .type = c.BLOBMSG_TYPE_INT32 },
};

const read_frp_config_policy = [_]c.blobmsg_policy{
    .{ .name = "kind", .type = c.BLOBMSG_TYPE_STRING },
    .{ .name = "path", .type = c.BLOBMSG_TYPE_STRING },
};

const validate_frp_config_policy = [_]c.blobmsg_policy{
    .{ .name = "kind", .type = c.BLOBMSG_TYPE_STRING },
    .{ .name = "format", .type = c.BLOBMSG_TYPE_STRING },
    .{ .name = "content", .type = c.BLOBMSG_TYPE_STRING },
};

const write_frp_config_policy = [_]c.blobmsg_policy{
    .{ .name = "kind", .type = c.BLOBMSG_TYPE_STRING },
    .{ .name = "format", .type = c.BLOBMSG_TYPE_STRING },
    .{ .name = "path", .type = c.BLOBMSG_TYPE_STRING },
    .{ .name = "content", .type = c.BLOBMSG_TYPE_STRING },
    .{ .name = "reload", .type = c.BLOBMSG_TYPE_BOOL },
};

const read_rathole_config_policy = [_]c.blobmsg_policy{
    .{ .name = "mode", .type = c.BLOBMSG_TYPE_STRING },
    .{ .name = "path", .type = c.BLOBMSG_TYPE_STRING },
};

const validate_rathole_config_policy = [_]c.blobmsg_policy{
    .{ .name = "mode", .type = c.BLOBMSG_TYPE_STRING },
    .{ .name = "content", .type = c.BLOBMSG_TYPE_STRING },
};

const write_rathole_config_policy = [_]c.blobmsg_policy{
    .{ .name = "mode", .type = c.BLOBMSG_TYPE_STRING },
    .{ .name = "path", .type = c.BLOBMSG_TYPE_STRING },
    .{ .name = "content", .type = c.BLOBMSG_TYPE_STRING },
    .{ .name = "reload", .type = c.BLOBMSG_TYPE_BOOL },
};

const method_names = struct {
    pub const get_status: [:0]const u8 = "get_status";
    pub const get_version: [:0]const u8 = "get_version";
    pub const list_projects: [:0]const u8 = "list_projects";
    pub const get_loop_topology: [:0]const u8 = "get_loop_topology";
    pub const set_enabled: [:0]const u8 = "set_enabled";
    pub const get_frp_status: [:0]const u8 = "get_frp_status";
    pub const read_frp_config: [:0]const u8 = "read_frp_config";
    pub const validate_frp_config: [:0]const u8 = "validate_frp_config";
    pub const write_frp_config: [:0]const u8 = "write_frp_config";
    pub const read_rathole_config: [:0]const u8 = "read_rathole_config";
    pub const validate_rathole_config: [:0]const u8 = "validate_rathole_config";
    pub const write_rathole_config: [:0]const u8 = "write_rathole_config";
    pub const get_frpc_info: [:0]const u8 = "get_frpc_info";
    pub const get_frpc_proxy_stats: [:0]const u8 = "get_frpc_proxy_stats";
    pub const clear_frpc_logs: [:0]const u8 = "clear_frpc_logs";
    pub const get_frps_info: [:0]const u8 = "get_frps_info";
    pub const get_frps_proxy_stats: [:0]const u8 = "get_frps_proxy_stats";
    pub const clear_frps_logs: [:0]const u8 = "clear_frps_logs";
    pub const get_events: [:0]const u8 = "get_events";
    pub const get_ddns_global_status: [:0]const u8 = "get_ddns_global_status";
    pub const get_ddns_status: [:0]const u8 = "get_ddns_status";
    pub const get_ddns_info: [:0]const u8 = "get_ddns_info";
    pub const clear_ddns_logs: [:0]const u8 = "clear_ddns_logs";
    pub const get_full_status: [:0]const u8 = "get_full_status";
    pub const reload_config: [:0]const u8 = "reload_config";
    pub const restart_project: [:0]const u8 = "restart_project";
    pub const get_nftables_rules: [:0]const u8 = "get_nftables_rules";
    pub const wol_wake: [:0]const u8 = "wol_wake";
    pub const wol_status: [:0]const u8 = "wol_status";
    pub const object_name: [:0]const u8 = "portweaver";
};

const field_names = struct {
    pub const status: [:0]const u8 = "status";
    pub const total_projects: [:0]const u8 = "total_projects";
    pub const active_ports: [:0]const u8 = "active_ports";
    pub const total_bytes_in: [:0]const u8 = "total_bytes_in";
    pub const total_bytes_out: [:0]const u8 = "total_bytes_out";
    pub const uptime: [:0]const u8 = "uptime";
    pub const projects: [:0]const u8 = "projects";
    pub const id: [:0]const u8 = "id";
    pub const remark: [:0]const u8 = "remark";
    pub const enabled: [:0]const u8 = "enabled";
    pub const bytes_in: [:0]const u8 = "bytes_in";
    pub const bytes_out: [:0]const u8 = "bytes_out";
    pub const last_changed: [:0]const u8 = "last_changed";
    pub const startup_status: [:0]const u8 = "startup_status";
    pub const error_code: [:0]const u8 = "error_code";
    pub const frp_enabled: [:0]const u8 = "frp_enabled";
    pub const frp_version: [:0]const u8 = "frp_version";
    pub const frp_status: [:0]const u8 = "frp_status";
    pub const last_error: [:0]const u8 = "last_error";
    pub const logs: [:0]const u8 = "logs";
    pub const events: [:0]const u8 = "events";
    pub const timestamp: [:0]const u8 = "timestamp";
    pub const event_type: [:0]const u8 = "type";
    pub const message: [:0]const u8 = "message";
    pub const project_id: [:0]const u8 = "project_id";
    pub const client_count: [:0]const u8 = "client_count";
    pub const forwarders: [:0]const u8 = "forwarders";
    pub const protocol: [:0]const u8 = "protocol";
    pub const local_port: [:0]const u8 = "local_port";
    pub const section: [:0]const u8 = "section";
    pub const name: [:0]const u8 = "name";
    pub const provider: [:0]const u8 = "provider";
    pub const last_update: [:0]const u8 = "last_update";
    pub const last_ip: [:0]const u8 = "last_ip";
    pub const ddns_enabled: [:0]const u8 = "ddns_enabled";
    pub const ddns_version: [:0]const u8 = "ddns_version";
    pub const ddns_status: [:0]const u8 = "ddns_status";
    pub const proxy_count: [:0]const u8 = "proxy_count";
    pub const server_count: [:0]const u8 = "server_count";
    pub const frp: [:0]const u8 = "frp";
    pub const ddns: [:0]const u8 = "ddns";
    pub const clients: [:0]const u8 = "clients";
    pub const servers: [:0]const u8 = "servers";
    pub const instances: [:0]const u8 = "instances";
    pub const version: [:0]const u8 = "version";
    pub const active_sessions: [:0]const u8 = "active_sessions";
    pub const success: [:0]const u8 = "success";
    pub const sent_count: [:0]const u8 = "sent_count";
    pub const mac_count: [:0]const u8 = "mac_count";
    pub const cooldown_ms: [:0]const u8 = "cooldown_ms";
    pub const detect_protocols: [:0]const u8 = "detect_protocols";
    pub const project: [:0]const u8 = "project";
};

pub fn start(allocator: std.mem.Allocator, controller: *RuntimeController) !void {
    g_lifecycle_mutex.lockUncancelable(compat.io());
    defer g_lifecycle_mutex.unlock(compat.io());

    if (g_state != null) return;
    const state = try RuntimeState.init(allocator, controller);
    g_state = state;
    errdefer {
        g_state = null;
        state.deinit();
    }

    const thread = try std.Thread.spawn(.{}, ubusThread, .{state});
    g_thread = thread;
}

pub fn stop() void {
    g_lifecycle_mutex.lockUncancelable(compat.io());
    defer g_lifecycle_mutex.unlock(compat.io());
    const state = g_state orelse return;
    // Only the worker touches libubus/uloop. Its bounded poll also observes
    // a stop issued before the socket was connected or the loop was entered.
    state.stopping.store(true, .release);
    if (g_thread) |thread| thread.join();
    g_thread = null;
    g_state = null;
    state.deinit();
}

fn ubusThread(state: *RuntimeState) void {
    ubox.uloopInit() catch |err| {
        std.log.warn("ubus: failed to init uloop: {any}", .{err});
        return;
    };
    defer ubox.uloopDone() catch |err| {
        std.log.warn("ubus: failed to cleanup uloop: {any}", .{err});
    };

    const ctx_opt = ubus.ubus_connect(null) catch |err| blk: {
        std.log.warn("ubus: connect failed: {any}", .{err});
        break :blk null;
    };
    if (ctx_opt == null) {
        std.log.warn("ubus: unable to connect to socket", .{});
        return;
    }
    const ctx = ctx_opt.?;
    defer ubus.ubus_free(ctx) catch |err| std.log.warn("ubus: free context failed: {any}", .{err});

    const commonMethods = [_]c.ubus_method{
        .{
            .name = method_names.get_version,
            .handler = wrapHandler(getVersion, void, null),
            .mask = 0,
            .tags = 0,
            .policy = null,
            .n_policy = 0,
        },
        .{
            .name = method_names.get_status,
            .handler = wrapHandler(getStatus, void, null),
            .mask = 0,
            .tags = 0,
            .policy = null,
            .n_policy = 0,
        },
        .{
            .name = method_names.list_projects,
            .handler = wrapHandler(listProjects, void, null),
            .mask = 0,
            .tags = 0,
            .policy = null,
            .n_policy = 0,
        },
        .{
            .name = method_names.get_loop_topology,
            .handler = wrapHandler(getLoopTopology, void, null),
            .mask = 0,
            .tags = 0,
            .policy = null,
            .n_policy = 0,
        },
        .{
            .name = method_names.set_enabled,
            .handler = wrapHandler(setEnabled, SetEnabledArgs, &set_enabled_policy),
            .mask = 0,
            .tags = 0,
            .policy = &set_enabled_policy,
            .n_policy = @intCast(set_enabled_policy.len),
        },
        .{
            .name = method_names.get_events,
            .handler = wrapHandler(getEvents, void, null),
            .mask = 0,
            .tags = 0,
            .policy = null,
            .n_policy = 0,
        },
        .{
            .name = method_names.get_full_status,
            .handler = wrapHandler(getFullStatus, void, null),
            .mask = 0,
            .tags = 0,
            .policy = null,
            .n_policy = 0,
        },
        .{
            .name = method_names.reload_config,
            .handler = wrapHandler(handleReloadConfig, void, null),
            .mask = 0,
            .tags = 0,
            .policy = null,
            .n_policy = 0,
        },
        .{
            .name = "get_reload_result",
            .handler = wrapHandler(getReloadResult, ReloadResultArgs, &reload_result_policy),
            .mask = 0,
            .tags = 0,
            .policy = &reload_result_policy,
            .n_policy = reload_result_policy.len,
        },
        .{
            .name = method_names.restart_project,
            .handler = wrapHandler(handleRestartProject, RestartProjectArgs, &restart_project_policy),
            .mask = 0,
            .tags = 0,
            .policy = &restart_project_policy,
            .n_policy = @intCast(restart_project_policy.len),
        },
    };
    const nftablesMethods = if (build_options.nftables_mode) [_]c.ubus_method{
        .{
            .name = method_names.get_nftables_rules,
            .handler = wrapHandler(getNftablesRules, void, null),
            .mask = 0,
            .tags = 0,
            .policy = null,
            .n_policy = 0,
        },
    } else [_]c.ubus_method{};
    const frpMethods = if (build_options.frpc_mode or build_options.frps_mode) [_]c.ubus_method{
        .{
            .name = method_names.get_frp_status,
            .handler = wrapHandler(getFrpStatus, void, null),
            .mask = 0,
            .tags = 0,
            .policy = null,
            .n_policy = 0,
        },
        .{
            .name = method_names.read_frp_config,
            .handler = wrapHandler(readFrpConfig, ReadFrpConfigArgs, &read_frp_config_policy),
            .mask = 0,
            .tags = 0,
            .policy = &read_frp_config_policy,
            .n_policy = @intCast(read_frp_config_policy.len),
        },
        .{
            .name = method_names.validate_frp_config,
            .handler = wrapHandler(validateFrpConfig, ValidateFrpConfigArgs, &validate_frp_config_policy),
            .mask = 0,
            .tags = 0,
            .policy = &validate_frp_config_policy,
            .n_policy = @intCast(validate_frp_config_policy.len),
        },
        .{
            .name = method_names.write_frp_config,
            .handler = wrapHandler(writeFrpConfig, WriteFrpConfigArgs, &write_frp_config_policy),
            .mask = 0,
            .tags = 0,
            .policy = &write_frp_config_policy,
            .n_policy = @intCast(write_frp_config_policy.len),
        },
    } else [_]c.ubus_method{};
    const frpcMethods = if (build_options.frpc_mode) [_]c.ubus_method{
        .{
            .name = method_names.get_frpc_info,
            .handler = wrapHandler(getFrpcInfo, GetFrpcInfoArgs, &frp_info_policy),
            .mask = 0,
            .tags = 0,
            .policy = &frp_info_policy,
            .n_policy = @intCast(frp_info_policy.len),
        },
        .{
            .name = method_names.get_frpc_proxy_stats,
            .handler = wrapHandler(getFrpProxyStats, GetFrpcProxyStatsArgs, &frp_proxy_stats_policy),
            .mask = 0,
            .tags = 0,
            .policy = &frp_proxy_stats_policy,
            .n_policy = @intCast(frp_proxy_stats_policy.len),
        },
        .{
            .name = method_names.clear_frpc_logs,
            .handler = wrapHandler(clearFrpLogs, GetFrpcInfoArgs, &frp_info_policy),
            .mask = 0,
            .tags = 0,
            .policy = &frp_info_policy,
            .n_policy = @intCast(frp_info_policy.len),
        },
    } else [_]c.ubus_method{};
    const frpsMethods = if (build_options.frps_mode) [_]c.ubus_method{
        .{
            .name = method_names.get_frps_info,
            .handler = wrapHandler(getFrpsInfo, GetFrpcInfoArgs, &frps_info_policy),
            .mask = 0,
            .tags = 0,
            .policy = &frps_info_policy,
            .n_policy = @intCast(frps_info_policy.len),
        },
        .{
            .name = method_names.get_frps_proxy_stats,
            .handler = wrapHandler(getFrpsProxyStats, GetFrpcProxyStatsArgs, &frps_proxy_stats_policy),
            .mask = 0,
            .tags = 0,
            .policy = &frps_proxy_stats_policy,
            .n_policy = @intCast(frps_proxy_stats_policy.len),
        },
        .{
            .name = method_names.clear_frps_logs,
            .handler = wrapHandler(clearFrpsLogs, GetFrpcInfoArgs, &frps_info_policy),
            .mask = 0,
            .tags = 0,
            .policy = &frps_info_policy,
            .n_policy = @intCast(frps_info_policy.len),
        },
    } else [_]c.ubus_method{};
    const ddnsMethods = if (build_options.ddns_mode) [_]c.ubus_method{
        .{
            .name = method_names.get_ddns_global_status,
            .handler = wrapHandler(getDdnsGlobalStatus, void, null),
            .mask = 0,
            .tags = 0,
            .policy = null,
            .n_policy = 0,
        },
        .{
            .name = method_names.get_ddns_status,
            .handler = wrapHandler(getDdnsStatuses, void, null),
            .mask = 0,
            .tags = 0,
            .policy = null,
            .n_policy = 0,
        },
        .{
            .name = method_names.get_ddns_info,
            .handler = wrapHandler(getDdnsInfo, GetDdnsInfoArgs, &ddns_info_policy),
            .mask = 0,
            .tags = 0,
            .policy = &ddns_info_policy,
            .n_policy = @intCast(ddns_info_policy.len),
        },
        .{
            .name = method_names.clear_ddns_logs,
            .handler = wrapHandler(clearDdnsLogs, GetDdnsInfoArgs, &ddns_info_policy),
            .mask = 0,
            .tags = 0,
            .policy = &ddns_info_policy,
            .n_policy = @intCast(ddns_info_policy.len),
        },
    } else [_]c.ubus_method{};
    const wolMethods = if (build_options.wol_mode) [_]c.ubus_method{
        .{
            .name = method_names.wol_wake,
            .handler = wrapHandler(wolWake, WolProjectArgs, &wol_project_policy),
            .mask = 0,
            .tags = 0,
            .policy = &wol_project_policy,
            .n_policy = @intCast(wol_project_policy.len),
        },
        .{
            .name = method_names.wol_status,
            .handler = wrapHandler(wolStatus, WolProjectArgs, &wol_project_policy),
            .mask = 0,
            .tags = 0,
            .policy = &wol_project_policy,
            .n_policy = @intCast(wol_project_policy.len),
        },
    } else [_]c.ubus_method{};
    const rathole_policy = [_]c.blobmsg_policy{
        .{ .name = "mode", .type = c.BLOBMSG_TYPE_STRING },
        .{ .name = "name", .type = c.BLOBMSG_TYPE_STRING },
    };
    const ratholeMethods = if (rathole_enabled) [_]c.ubus_method{
        .{ .name = "get_rathole_status", .handler = wrapHandler(getRatholeStatus, void, null), .mask = 0, .tags = 0, .policy = null, .n_policy = 0 },
        .{ .name = "get_rathole_info", .handler = wrapHandler(getRatholeInfo, RatholeArgs, &rathole_policy), .mask = 0, .tags = 0, .policy = &rathole_policy, .n_policy = rathole_policy.len },
        .{ .name = "clear_rathole_logs", .handler = wrapHandler(clearRatholeLogs, RatholeArgs, &rathole_policy), .mask = 0, .tags = 0, .policy = &rathole_policy, .n_policy = rathole_policy.len },
        .{ .name = method_names.read_rathole_config, .handler = wrapHandler(readRatholeConfig, ReadRatholeConfigArgs, &read_rathole_config_policy), .mask = 0, .tags = 0, .policy = &read_rathole_config_policy, .n_policy = @intCast(read_rathole_config_policy.len) },
        .{ .name = method_names.validate_rathole_config, .handler = wrapHandler(validateRatholeConfig, ValidateRatholeConfigArgs, &validate_rathole_config_policy), .mask = 0, .tags = 0, .policy = &validate_rathole_config_policy, .n_policy = @intCast(validate_rathole_config_policy.len) },
        .{ .name = method_names.write_rathole_config, .handler = wrapHandler(writeRatholeConfig, WriteRatholeConfigArgs, &write_rathole_config_policy), .mask = 0, .tags = 0, .policy = &write_rathole_config_policy, .n_policy = @intCast(write_rathole_config_policy.len) },
    } else [_]c.ubus_method{};
    const methods = commonMethods ++ nftablesMethods ++ frpMethods ++ frpcMethods ++ frpsMethods ++ ddnsMethods ++ wolMethods ++ ratholeMethods;
    var obj_type = c.ubus_object_type{
        .name = method_names.object_name,
        .id = 0,
        .methods = &methods,
        .n_methods = @intCast(methods.len),
    };

    var obj = std.mem.zeroes(c.ubus_object);
    obj.name = method_names.object_name;
    obj.type = &obj_type;
    obj.methods = &methods;
    obj.n_methods = @intCast(methods.len);

    _ = ubus.ubus_add_object(ctx, &obj) catch |err| {
        std.log.warn("ubus: add object failed: {any}", .{err});
        return;
    };

    ubox.uloopFdAdd(&ctx.sock, @intCast(c.ULOOP_BLOCKING | c.ULOOP_READ)) catch |err| {
        std.log.warn("ubus: add fd failed: {any}", .{err});
        return;
    };

    std.log.info("ubus: server started successfully.", .{});

    while (!state.stopping.load(.acquire)) {
        ubox.uloopRun(200) catch |err| {
            std.log.warn("ubus: event loop failed: {any}", .{err});
            break;
        };
    }
}

// === RPC argument & response structures ===

const GetStatusResponse = struct {
    status: []const u8,
    generation: u64,
    apply_status: []const u8,
    changed_projects: u32,
    failed_projects: u32,
    failed_components: u32,
    total_projects: u32,
    active_ports: u32,
    total_bytes_in: u64,
    total_bytes_out: u64,
    uptime: u64,
};

const ForwarderStatsInfo = struct {
    protocol: []const u8,
    local_port: u32,
    bytes_in: u64,
    bytes_out: u64,
    active_sessions: u32,
};

const ForwarderFailureInfo = struct {
    protocol: []const u8,
    local_port: u32,
    error_code: i32,
};

const ProjectStatusInfo = struct {
    id: u32,
    section_name: []const u8,
    enabled: bool,
    status: []const u8,
    startup_status: []const u8,
    active_ports: u32,
    bytes_in: u64,
    bytes_out: u64,
    active_sessions: u32,
    last_changed: u64,
    error_code: ?i32 = null,
    enable_app_stats: bool,
    enable_firewall_stats: bool,
    forwarders: []const ForwarderStatsInfo,
    failures: []const ForwarderFailureInfo,
};

const ListProjectsResponse = struct {
    projects: []const ProjectStatusInfo,
};

const SetEnabledArgs = struct {
    id: u32,
    enabled: bool,
};

const SetEnabledResponse = struct {
    id: u32,
    enabled: bool,
    status: []const u8,
    listener_status: []const u8,
    last_changed: u64,
};

const RestartProjectArgs = struct {
    id: u32,
};

const RestartProjectResponse = struct {
    id: u32,
    status: []const u8,
    listener_status: []const u8,
};

const ReloadConfigResponse = struct {
    operation_id: ?[]const u8 = null,
    success: bool,
    changes: u32,
    message: []const u8,
};

const FrpcStatusInfo = struct {
    enabled: bool,
    status: ?[]const u8 = null,
    last_error: ?[]const u8 = null,
    client_count: u32,
};

const FrpsStatusInfo = struct {
    enabled: bool,
    status: ?[]const u8 = null,
    last_error: ?[]const u8 = null,
    client_count: u32,
    proxy_count: u32,
    server_count: u32,
};

const GetFrpStatusResponse = struct {
    frp_enabled: bool,
    frp_version: ?[]const u8 = null,
    frpc: FrpcStatusInfo,
    frps: FrpsStatusInfo,
};

const GetFrpcInfoArgs = struct {
    id: []const u8,
};

const GetFrpInfoResponse = struct {
    status: []const u8,
    last_error: []const u8,
    logs: []const []const u8,
};

const GetFrpcProxyStatsArgs = struct {
    id: []const u8,
};

const ReadFrpConfigArgs = struct {
    kind: []const u8,
    path: []const u8,
};

const ValidateFrpConfigArgs = struct {
    kind: []const u8,
    format: []const u8,
    content: []const u8,
};

const WriteFrpConfigArgs = struct {
    kind: []const u8,
    format: []const u8,
    path: []const u8,
    content: []const u8,
    reload: ?bool = null,
};

const FrpConfigResponse = struct {
    success: bool,
    content: []const u8 = "",
    @"error": []const u8 = "",
};

const ReadRatholeConfigArgs = struct {
    mode: []const u8,
    path: []const u8,
};

const ValidateRatholeConfigArgs = struct {
    mode: []const u8,
    content: []const u8,
};

const WriteRatholeConfigArgs = struct {
    mode: []const u8,
    path: []const u8,
    content: []const u8,
    reload: ?bool = null,
};

const EventInfo = struct {
    timestamp: i64,
    type: []const u8,
    message: []const u8,
    project_id: i32,
};

const GetEventsResponse = struct {
    events: []const EventInfo,
};

const GetDdnsGlobalStatusResponse = struct {
    ddns_enabled: bool,
    ddns_version: ?[]const u8 = null,
};

const DdnsStatusInfo = struct {
    name: []const u8,
    provider: []const u8,
    status: []const u8,
    last_update: i64,
    last_ip: []const u8,
    message: []const u8,
};

const GetDdnsStatusesResponse = struct {
    ddns_status: []const DdnsStatusInfo,
};

const GetDdnsInfoArgs = struct {
    name: []const u8,
};

const GetDdnsInfoResponse = struct {
    status: []const u8,
    last_error: []const u8,
    logs: []const []const u8,
};

const FrpStatusSection = struct {
    enabled: bool,
    version: ?[]const u8 = null,
    clients: []const ClientSummaryInfo,
    servers: []const ServerSummaryInfo,
};

const ClientSummaryInfo = struct {
    name: []const u8,
    status: []const u8,
    client_count: u32,
    last_error: []const u8,
};

const ServerSummaryInfo = struct {
    name: []const u8,
    status: []const u8,
    client_count: u32,
    proxy_count: u32,
    server_count: u32,
    last_error: []const u8,
};

const DdnsStatusSection = struct {
    enabled: bool,
    version: ?[]const u8 = null,
    instances: []const DdnsStatusInfo,
};

const FullStatusResponse = struct {
    status: []const u8,
    generation: u64,
    apply_status: []const u8,
    changed_projects: u32,
    failed_projects: u32,
    failed_components: u32,
    uptime: u64,
    total_projects: u32,
    active_ports: u32,
    total_bytes_in: u64,
    total_bytes_out: u64,
    projects: []const ProjectStatusInfo,
    frp: FrpStatusSection,
    rathole: RatholeStatusSection,
    ddns: DdnsStatusSection,
    events: []const EventInfo,
};

const RatholeArgs = struct { mode: []const u8, name: []const u8 };
const RatholeInstanceStatus = struct { id: i32, name: []const u8, mode: []const u8, state: []const u8, last_error: []const u8 };
const RatholeStatusSection = struct {
    enabled: bool = rathole_enabled,
    instances: []const RatholeInstanceStatus = &.{},
};

fn getRatholeStatus(allocator: std.mem.Allocator, request: *RequestContext) !RatholeStatusSection {
    _ = request;
    if (!rathole_enabled) return .{};
    const json = try rathole_forward.get_status(allocator);
    defer allocator.free(json);
    // wrapHandler owns a request arena, including parsed strings and slices.
    return .{ .instances = try std.json.parseFromSliceLeaky([]RatholeInstanceStatus, allocator, json, .{ .allocate = .alloc_always }) };
}

const RatholeInfoResponse = struct { status: []const u8, last_error: []const u8, logs: []const []const u8 };

fn getRatholeInfo(allocator: std.mem.Allocator, request: *RequestContext, args: RatholeArgs) !RatholeInfoResponse {
    _ = request;
    const mode = std.meta.stringToEnum(rathole_forward.Mode, args.mode) orelse return error.InvalidArgument;
    const info = try rathole_forward.get_info(allocator, mode, args.name);
    return .{ .status = info.status, .last_error = info.last_error, .logs = info.logs };
}

fn clearRatholeLogs(allocator: std.mem.Allocator, request: *RequestContext, args: RatholeArgs) !struct { success: bool } {
    _ = allocator;
    _ = request;
    const mode = std.meta.stringToEnum(rathole_forward.Mode, args.mode) orelse return error.InvalidArgument;
    try rathole_forward.clear_logs(mode, args.name);
    return .{ .success = true };
}

fn ratholeMode(value: []const u8) !rathole_forward.Mode {
    const mode = std.meta.stringToEnum(rathole_forward.Mode, value) orelse return error.InvalidArgument;
    switch (mode) {
        .client => if (!build_options.rathole_client_mode) return error.FeatureDisabled,
        .server => if (!build_options.rathole_server_mode) return error.FeatureDisabled,
    }
    return mode;
}

fn readRatholeConfig(allocator: std.mem.Allocator, request: *RequestContext, args: ReadRatholeConfigArgs) !FrpConfigResponse {
    _ = ratholeMode(args.mode) catch |err| return failedRatholeConfigResponse(allocator, err);
    rathole_forward.validate_toml_path(args.path) catch |err| return failedRatholeConfigResponse(allocator, err);
    const root = try request.guard.copyFrpConfigRoot(allocator);
    const content = frp_config_file.read(allocator, root, args.path) catch |err| {
        return failedRatholeConfigResponse(allocator, err);
    };
    return .{ .success = true, .content = content };
}

fn validateRatholeConfig(allocator: std.mem.Allocator, request: *RequestContext, args: ValidateRatholeConfigArgs) !FrpConfigResponse {
    _ = request;
    const mode = ratholeMode(args.mode) catch |err| return failedRatholeConfigResponse(allocator, err);
    rathole_forward.validate_toml(allocator, mode, args.content) catch |err| {
        return failedRatholeConfigResponse(allocator, err);
    };
    return .{ .success = true };
}

fn writeRatholeConfig(allocator: std.mem.Allocator, request: *RequestContext, args: WriteRatholeConfigArgs) !FrpConfigResponse {
    const mode = ratholeMode(args.mode) catch |err| return failedRatholeConfigResponse(allocator, err);
    rathole_forward.validate_toml_path(args.path) catch |err| return failedRatholeConfigResponse(allocator, err);
    rathole_forward.validate_toml(allocator, mode, args.content) catch |err| {
        return failedRatholeConfigResponse(allocator, err);
    };
    const root = try request.guard.copyFrpConfigRoot(allocator);
    frp_config_file.write(root, args.path, args.content) catch |err| {
        return failedRatholeConfigResponse(allocator, err);
    };
    if (args.reload orelse false) process_lock.requestReload();
    return .{ .success = true };
}

fn failedRatholeConfigResponse(allocator: std.mem.Allocator, err: anyerror) !FrpConfigResponse {
    return .{ .success = false, .@"error" = try std.fmt.allocPrint(allocator, "{s}", .{@errorName(err)}) };
}

const WolProjectArgs = struct {
    project: ?[]const u8 = null,
    target: ?[]const u8 = null,
};

const WolWakeResponse = struct {
    success: bool,
    /// Legacy alias for queued packets retained for existing RPC consumers.
    sent_count: u32,
    queued_count: u32,
    skipped_count: u32,
    failed_count: u32,
};

const WolStatusResponse = struct {
    enabled: bool,
    mac_count: u32,
    cooldown_ms: u64,
    detect_protocols: []const []const u8,
    queue_depth: u32,
    active_jobs: u32,
    pending_count: u32,
    cooldown_remaining_ms: u64,
    last_attempt_ms_ago: ?u64,
    last_success_ms_ago: ?u64,
    last_error: ?[]const u8,
};

fn getStatus(allocator: std.mem.Allocator, request: *RequestContext) !GetStatusResponse {
    const snapshot = try request.guard.snapshot(allocator);
    return .{
        .status = snapshot.status,
        .generation = snapshot.generation,
        .apply_status = snapshot.apply_status,
        .changed_projects = snapshot.changed_projects,
        .failed_projects = snapshot.failed_projects,
        .failed_components = snapshot.failed_components,
        .total_projects = snapshot.total_projects,
        .active_ports = snapshot.active_ports,
        .total_bytes_in = snapshot.total_bytes_in,
        .total_bytes_out = snapshot.total_bytes_out,
        .uptime = snapshot.uptime,
    };
}

fn projectsFromSnapshot(allocator: std.mem.Allocator, snapshot: runtime_controller.Snapshot) !ListProjectsResponse {
    var projects_list: std.ArrayList(ProjectStatusInfo) = .empty;
    errdefer projects_list.deinit(allocator);
    for (snapshot.projects) |project| {
        var forwarders_list: std.ArrayList(ForwarderStatsInfo) = .empty;
        errdefer forwarders_list.deinit(allocator);
        for (project.forwarders) |fwd_stat| {
            try forwarders_list.append(allocator, .{
                .protocol = fwd_stat.protocol,
                .local_port = @intCast(fwd_stat.local_port),
                .bytes_in = fwd_stat.bytes_in,
                .bytes_out = fwd_stat.bytes_out,
                .active_sessions = fwd_stat.active_sessions,
            });
        }

        var failures_list: std.ArrayList(ForwarderFailureInfo) = .empty;
        errdefer failures_list.deinit(allocator);
        for (project.failures) |failure| {
            try failures_list.append(allocator, .{
                .protocol = failure.protocol,
                .local_port = @intCast(failure.local_port),
                .error_code = failure.error_code,
            });
        }

        try projects_list.append(allocator, .{
            .id = project.id,
            .section_name = project.section_name,
            .enabled = project.enabled,
            .status = project.status,
            .startup_status = project.startup_status,
            .active_ports = project.active_ports,
            .bytes_in = project.bytes_in,
            .bytes_out = project.bytes_out,
            .active_sessions = project.active_sessions,
            .last_changed = project.last_changed,
            .error_code = project.error_code,
            .enable_app_stats = project.enable_app_stats,
            .enable_firewall_stats = project.enable_firewall_stats,
            .forwarders = try forwarders_list.toOwnedSlice(allocator),
            .failures = try failures_list.toOwnedSlice(allocator),
        });
    }

    return .{
        .projects = try projects_list.toOwnedSlice(allocator),
    };
}

fn listProjects(allocator: std.mem.Allocator, request: *RequestContext) !ListProjectsResponse {
    return projectsFromSnapshot(allocator, try request.guard.snapshot(allocator));
}

fn getLoopTopology(allocator: std.mem.Allocator, request: *RequestContext) !runtime_controller.LoopTopology {
    return request.guard.loopTopology(allocator);
}

/// Build and library versions need no controller state; run lock-free so a
/// version query never blocks an in-flight reload.
fn getVersion(allocator: std.mem.Allocator, _: *void) !version_info.VersionInfo {
    return version_info.collect(allocator);
}

fn setEnabled(allocator: std.mem.Allocator, request: *RequestContext, args: SetEnabledArgs) !SetEnabledResponse {
    _ = allocator;
    const result = try request.guard.setProjectEnabled(args.id, args.enabled);
    return .{
        .id = result.id,
        .enabled = result.enabled,
        .status = result.status,
        .listener_status = result.listener_status,
        .last_changed = result.last_changed,
    };
}

fn getFrpStatus(allocator: std.mem.Allocator, request: *RequestContext) !GetFrpStatusResponse {
    _ = request;
    const status = try frp_status.getFrpStatus(allocator);
    return .{
        .frp_enabled = status.frp_enabled,
        .frp_version = status.frp_version,
        .frpc = .{
            .enabled = status.frpc.enabled,
            .status = status.frpc.status,
            .last_error = status.frpc.last_error,
            .client_count = @intCast(status.frpc.client_count),
        },
        .frps = .{
            .enabled = status.frps.enabled,
            .status = status.frps.status,
            .last_error = status.frps.last_error,
            .client_count = @intCast(status.frps.client_count),
            .proxy_count = @intCast(status.frps.proxy_count),
            .server_count = @intCast(status.frps.server_count),
        },
    };
}

fn getFrpcInfo(allocator: std.mem.Allocator, request: *RequestContext, args: GetFrpcInfoArgs) !GetFrpInfoResponse {
    _ = request;
    const result = try frpc_forward.getClientStatus(allocator, args.id);

    var logs_list: std.ArrayList([]const u8) = .empty;
    var lines_iter = std.mem.splitScalar(u8, result.logs, '\n');
    while (lines_iter.next()) |line| {
        if (line.len > 0) {
            try logs_list.append(allocator, line);
        }
    }

    return .{
        .status = result.status,
        .last_error = result.last_error,
        .logs = try logs_list.toOwnedSlice(allocator),
    };
}

fn getFrpsInfo(allocator: std.mem.Allocator, request: *RequestContext, args: GetFrpcInfoArgs) !GetFrpInfoResponse {
    _ = request;
    const result = try frps_forward.getServerStatus(allocator, args.id);

    var logs_list: std.ArrayList([]const u8) = .empty;
    var lines_iter = std.mem.splitScalar(u8, result.logs, '\n');
    while (lines_iter.next()) |line| {
        if (line.len > 0) {
            try logs_list.append(allocator, line);
        }
    }

    return .{
        .status = result.status,
        .last_error = result.last_error,
        .logs = try logs_list.toOwnedSlice(allocator),
    };
}

fn readFrpConfig(allocator: std.mem.Allocator, request: *RequestContext, args: ReadFrpConfigArgs) !FrpConfigResponse {
    _ = frp_config_file.Kind.fromString(args.kind) catch |err| {
        return failedFrpConfigResponse(allocator, err);
    };
    const root = try request.guard.copyFrpConfigRoot(allocator);
    const content = frp_config_file.read(allocator, root, args.path) catch |err| {
        return failedFrpConfigResponse(allocator, err);
    };
    return .{ .success = true, .content = content };
}

fn validateFrpConfig(allocator: std.mem.Allocator, request: *RequestContext, args: ValidateFrpConfigArgs) !FrpConfigResponse {
    _ = request;
    const kind = frp_config_file.Kind.fromString(args.kind) catch |err| {
        return failedFrpConfigResponse(allocator, err);
    };
    const parser_error = validateFrpConfigText(allocator, kind, args.format, args.content) catch |err| {
        return failedFrpConfigResponse(allocator, err);
    };
    if (parser_error.len != 0) return .{ .success = false, .@"error" = parser_error };
    return .{ .success = true };
}

fn writeFrpConfig(allocator: std.mem.Allocator, request: *RequestContext, args: WriteFrpConfigArgs) !FrpConfigResponse {
    const kind = frp_config_file.Kind.fromString(args.kind) catch |err| {
        return failedFrpConfigResponse(allocator, err);
    };
    const parser_error = validateFrpConfigText(allocator, kind, args.format, args.content) catch |err| {
        return failedFrpConfigResponse(allocator, err);
    };
    if (parser_error.len != 0) return .{ .success = false, .@"error" = parser_error };

    const root = try request.guard.copyFrpConfigRoot(allocator);
    frp_config_file.write(root, args.path, args.content) catch |err| {
        return failedFrpConfigResponse(allocator, err);
    };
    if (args.reload orelse false) process_lock.requestReload();
    return .{ .success = true };
}

fn validateFrpConfigText(allocator: std.mem.Allocator, kind: frp_config_file.Kind, format: []const u8, content: []const u8) ![]const u8 {
    try frp_config_file.validateContent(content);
    return switch (kind) {
        .frpc => if (comptime build_options.frpc_mode)
            libfrpc.validateConfig(allocator, content, format)
        else
            allocator.dupe(u8, "FRPC support is not compiled"),
        .frps => if (comptime build_options.frps_mode)
            libfrps.validateConfig(allocator, content, format)
        else
            allocator.dupe(u8, "FRPS support is not compiled"),
    };
}

fn failedFrpConfigResponse(allocator: std.mem.Allocator, err: anyerror) !FrpConfigResponse {
    return .{ .success = false, .@"error" = try std.fmt.allocPrint(allocator, "{s}", .{@errorName(err)}) };
}

fn getFrpProxyStats(allocator: std.mem.Allocator, request: *RequestContext, args: GetFrpcProxyStatsArgs) !RawJson {
    _ = request;
    const result = try frpc_forward.getProxyStats(allocator, args.id);
    return .{ .json = result };
}

fn getFrpsProxyStats(allocator: std.mem.Allocator, request: *RequestContext, args: GetFrpcProxyStatsArgs) !RawJson {
    _ = request;
    const result = try frps_forward.getProxyStats(allocator, args.id);
    return .{ .json = result };
}

fn clearFrpLogs(allocator: std.mem.Allocator, request: *RequestContext, args: GetFrpcInfoArgs) !void {
    _ = allocator;
    _ = request;
    frpc_forward.clearClientLogs(args.id);
}

fn clearFrpsLogs(allocator: std.mem.Allocator, request: *RequestContext, args: GetFrpcInfoArgs) !void {
    _ = allocator;
    _ = request;
    frps_forward.clearServerLogs(args.id);
}

fn getEvents(allocator: std.mem.Allocator, request: *RequestContext) !GetEventsResponse {
    _ = request;
    var list: std.ArrayList(EventInfo) = .empty;
    errdefer list.deinit(allocator);

    if (event_log.getGlobal()) |logger| {
        const events = try logger.getEvents(allocator);
        defer event_log.EventLogger.freeEvents(allocator, events);

        for (events) |event| {
            try list.append(allocator, .{
                .timestamp = event.timestamp,
                .type = event.event_type.toString(),
                .message = try allocator.dupe(u8, event.message),
                .project_id = event.project_id,
            });
        }
    }

    return .{
        .events = try list.toOwnedSlice(allocator),
    };
}

fn getDdnsGlobalStatus(allocator: std.mem.Allocator, request: *RequestContext) !GetDdnsGlobalStatusResponse {
    _ = request;
    const ddns_enabled = build_options.ddns_mode;
    var version: ?[]const u8 = null;
    if (ddns_enabled) {
        const libddns = @import("../impl/ddns/libddns.zig");
        const ver = libddns.getVersion(allocator) catch |err| {
            std.log.warn("Failed to get DDNS version: {any}", .{err});
            return .{ .ddns_enabled = ddns_enabled, .ddns_version = null };
        };
        version = ver;
    }
    return .{
        .ddns_enabled = ddns_enabled,
        .ddns_version = version,
    };
}

fn getDdnsStatuses(allocator: std.mem.Allocator, request: *RequestContext) !GetDdnsStatusesResponse {
    _ = request;
    const statuses = try ddns_manager.getStatus(allocator);
    defer {
        for (statuses) |*s| {
            var status_copy = s.*;
            status_copy.deinit(allocator);
        }
        allocator.free(statuses);
    }

    var list: std.ArrayList(DdnsStatusInfo) = .empty;
    errdefer list.deinit(allocator);

    for (statuses) |status| {
        try list.append(allocator, .{
            .name = try allocator.dupe(u8, status.name),
            .provider = try allocator.dupe(u8, status.provider),
            .status = try allocator.dupe(u8, status.status),
            .last_update = status.last_update,
            .last_ip = try allocator.dupe(u8, status.last_ip),
            .message = try allocator.dupe(u8, status.message),
        });
    }

    return .{
        .ddns_status = try list.toOwnedSlice(allocator),
    };
}

fn getDdnsInfo(allocator: std.mem.Allocator, request: *RequestContext, args: GetDdnsInfoArgs) !GetDdnsInfoResponse {
    _ = request;
    var info = try ddns_manager.getInstanceStatus(allocator, args.name);
    defer info.deinit(allocator);

    var logs_list: std.ArrayList([]const u8) = .empty;
    for (info.logs.items) |log| {
        try logs_list.append(allocator, try allocator.dupe(u8, log));
    }

    return .{
        .status = try allocator.dupe(u8, info.status),
        .last_error = try allocator.dupe(u8, info.last_error),
        .logs = try logs_list.toOwnedSlice(allocator),
    };
}

fn clearDdnsLogs(allocator: std.mem.Allocator, request: *RequestContext, args: GetDdnsInfoArgs) !void {
    _ = allocator;
    _ = request;
    try ddns_manager.clearInstanceLogs(args.name);
}

fn getFullStatus(allocator: std.mem.Allocator, request: *RequestContext) !FullStatusResponse {
    const snapshot = try request.guard.snapshot(allocator);
    const projects_res = try projectsFromSnapshot(allocator, snapshot);

    const frp_enabled = build_options.frpc_mode or build_options.frps_mode;
    var frp_version: ?[]const u8 = null;
    if (frp_enabled) {
        if (build_options.frpc_mode) {
            const libfrpc_lib = @import("../impl/frpc/libfrpc.zig");
            if (libfrpc_lib.getVersion(allocator) catch null) |v| {
                frp_version = v;
            }
        } else if (build_options.frps_mode) {
            const libfrps_lib = @import("../impl/frps/libfrps.zig");
            if (libfrps_lib.getVersion(allocator) catch null) |v| {
                frp_version = v;
            }
        }
    }

    var clients_list: std.ArrayList(ClientSummaryInfo) = .empty;
    if (build_options.frpc_mode) {
        if (frpc_forward.getAllClientSummaries(allocator) catch null) |items| {
            defer frpc_forward.freeClientSummaries(allocator, items);
            for (items) |item| {
                try clients_list.append(allocator, .{
                    .name = try allocator.dupe(u8, item.name),
                    .status = try allocator.dupe(u8, item.status),
                    .client_count = @intCast(item.client_count),
                    .last_error = try allocator.dupe(u8, item.last_error),
                });
            }
        }
    }

    var servers_list: std.ArrayList(ServerSummaryInfo) = .empty;
    if (build_options.frps_mode) {
        if (frps_forward.getAllServerSummaries(allocator) catch null) |items| {
            defer frps_forward.freeServerSummaries(allocator, items);
            for (items) |item| {
                try servers_list.append(allocator, .{
                    .name = try allocator.dupe(u8, item.name),
                    .status = try allocator.dupe(u8, item.status),
                    .client_count = @intCast(item.client_count),
                    .proxy_count = @intCast(item.proxy_count),
                    .server_count = @intCast(item.server_count),
                    .last_error = try allocator.dupe(u8, item.last_error),
                });
            }
        }
    }

    var ddns_version: ?[]const u8 = null;
    if (build_options.ddns_mode) {
        const libddns_lib = @import("../impl/ddns/libddns.zig");
        if (libddns_lib.getVersion(allocator) catch null) |v| {
            ddns_version = v;
        }
    }

    var instances_list: std.ArrayList(DdnsStatusInfo) = .empty;
    if (build_options.ddns_mode) {
        if (ddns_manager.getStatus(allocator) catch null) |stats| {
            defer {
                for (stats) |*s| {
                    var sc = s.*;
                    sc.deinit(allocator);
                }
                allocator.free(stats);
            }
            for (stats) |stat| {
                try instances_list.append(allocator, .{
                    .name = try allocator.dupe(u8, stat.name),
                    .provider = try allocator.dupe(u8, stat.provider),
                    .status = try allocator.dupe(u8, stat.status),
                    .last_update = stat.last_update,
                    .last_ip = try allocator.dupe(u8, stat.last_ip),
                    .message = try allocator.dupe(u8, stat.message),
                });
            }
        }
    }

    const events_res = getEvents(allocator, request) catch |err| blk: {
        std.log.warn("ubus: failed to get events: {any}", .{err});
        break :blk GetEventsResponse{ .events = &[_]EventInfo{} };
    };

    return .{
        .status = snapshot.status,
        .generation = snapshot.generation,
        .apply_status = snapshot.apply_status,
        .changed_projects = snapshot.changed_projects,
        .failed_projects = snapshot.failed_projects,
        .failed_components = snapshot.failed_components,
        .uptime = snapshot.uptime,
        .total_projects = snapshot.total_projects,
        .active_ports = snapshot.active_ports,
        .total_bytes_in = snapshot.total_bytes_in,
        .total_bytes_out = snapshot.total_bytes_out,
        .projects = projects_res.projects,
        .rathole = try getRatholeStatus(allocator, request),
        .frp = .{
            .enabled = frp_enabled,
            .version = frp_version,
            .clients = try clients_list.toOwnedSlice(allocator),
            .servers = try servers_list.toOwnedSlice(allocator),
        },
        .ddns = .{
            .enabled = build_options.ddns_mode,
            .version = ddns_version,
            .instances = try instances_list.toOwnedSlice(allocator),
        },
        .events = events_res.events,
    };
}

const GetNftablesRulesResponse = struct {
    rules: []const u8,
};

fn getNftablesRules(allocator: std.mem.Allocator, request: *RequestContext) !GetNftablesRulesResponse {
    if (!build_options.nftables_mode) {
        return .{ .rules = "nftables support not compiled" };
    }

    if (!request.guard.useNftables()) {
        return .{ .rules = "nftables backend is disabled" };
    }

    var ctx = nftables.NftablesContext.init(allocator) catch {
        return .{ .rules = "Failed to initialize nftables context" };
    };
    defer ctx.deinit();

    const rules_raw = ctx.listRules() orelse "No rules found or table does not exist";
    var rules: std.Io.Writer.Allocating = .init(allocator);
    defer rules.deinit();
    var lines = std.mem.splitScalar(u8, rules_raw, '\n');
    var chain: []const u8 = "";
    while (lines.next()) |line| {
        const text = std.mem.trim(u8, line, " \t");
        if (std.mem.startsWith(u8, text, "chain ")) chain = text;
        if (std.mem.indexOf(u8, text, "comment \"portweaver:v1:") == null) continue;
        if (chain.len != 0) try rules.writer.print("{s}\n", .{chain});
        chain = "";
        try rules.writer.print("  {s}\n", .{text});
    }
    return .{ .rules = try rules.toOwnedSlice() };
}

fn handleRestartProject(allocator: std.mem.Allocator, request: *RequestContext, args: RestartProjectArgs) !RestartProjectResponse {
    _ = allocator;
    const result = try request.guard.restartProject(args.id);

    return .{
        .id = args.id,
        .status = result.status,
        .listener_status = result.listener_status,
    };
}

const ReloadResultArgs = struct { operation_id: []const u8 };

fn getReloadResult(_: std.mem.Allocator, _: *void, args: ReloadResultArgs) !@import("../reload_operations.zig").Result {
    return reload.lookup(args.operation_id);
}

fn handleReloadConfig(allocator: std.mem.Allocator, _: *void) !ReloadConfigResponse {
    const id = try allocator.create(@import("../reload_operations.zig").Id);
    id.* = reload.schedule() catch |err| switch (err) {
        error.QueueFull => return .{ .success = false, .changes = 0, .message = "queue_full" },
        else => return err,
    };

    return .{
        .success = true,
        .changes = 0, // Individual counts are logged by reload.apply()
        .message = "Config reload scheduled",
        .operation_id = id,
    };
}

fn validateWolSelector(args: WolProjectArgs) !void {
    const has_project = args.project != null and args.project.?.len > 0;
    const has_target = args.target != null and args.target.?.len > 0;
    if (has_project == has_target) return error.InvalidArgument;
}

fn wakeResponse(result: wol.EnqueueResult) WolWakeResponse {
    return .{
        .success = result.failed == 0,
        .sent_count = result.queued,
        .queued_count = result.queued,
        .skipped_count = result.skipped,
        .failed_count = result.failed,
    };
}

fn statusResponse(enabled: bool, mac_list: []const []const u8, cooldown_ms: u64, detect_protocols: []const []const u8) WolStatusResponse {
    const status = wol.statusGlobal(mac_list);
    return .{
        .enabled = enabled,
        .mac_count = @intCast(mac_list.len),
        .cooldown_ms = cooldown_ms,
        .detect_protocols = detect_protocols,
        .queue_depth = status.queue_depth,
        .active_jobs = status.active_jobs,
        .pending_count = status.pending_count,
        .cooldown_remaining_ms = status.cooldown_remaining_ms,
        .last_attempt_ms_ago = status.last_attempt_ms_ago,
        .last_success_ms_ago = status.last_success_ms_ago,
        .last_error = status.last_error,
    };
}

fn wolWake(allocator: std.mem.Allocator, request: *RequestContext, args: WolProjectArgs) !WolWakeResponse {
    _ = allocator;
    try validateWolSelector(args);

    const target = if (args.target) |name|
        try request.guard.wakeWolTarget(name)
    else
        try request.guard.wakeWolProject(args.project.?);
    if (!target.enabled) return error.InvalidArgument;

    const result = wol.enqueueGlobal(target.mac_addresses, target.cooldown_ms, target.log_enabled, target.project_id);
    return wakeResponse(result);
}

fn wolStatus(allocator: std.mem.Allocator, request: *RequestContext, args: WolProjectArgs) !WolStatusResponse {
    _ = allocator;
    try validateWolSelector(args);

    const target = if (args.target) |name|
        try request.guard.wakeWolTarget(name)
    else
        try request.guard.wakeWolProject(args.project.?);
    return statusResponse(target.enabled, target.mac_addresses, target.cooldown_ms, target.detect_protocols);
}

test "WoL requests require exactly one selector" {
    try std.testing.expectError(error.InvalidArgument, validateWolSelector(.{}));
    try std.testing.expectError(error.InvalidArgument, validateWolSelector(.{ .project = "cfg123", .target = "target_1" }));
    try validateWolSelector(.{ .project = "cfg123" });
    try validateWolSelector(.{ .target = "target_1" });
}

test "WoL wake response preserves enqueue outcomes" {
    const response = wakeResponse(.{ .queued = 1, .skipped = 2, .failed = 3 });
    try std.testing.expect(!response.success);
    try std.testing.expectEqual(@as(u32, 1), response.sent_count);
    try std.testing.expectEqual(@as(u32, 1), response.queued_count);
    try std.testing.expectEqual(@as(u32, 2), response.skipped_count);
    try std.testing.expectEqual(@as(u32, 3), response.failed_count);
}
