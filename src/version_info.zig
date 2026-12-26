const std = @import("std");
const build_options = @import("build_options");
const backend_runtime = @import("impl/app_forward/forwarder_runtime.zig");

pub const VersionInfo = struct {
    version: []const u8 = "1.0.0",
    uci_mode: bool = build_options.uci_mode,
    ubus_mode: bool = build_options.ubus_mode,
    reload_operations_v1: bool = build_options.ubus_mode,
    frpc_mode: bool = build_options.frpc_mode,
    frps_mode: bool = build_options.frps_mode,
    frpc_dashboard_mode: bool = build_options.frpc_dashboard_mode,
    frps_dashboard_mode: bool = build_options.frps_dashboard_mode,
    rathole_client_mode: bool = build_options.rathole_client_mode,
    rathole_server_mode: bool = build_options.rathole_server_mode,
    ddns_mode: bool = build_options.ddns_mode,
    nftables_mode: bool = build_options.nftables_mode,
    wol_mode: bool = build_options.wol_mode,
    forward_backend: []const u8 = @tagName(build_options.forward_backend),
    frp_version: ?[]const u8 = null,
    ddns_version: ?[]const u8 = null,
    backend_version: []const u8,
};

/// Collect build and library versions. Only frp_version and ddns_version
/// allocate, and their storage belongs to the caller's arena.
pub fn collect(arena: std.mem.Allocator) VersionInfo {
    var info: VersionInfo = .{ .backend_version = backend_runtime.backendVersion() };
    if (build_options.frpc_mode or build_options.frps_mode) {
        const frp = if (build_options.frpc_mode) @import("impl/frpc/libfrpc.zig") else @import("impl/frps/libfrps.zig");
        info.frp_version = frp.getVersion(arena) catch |err| blk: {
            std.log.warn("Failed to get FRP version: {any}", .{err});
            break :blk null;
        };
    }
    if (build_options.ddns_mode) {
        info.ddns_version = @import("impl/ddns/libddns.zig").getVersion(arena) catch |err| blk: {
            std.log.warn("Failed to get DDNS version: {any}", .{err});
            break :blk null;
        };
    }
    return info;
}
