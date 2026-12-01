const std = @import("std");
const nft = @import("../nftables/mod.zig");
const compat = @import("../compat.zig");
const types = @import("../config/types.zig");
pub const policy = @import("fw4_policy.zig");

/// Serialize handle discovery and replacement with fw4 reloads. Closing the
/// file releases flock; do not unlink a lock shared with another process.
pub fn replace(allocator: std.mem.Allocator, projects: []const types.Project) !void {
    const lock = try std.Io.Dir.cwd().createFile(compat.io(), "/var/run/fw4.lock", .{ .truncate = false, .lock = .exclusive });
    defer lock.close(compat.io());
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var ctx = try nft.NftablesContext.init(allocator);
    defer ctx.deinit();
    try ctx.setOutputFlags(nft.c.NFT_CTX_OUTPUT_JSON | nft.c.NFT_CTX_OUTPUT_HANDLE | nft.c.NFT_CTX_OUTPUT_TERSE);
    try ctx.runCommand(policy.snapshot_command);
    const uci_enabled = @import("build_options").uci_mode;
    const uci_fw = @import("uci_firewall.zig");
    const names = if (uci_enabled) try uci_fw.ownedNames(arena.allocator()) else &.{};
    const batch = try policy.renderHandoff(arena.allocator(), ctx.getOutputMsg() orelse return error.MissingRuleset, projects, names);
    try ctx.runCommand(batch);
    if (uci_enabled and names.len != 0) try uci_fw.replace(allocator, &.{}, null);
}

/// A successful fw4 rebuild removes our injected rules. Check this rather than
/// trusting only the reload script's exit code before retiring the legacy table.
pub fn finishUciHandoff(allocator: std.mem.Allocator) !void {
    const lock = try std.Io.Dir.cwd().createFile(compat.io(), "/var/run/fw4.lock", .{ .truncate = false, .lock = .exclusive });
    defer lock.close(compat.io());
    var ctx = try nft.NftablesContext.init(allocator);
    defer ctx.deinit();
    const data = try snapshot(&ctx, allocator);
    defer data.deinit();
    const objects = policy.field(data.value, "nftables");
    if (objects != .array) return error.InvalidRuleset;
    for (objects.array.items) |o| {
        const comment = policy.field(policy.field(o, "rule"), "comment");
        if (comment == .string and std.mem.startsWith(u8, comment.string, "portweaver:v1:")) return error.NativeRulesStillActive;
    }
    try ctx.runCommand("add table inet portweaver\ndelete table inet portweaver");
}

pub fn snapshot(ctx: *nft.NftablesContext, allocator: std.mem.Allocator) !std.json.Parsed(policy.V) {
    try ctx.setOutputFlags(nft.c.NFT_CTX_OUTPUT_JSON | nft.c.NFT_CTX_OUTPUT_TERSE);
    try ctx.runCommand(policy.snapshot_command);
    return std.json.parseFromSlice(policy.V, allocator, ctx.getOutputMsg() orelse return error.MissingRuleset, .{});
}
