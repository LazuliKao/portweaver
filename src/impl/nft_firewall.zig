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
    const batch = try policy.render(arena.allocator(), ctx.getOutputMsg() orelse return error.MissingRuleset, projects);
    try ctx.runCommand(batch);
}

pub fn snapshot(ctx: *nft.NftablesContext, allocator: std.mem.Allocator) !std.json.Parsed(policy.V) {
    try ctx.setOutputFlags(nft.c.NFT_CTX_OUTPUT_JSON | nft.c.NFT_CTX_OUTPUT_TERSE);
    try ctx.runCommand(policy.snapshot_command);
    return std.json.parseFromSlice(policy.V, allocator, ctx.getOutputMsg() orelse return error.MissingRuleset, .{});
}
