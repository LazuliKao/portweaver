const std = @import("std");
const compat = @import("compat.zig");

pub const Result = struct {
    status: enum { unknown, pending, applying, applied, rejected, degraded },
    reason: ?enum { load_failed, invalid_project, out_of_memory, plan_failed, activation_failed } = null,
    generation: ?u64 = null,
    changed_projects: u32 = 0,
    failed_projects: u32 = 0,
    failed_components: u32 = 0,
};

const Entry = struct { sequence: u64 = 0, result: Result = .{ .status = .unknown } };
pub const Id = [32]u8;

/// Fixed process-owned storage. Only the main thread begins/finishes batches;
/// UBUS callers take short locks and never borrow storage across a reply.
pub const Store = struct {
    epoch: u64,
    sequence: u64 = 0,
    slots: [64]Entry = @splat(.{}),
    mutex: std.Io.Mutex = .init,

    pub fn enqueue(self: *Store) !Id {
        self.mutex.lockUncancelable(compat.io());
        defer self.mutex.unlock(compat.io());
        const sequence = try std.math.add(u64, self.sequence, 1);
        const slot = &self.slots[@intCast((sequence - 1) % self.slots.len)];
        switch (slot.result.status) {
            .pending, .applying => return error.QueueFull,
            else => {},
        }
        self.sequence = sequence;
        slot.* = .{ .sequence = sequence, .result = .{ .status = .pending } };
        var id: Id = undefined;
        _ = std.fmt.bufPrint(&id, "{x:0>16}{x:0>16}", .{ self.epoch, sequence }) catch unreachable;
        return id;
    }

    pub fn lookup(self: *Store, id: []const u8) Result {
        const unknown: Result = .{ .status = .unknown };
        if (id.len != 32) return unknown;
        const epoch = std.fmt.parseUnsigned(u64, id[0..16], 16) catch return unknown;
        const sequence = std.fmt.parseUnsigned(u64, id[16..], 16) catch return unknown;
        if (epoch != self.epoch or sequence == 0) return unknown;
        self.mutex.lockUncancelable(compat.io());
        defer self.mutex.unlock(compat.io());
        const slot = self.slots[@intCast((sequence - 1) % self.slots.len)];
        return if (slot.sequence == sequence) slot.result else unknown;
    }

    pub fn begin(self: *Store) bool {
        self.mutex.lockUncancelable(compat.io());
        defer self.mutex.unlock(compat.io());
        var any = false;
        for (&self.slots) |*slot| {
            if (slot.result.status == .pending) {
                slot.result.status = .applying;
                any = true;
            }
        }
        return any;
    }

    pub fn finish(self: *Store, result: Result) void {
        self.mutex.lockUncancelable(compat.io());
        defer self.mutex.unlock(compat.io());
        for (&self.slots) |*slot| {
            if (slot.result.status == .applying) slot.result = result;
        }
    }
};

test "reload operations split concurrent requests, retain terminal results and bound capacity" {
    var store: Store = .{ .epoch = 42 };
    const first = try store.enqueue();
    const together = try store.enqueue();
    try std.testing.expect(store.begin());
    const late = try store.enqueue();
    try std.testing.expectEqual(.applying, store.lookup(&first).status);
    store.finish(.{ .status = .degraded, .generation = 2 });
    try std.testing.expectEqual(store.lookup(&first), store.lookup(&together));
    try std.testing.expectEqual(.pending, store.lookup(&late).status);
    try std.testing.expect(store.begin());
    store.finish(.{ .status = .rejected, .generation = 2 });
    try std.testing.expectEqual(.degraded, store.lookup(&first).status);
    for (0..store.slots.len) |_| _ = try store.enqueue();
    try std.testing.expectError(error.QueueFull, store.enqueue());
    try std.testing.expectEqual(.unknown, store.lookup(&first).status);
    var restarted: Store = .{ .epoch = 43 };
    _ = try restarted.enqueue();
    try std.testing.expectEqual(.unknown, restarted.lookup(&first).status);
}

test "reload operations handle sequences above 32-bit range" {
    var store: Store = .{ .epoch = 42, .sequence = std.math.maxInt(u32) };
    const id = try store.enqueue();
    try std.testing.expectEqual(.pending, store.lookup(&id).status);
    try std.testing.expect(store.begin());
    store.finish(.{ .status = .applied });
    try std.testing.expectEqual(.applied, store.lookup(&id).status);
}
