const std = @import("std");
const types = @import("../../config/types.zig");
const forwarder_runtime = @import("forwarder_runtime.zig");
const project_status = @import("../project_status.zig");
const compat = @import("../../compat.zig");

const c = forwarder_runtime.c;
threadlocal var current_runtime: ?*LoopRuntime = null;

// Keep 64-bit IDs on 32-bit targets without requiring 64-bit atomic instructions.
// This lock protects only ID allocation, not runtime startup or callbacks.
var runtime_id_lock: std.Io.Mutex = .init;
var next_runtime_id: u64 = 1;

pub const LoopError = error{
    RuntimeStopped,
    RuntimeStartFailed,
    MarshalFailed,
    LoopInitFailed,
};

pub const LoopJob = struct {
    callback: *const fn (*anyopaque) anyerror!void,
    context: *anyopaque,
};

const QueuedJob = struct {
    job: LoopJob,
    next: ?*QueuedJob = null,
    done: bool = false,
    result: ?anyerror = null,
};

/// Owns one forwarder runtime and the thread that runs it.
/// Uses an opaque C runtime wrapper so Zig never includes backend headers directly.
pub const LoopRuntime = struct {
    runtime_id: u64,
    allocator: std.mem.Allocator,
    ctx: ?*c.forwarder_runtime_t = null,
    thread: ?std.Thread = null,
    lock: std.Io.Mutex = .init,
    condition: std.Io.Condition = .init,
    head: ?*QueuedJob = null,
    tail: ?*QueuedJob = null,
    shutdown_head: ?*QueuedJob = null,
    shutdown_tail: ?*QueuedJob = null,
    active_jobs: usize = 0,
    waiting_callers: usize = 0,
    started: bool = false,
    stopping: bool = false,
    stop_requested: bool = false,
    init_done: bool = false,
    init_status: c_int = 0,
    // Borrowed until join; lifecycle serialization permits one retiring project.
    retiring_project: ?*project_status.ProjectHandle = null,

    pub fn init(allocator: std.mem.Allocator) LoopRuntime {
        runtime_id_lock.lockUncancelable(compat.io());
        defer runtime_id_lock.unlock(compat.io());
        const runtime_id = next_runtime_id;
        next_runtime_id +%= 1;
        return .{
            .runtime_id = runtime_id,
            .allocator = allocator,
        };
    }

    fn descriptor(self: *LoopRuntime, mode: types.LoopMode, reference_count: usize) RuntimeDescriptor {
        self.lock.lockUncancelable(compat.io());
        defer self.lock.unlock(compat.io());

        const state: RuntimeState = if (self.stopping or self.stop_requested)
            .stopping
        else if (!self.started)
            .stopped
        else if (!self.init_done)
            .starting
        else
            .running;
        return .{
            .runtime_id = self.runtime_id,
            .mode = mode,
            .state = state,
            .reference_count = reference_count,
            .runtime_context = self.ctx,
        };
    }

    pub fn start(self: *LoopRuntime) !void {
        self.lock.lockUncancelable(compat.io());
        if (self.started) {
            self.lock.unlock(compat.io());
            return;
        }
        self.started = true;
        self.lock.unlock(compat.io());

        self.thread = std.Thread.spawn(.{}, loopThreadMain, .{self}) catch |err| {
            self.lock.lockUncancelable(compat.io());
            self.started = false;
            self.lock.unlock(compat.io());
            return err;
        };

        self.lock.lockUncancelable(compat.io());
        defer self.lock.unlock(compat.io());
        while (!self.init_done) {
            self.condition.waitUncancelable(compat.io(), &self.lock);
        }
        if (self.init_status != 0) {
            return LoopError.LoopInitFailed;
        }
    }

    pub fn marshal(self: *LoopRuntime, job: LoopJob) !void {
        if (current_runtime == self) return error.ReentrantMarshal;
        // Synchronous callers own the node until their own callback completes.
        var queued = QueuedJob{ .job = job };
        const node = &queued;

        self.lock.lockUncancelable(compat.io());
        if (self.stopping or !self.started) {
            self.lock.unlock(compat.io());
            return LoopError.RuntimeStopped;
        }

        const runtime_ctx = self.ctx orelse {
            self.lock.unlock(compat.io());
            return LoopError.RuntimeStopped;
        };

        // The backend only posts the wake; its callback takes this same lock.
        // Never race send against close, or publish a job after a failed send.
        if (c.forwarder_runtime_wake(runtime_ctx) != 0) {
            self.lock.unlock(compat.io());
            return LoopError.MarshalFailed;
        }
        self.active_jobs += 1;
        self.waiting_callers += 1;
        if (self.tail) |tail| {
            tail.next = node;
        } else {
            self.head = node;
        }
        self.tail = node;
        self.condition.broadcast(compat.io());
        defer self.lock.unlock(compat.io());
        defer {
            self.waiting_callers -= 1;
            self.condition.broadcast(compat.io());
        }
        while (!node.done) {
            self.condition.waitUncancelable(compat.io(), &self.lock);
        }
        if (node.result) |err| return err;
    }

    pub fn addShutdownJob(self: *LoopRuntime, job: LoopJob) !void {
        const node = try self.allocator.create(QueuedJob);
        node.* = .{ .job = job };

        self.lock.lockUncancelable(compat.io());
        if (!self.started or self.stopping) {
            self.lock.unlock(compat.io());
            self.allocator.destroy(node);
            return LoopError.RuntimeStopped;
        }

        if (self.shutdown_tail) |tail| {
            tail.next = node;
        } else {
            self.shutdown_head = node;
        }
        self.shutdown_tail = node;
        self.condition.broadcast(compat.io());
        self.lock.unlock(compat.io());
    }

    pub fn stop(self: *LoopRuntime) void {
        self.lock.lockUncancelable(compat.io());
        if (!self.started or self.stopping) {
            self.lock.unlock(compat.io());
            return;
        }
        const runtime_ctx = self.ctx orelse {
            self.lock.unlock(compat.io());
            return;
        };
        self.stopping = true;
        self.stop_requested = true;
        if (c.forwarder_runtime_wake(runtime_ctx) != 0)
            std.log.err("Failed to wake stopping runtime {d}", .{self.runtime_id});
        self.condition.broadcast(compat.io());
        self.lock.unlock(compat.io());
    }

    pub fn join(self: *LoopRuntime) void {
        if (self.thread) |thread| {
            thread.join();
            self.thread = null;
        }
    }

    pub fn deinit(self: *LoopRuntime) void {
        self.stop();
        self.join();
    }

    fn loopThreadMain(self: *LoopRuntime) void {
        current_runtime = self;
        defer current_runtime = null;
        const ctx = c.forwarder_runtime_alloc() orelse {
            self.publishInit(null, -1);
            return;
        };

        const fwd_allocator = forwarder_runtime.buildAllocator(&self.allocator);
        const rc = c.forwarder_runtime_init(ctx, zigAsyncCallback, self, fwd_allocator);
        if (rc != 0) {
            c.forwarder_runtime_free(ctx);
            self.publishInit(null, rc);
            return;
        }
        self.publishInit(ctx, rc);

        _ = c.forwarder_runtime_run(self.ctx);

        self.runFallbackExecutorIfNeeded();

        self.waitForCallers();

        // Close async handle if not already closing, then drain its close callback.
        if (c.forwarder_runtime_is_wake_closing(self.ctx) == 0) {
            c.forwarder_runtime_close_wake(self.ctx);
            _ = c.forwarder_runtime_run(self.ctx);
        }

        // Drain only backend-owned state; listeners retain their close callbacks.
        c.forwarder_runtime_close_owned_handles(self.ctx);
        _ = c.forwarder_runtime_run(self.ctx);

        self.drainShutdownJobs();
        if (self.retiring_project) |project| {
            project.destroySharedForwarderCResourcesForRuntime(self.ctx.?);
        }

        _ = c.forwarder_runtime_run(self.ctx);
        if (c.forwarder_runtime_close(self.ctx) != 0)
            @panic("forwarder runtime still owns live handles after shutdown");
        c.forwarder_runtime_free(self.ctx);
        self.lock.lockUncancelable(compat.io());
        self.ctx = null;
        self.started = false;
        self.lock.unlock(compat.io());
    }

    fn publishInit(self: *LoopRuntime, ctx: ?*c.forwarder_runtime_t, status: c_int) void {
        self.lock.lockUncancelable(compat.io());
        self.ctx = ctx;
        self.init_status = status;
        self.init_done = true;
        self.condition.broadcast(compat.io());
        self.lock.unlock(compat.io());
    }

    fn zigAsyncCallback(user_data: ?*anyopaque) callconv(.c) void {
        const self_ptr: *LoopRuntime = @ptrCast(@alignCast(user_data orelse return));
        self_ptr.drainJobs();

        self_ptr.lock.lockUncancelable(compat.io());
        const should_stop = self_ptr.stop_requested and self_ptr.head == null and self_ptr.active_jobs == 0;
        self_ptr.lock.unlock(compat.io());
        if (should_stop) {
            // Shutdown jobs may be responsible for closing active listeners.
            // Waiting for run() to return first would deadlock with those jobs.
            self_ptr.drainShutdownJobs();
            if (self_ptr.ctx) |ctx| {
                if (c.forwarder_runtime_is_wake_closing(ctx) == 0) {
                    c.forwarder_runtime_close_wake(ctx);
                }
            }
        }
    }

    fn drainJobs(self: *LoopRuntime) void {
        while (true) {
            self.lock.lockUncancelable(compat.io());
            const node = self.head orelse {
                self.lock.unlock(compat.io());
                return;
            };
            self.head = node.next;
            if (self.head == null) self.tail = null;
            self.lock.unlock(compat.io());

            const result = node.job.callback(node.job.context);

            self.lock.lockUncancelable(compat.io());
            self.active_jobs -= 1;
            if (result) |_| {} else |err| {
                node.result = err;
            }
            node.done = true;
            self.condition.broadcast(compat.io());
            self.lock.unlock(compat.io());
        }
    }

    /// Keeps the Zig-owned runtime thread alive if the backend run function
    /// returns before shutdown is requested. This preserves the public Zig
    /// lifetime contract while the C backend is still a compile-only stub.
    fn runFallbackExecutorIfNeeded(self: *LoopRuntime) void {
        while (true) {
            self.lock.lockUncancelable(compat.io());
            while (!self.stop_requested and self.head == null) {
                self.condition.waitUncancelable(compat.io(), &self.lock);
            }
            const should_stop = self.stop_requested and self.head == null and self.active_jobs == 0;
            self.lock.unlock(compat.io());

            self.drainJobs();
            if (should_stop) return;
        }
    }

    fn drainShutdownJobs(self: *LoopRuntime) void {
        while (true) {
            self.lock.lockUncancelable(compat.io());
            const node = self.shutdown_head orelse {
                self.lock.unlock(compat.io());
                return;
            };
            self.shutdown_head = node.next;
            if (self.shutdown_head == null) self.shutdown_tail = null;
            self.lock.unlock(compat.io());

            const result = node.job.callback(node.job.context);
            if (result) |_| {} else |err| {
                std.log.err("Loop runtime shutdown job failed: {}", .{err});
            }
            self.allocator.destroy(node);
        }
    }

    fn waitForCallers(self: *LoopRuntime) void {
        self.lock.lockUncancelable(compat.io());
        defer self.lock.unlock(compat.io());
        while (self.waiting_callers > 0) {
            self.condition.waitUncancelable(compat.io(), &self.lock);
        }
    }
};

const RuntimeRef = struct {
    runtime: *LoopRuntime,
    refs: usize,
    mode: types.LoopMode,
    project: ?*project_status.ProjectHandle = null,
};

pub const RuntimeState = enum {
    starting,
    running,
    stopping,
    stopped,
};

/// Internal control-plane view of a runtime. `runtime_context` is only an
/// identity token for correlating live forwarders and must never be exposed.
pub const RuntimeDescriptor = struct {
    runtime_id: u64,
    mode: types.LoopMode,
    state: RuntimeState,
    reference_count: usize,
    runtime_context: ?*c.forwarder_runtime_t,
};

const GlobalProjectRef = struct {
    project: *project_status.ProjectHandle,
    refs: usize,
};

pub const RuntimeLease = struct {
    runtime: *LoopRuntime,
    mode: types.LoopMode,
    project: ?*project_status.ProjectHandle = null,
};

const RuntimeForwarderDestroyContext = struct {
    project: *project_status.ProjectHandle,
    runtime: *LoopRuntime,

    fn run(ptr: *anyopaque) !void {
        const ctx: *@This() = @ptrCast(@alignCast(ptr));

        if (ctx.runtime.ctx) |runtime_ctx| {
            ctx.project.destroySharedForwarderCResourcesForRuntime(runtime_ctx);
        }
    }
};

pub const LoopManager = struct {
    allocator: std.mem.Allocator,
    lock: std.Io.Mutex = .init,
    global: ?RuntimeRef = null,
    global_project_refs: std.array_list.Managed(GlobalProjectRef),
    project_runtimes: std.array_list.Managed(RuntimeRef),
    listener_runtimes: std.array_list.Managed(RuntimeRef),

    pub fn init(allocator: std.mem.Allocator) !LoopManager {
        return .{
            .allocator = allocator,
            .global_project_refs = std.array_list.Managed(GlobalProjectRef).init(allocator),
            .project_runtimes = std.array_list.Managed(RuntimeRef).init(allocator),
            .listener_runtimes = std.array_list.Managed(RuntimeRef).init(allocator),
        };
    }

    pub fn deinit(self: *LoopManager) void {
        if (self.global) |*entry| destroyRuntime(self.allocator, entry.runtime);
        self.global = null;
        for (self.project_runtimes.items) |entry| destroyRuntime(self.allocator, entry.runtime);
        for (self.listener_runtimes.items) |entry| destroyRuntime(self.allocator, entry.runtime);
        self.global_project_refs.deinit();
        self.project_runtimes.deinit();
        self.listener_runtimes.deinit();
    }

    pub fn acquire(self: *LoopManager, mode: types.LoopMode, project: *project_status.ProjectHandle) !RuntimeLease {
        self.lock.lockUncancelable(compat.io());
        defer self.lock.unlock(compat.io());

        switch (mode) {
            .global => {
                if (self.global) |*entry| {
                    try self.addGlobalProjectRef(project);
                    entry.refs += 1;
                    return .{ .runtime = entry.runtime, .mode = mode, .project = project };
                }
                const runtime = try createStartedRuntime(self.allocator);
                errdefer destroyRuntime(self.allocator, runtime);
                try self.addGlobalProjectRef(project);
                self.global = .{ .runtime = runtime, .refs = 1, .mode = mode };
                return .{ .runtime = runtime, .mode = mode, .project = project };
            },
            .per_project => {
                for (self.project_runtimes.items) |*entry| {
                    if (entry.project == project) {
                        entry.refs += 1;
                        return .{ .runtime = entry.runtime, .mode = mode, .project = project };
                    }
                }
                const runtime = try createStartedRuntime(self.allocator);
                errdefer destroyRuntime(self.allocator, runtime);
                try self.project_runtimes.append(.{ .runtime = runtime, .refs = 1, .mode = mode, .project = project });
                return .{ .runtime = runtime, .mode = mode, .project = project };
            },
            .per_listener => {
                const runtime = try createStartedRuntime(self.allocator);
                errdefer destroyRuntime(self.allocator, runtime);
                try self.listener_runtimes.append(.{ .runtime = runtime, .refs = 1, .mode = mode, .project = project });
                return .{ .runtime = runtime, .mode = mode, .project = project };
            },
        }
    }

    pub fn release(self: *LoopManager, lease: RuntimeLease) void {
        self.lock.lockUncancelable(compat.io());
        const retired = switch (lease.mode) {
            .global => self.releaseGlobalLease(lease),
            .per_project => releaseFromList(&self.project_runtimes, lease.runtime),
            .per_listener => releaseFromList(&self.listener_runtimes, lease.runtime),
        };
        self.lock.unlock(compat.io());
        // A draining callback may need this manager. Never join under its lock.
        if (retired) |runtime| destroyRuntime(self.allocator, runtime);
    }

    pub fn releaseProjectRuntime(self: *LoopManager, project: *project_status.ProjectHandle) !void {
        // No allocations after retirement starts: teardown must work during OOM.
        // Control-plane lifecycle operations are serialized by the controller.
        try project.stopSharedForwarders();
        while (self.takeProjectRuntime(&self.project_runtimes, project)) |runtime| {
            runtime.retiring_project = project;
            destroyRuntime(self.allocator, runtime);
        }
        while (self.takeProjectRuntime(&self.listener_runtimes, project)) |runtime| {
            runtime.retiring_project = project;
            destroyRuntime(self.allocator, runtime);
        }
        var global_runtime: ?*LoopRuntime = null;
        var destroy_global = false;
        self.lock.lockUncancelable(compat.io());
        if (self.global) |*global_entry| {
            const removed_refs = self.removeGlobalProjectRefs(project);
            if (removed_refs > 0) {
                global_runtime = global_entry.runtime;
                if (global_entry.refs > removed_refs) {
                    global_entry.refs -= removed_refs;
                } else {
                    destroy_global = true;
                    self.global = null;
                }
            } else if (project.active_ports > 0 and self.global_project_refs.items.len == 0) {
                global_runtime = global_entry.runtime;
                destroy_global = true;
                self.global = null;
            }
        }
        self.lock.unlock(compat.io());
        if (global_runtime) |runtime| {
            if (destroy_global) {
                runtime.retiring_project = project;
                destroyRuntime(self.allocator, runtime);
            } else {
                var ctx = RuntimeForwarderDestroyContext{ .project = project, .runtime = runtime };
                try runtime.marshal(.{ .callback = RuntimeForwarderDestroyContext.run, .context = &ctx });
            }
        }
        try project.destroySharedForwardersAfterRuntimeStop();
    }

    fn takeProjectRuntime(self: *LoopManager, list: *std.array_list.Managed(RuntimeRef), project: *project_status.ProjectHandle) ?*LoopRuntime {
        self.lock.lockUncancelable(compat.io());
        defer self.lock.unlock(compat.io());
        for (list.items, 0..) |entry, index| {
            if (entry.project == project) return list.swapRemove(index).runtime;
        }
        return null;
    }

    pub fn debugRuntimeCount(self: *LoopManager, mode: types.LoopMode) usize {
        self.lock.lockUncancelable(compat.io());
        defer self.lock.unlock(compat.io());
        return switch (mode) {
            .global => if (self.global == null) 0 else 1,
            .per_project => self.project_runtimes.items.len,
            .per_listener => self.listener_runtimes.items.len,
        };
    }

    /// Returns an allocator-owned point-in-time view of every managed runtime.
    /// The caller must free the returned slice.
    pub fn snapshotRuntimes(self: *LoopManager, allocator: std.mem.Allocator) ![]RuntimeDescriptor {
        self.lock.lockUncancelable(compat.io());
        defer self.lock.unlock(compat.io());

        var descriptors = try std.ArrayList(RuntimeDescriptor).initCapacity(
            allocator,
            @intFromBool(self.global != null) + self.project_runtimes.items.len + self.listener_runtimes.items.len,
        );
        errdefer descriptors.deinit(allocator);

        if (self.global) |entry| {
            descriptors.appendAssumeCapacity(entry.runtime.descriptor(entry.mode, entry.refs));
        }
        for (self.project_runtimes.items) |entry| {
            descriptors.appendAssumeCapacity(entry.runtime.descriptor(entry.mode, entry.refs));
        }
        for (self.listener_runtimes.items) |entry| {
            descriptors.appendAssumeCapacity(entry.runtime.descriptor(entry.mode, entry.refs));
        }
        return descriptors.toOwnedSlice(allocator);
    }

    fn releaseFromList(list: *std.array_list.Managed(RuntimeRef), runtime: *LoopRuntime) ?*LoopRuntime {
        for (list.items, 0..) |*entry, index| {
            if (entry.runtime == runtime) {
                if (entry.refs > 1) {
                    entry.refs -= 1;
                } else {
                    return list.swapRemove(index).runtime;
                }
                return null;
            }
        }
        return null;
    }

    fn addGlobalProjectRef(self: *LoopManager, project: *project_status.ProjectHandle) !void {
        for (self.global_project_refs.items) |*entry| {
            if (entry.project == project) {
                entry.refs += 1;
                return;
            }
        }
        try self.global_project_refs.append(.{ .project = project, .refs = 1 });
    }

    fn releaseGlobalLease(self: *LoopManager, lease: RuntimeLease) ?*LoopRuntime {
        if (lease.project) |project| {
            _ = self.removeOneGlobalProjectRef(project);
        }
        if (self.global) |*entry| {
            if (entry.refs > 1) {
                entry.refs -= 1;
                return null;
            }
            const retired = entry.runtime;
            self.global = null;
            return retired;
        }
        return null;
    }

    fn removeOneGlobalProjectRef(self: *LoopManager, project: *project_status.ProjectHandle) bool {
        for (self.global_project_refs.items, 0..) |*entry, index| {
            if (entry.project == project) {
                if (entry.refs > 1) {
                    entry.refs -= 1;
                } else {
                    _ = self.global_project_refs.swapRemove(index);
                }
                return true;
            }
        }
        return false;
    }

    fn removeGlobalProjectRefs(self: *LoopManager, project: *project_status.ProjectHandle) usize {
        for (self.global_project_refs.items, 0..) |entry, index| {
            if (entry.project == project) {
                const refs = entry.refs;
                _ = self.global_project_refs.swapRemove(index);
                return refs;
            }
        }
        return 0;
    }
};

fn createStartedRuntime(allocator: std.mem.Allocator) !*LoopRuntime {
    const runtime = try allocator.create(LoopRuntime);
    runtime.* = LoopRuntime.init(allocator);
    runtime.start() catch |err| {
        runtime.deinit();
        allocator.destroy(runtime);
        return err;
    };
    return runtime;
}

fn destroyRuntime(allocator: std.mem.Allocator, runtime: *LoopRuntime) void {
    runtime.deinit();
    allocator.destroy(runtime);
}

test "loop runtime marshal executes on runtime thread" {
    var runtime = LoopRuntime.init(std.testing.allocator);
    try runtime.start();
    defer runtime.deinit();

    const Context = struct {
        ran: bool = false,
        fn run(ptr: *anyopaque) !void {
            const ctx: *@This() = @ptrCast(@alignCast(ptr));
            ctx.ran = true;
        }
    };

    var ctx = Context{};
    try runtime.marshal(.{ .callback = Context.run, .context = &ctx });
    try std.testing.expect(ctx.ran);
}

test "loop runtime rejects synchronous self-marshal without blocking its caller" {
    var runtime = LoopRuntime.init(std.testing.allocator);
    try runtime.start();
    defer runtime.deinit();
    const Job = struct {
        fn run(ptr: *anyopaque) !void {
            const loop: *LoopRuntime = @ptrCast(@alignCast(ptr));
            try std.testing.expectError(error.ReentrantMarshal, loop.marshal(.{ .callback = unexpected, .context = ptr }));
        }
        fn unexpected(_: *anyopaque) !void {
            return error.UnexpectedCallback;
        }
    };
    try runtime.marshal(.{ .callback = Job.run, .context = &runtime });
}

test "loop manager registration OOM rolls back runtime ownership" {
    inline for (.{ .global, .per_project, .per_listener }) |mode| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
        var manager = try LoopManager.init(std.testing.allocator);
        defer manager.deinit();
        manager.global_project_refs.allocator = failing.allocator();
        manager.project_runtimes.allocator = failing.allocator();
        manager.listener_runtimes.allocator = failing.allocator();
        var project = project_status.ProjectHandle.init(std.testing.allocator, 1, .{
            .listen_port = 1,
            .target_port = 1,
            .target_address = "127.0.0.1",
        }, false);
        defer project.deinit();
        try std.testing.expectError(error.OutOfMemory, manager.acquire(mode, &project));
        try std.testing.expectEqual(@as(usize, 0), manager.debugRuntimeCount(mode));
    }
}

test "loop manager reference accounting" {
    var manager = try LoopManager.init(std.testing.allocator);
    defer manager.deinit();

    var project = project_status.ProjectHandle.init(std.testing.allocator, 1, .{
        .enabled = true,
        .family = .ipv4,
        .protocol = .tcp,
        .target_address = "127.0.0.1",
        .target_port = 1,
        .listen_port = 2,
    }, false);
    defer project.deinit();

    const first = try manager.acquire(.per_project, &project);
    const second = try manager.acquire(.per_project, &project);
    try std.testing.expectEqual(@as(usize, 1), manager.debugRuntimeCount(.per_project));
    manager.release(first);
    try std.testing.expectEqual(@as(usize, 1), manager.debugRuntimeCount(.per_project));
    const ObserveRetirement = struct {
        fn run(ptr: *anyopaque) !void {
            const mgr: *LoopManager = @ptrCast(@alignCast(ptr));
            try std.testing.expectEqual(@as(usize, 0), mgr.debugRuntimeCount(.per_project));
        }
    };
    try second.runtime.addShutdownJob(.{ .callback = ObserveRetirement.run, .context = &manager });
    manager.release(second);
    try std.testing.expectEqual(@as(usize, 0), manager.debugRuntimeCount(.per_project));
}

test "global loop runtime is shared across projects" {
    var manager = try LoopManager.init(std.testing.allocator);
    defer manager.deinit();

    var first_project = project_status.ProjectHandle.init(std.testing.allocator, 1, .{
        .enabled = true,
        .family = .ipv4,
        .protocol = .tcp,
        .target_address = "127.0.0.1",
        .target_port = 1,
        .listen_port = 2,
    }, false);
    defer first_project.deinit();
    var second_project = project_status.ProjectHandle.init(std.testing.allocator, 2, .{
        .enabled = true,
        .family = .ipv4,
        .protocol = .tcp,
        .target_address = "127.0.0.1",
        .target_port = 3,
        .listen_port = 4,
    }, false);
    defer second_project.deinit();

    const first = try manager.acquire(.global, &first_project);
    const second = try manager.acquire(.global, &second_project);
    try std.testing.expectEqual(first.runtime, second.runtime);
    try std.testing.expect(first.runtime.runtime_id != 0);
    try std.testing.expectEqual(@as(usize, 1), manager.debugRuntimeCount(.global));

    const descriptors = try manager.snapshotRuntimes(std.testing.allocator);
    defer std.testing.allocator.free(descriptors);
    try std.testing.expectEqual(@as(usize, 1), descriptors.len);
    try std.testing.expectEqual(first.runtime.runtime_id, descriptors[0].runtime_id);
    try std.testing.expectEqual(types.LoopMode.global, descriptors[0].mode);
    try std.testing.expectEqual(RuntimeState.running, descriptors[0].state);
    try std.testing.expectEqual(@as(usize, 2), descriptors[0].reference_count);

    manager.release(first);
    try std.testing.expectEqual(@as(usize, 1), manager.debugRuntimeCount(.global));
    manager.release(second);
    try std.testing.expectEqual(@as(usize, 0), manager.debugRuntimeCount(.global));
}

test "project teardown releases only its shared global runtime references" {
    var manager = try LoopManager.init(std.testing.allocator);
    defer manager.deinit();

    var first_project = project_status.ProjectHandle.init(std.testing.allocator, 1, .{
        .enabled = true,
        .family = .ipv4,
        .protocol = .tcp,
        .target_address = "127.0.0.1",
        .target_port = 1,
        .listen_port = 2,
    }, false);
    defer first_project.deinit();
    var second_project = project_status.ProjectHandle.init(std.testing.allocator, 2, .{
        .enabled = true,
        .family = .ipv4,
        .protocol = .tcp,
        .target_address = "127.0.0.1",
        .target_port = 3,
        .listen_port = 4,
    }, false);
    defer second_project.deinit();

    first_project.shared_runtime_manager = &manager;
    second_project.shared_runtime_manager = &manager;
    _ = try manager.acquire(.global, &first_project);
    _ = try manager.acquire(.global, &second_project);

    first_project.teardownForwarders();
    try std.testing.expectEqual(@as(usize, 1), manager.debugRuntimeCount(.global));
    second_project.teardownForwarders();
    try std.testing.expectEqual(@as(usize, 0), manager.debugRuntimeCount(.global));
}
