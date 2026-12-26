const std = @import("std");
const build_options = @import("build_options");
const config_types = @import("../config/types.zig");
const config_file = @import("frp_config_file.zig");

pub const Digest = [32]u8;

pub const Kind = enum {
    frpc,
    frps,
    rathole_client,
    rathole_server,
};

/// `strict` rejects the whole candidate configuration, `lenient` skips only the
/// affected node so start-up keeps every healthy node running.
pub const Mode = enum { strict, lenient };

pub const Entry = struct {
    content: []const u8,
    digest: Digest,
};

pub fn digestOf(content: []const u8) Digest {
    var digest: Digest = undefined;
    std.crypto.hash.sha2.Sha256.hash(content, &digest, .{});
    return digest;
}

const all_kinds = [_]Kind{ .frpc, .frps, .rathole_client, .rathole_server };

fn mapFor(self: anytype, kind: Kind) @TypeOf(&self.frpc) {
    return switch (kind) {
        .frpc => &self.frpc,
        .frps => &self.frps,
        .rathole_client => &self.rathole_client,
        .rathole_server => &self.rathole_server,
    };
}

fn sourceFormat(node: anytype) []const u8 {
    const source = node.source;
    if (@hasField(@TypeOf(source), "format")) return source.format.toString();
    return "toml";
}

fn validate(comptime kind: Kind, allocator: std.mem.Allocator, content: []const u8, format: []const u8) !void {
    if (kind == .frpc and build_options.frpc_mode) {
        const libfrpc = @import("frpc/libfrpc.zig");
        const message = try libfrpc.validateConfig(allocator, content, format);
        defer allocator.free(message);
        if (message.len != 0) return error.InvalidExternalConfig;
        return;
    }
    if (kind == .frps and build_options.frps_mode) {
        const libfrps = @import("frps/libfrps.zig");
        const message = try libfrps.validateConfig(allocator, content, format);
        defer allocator.free(message);
        if (message.len != 0) return error.InvalidExternalConfig;
        return;
    }
    if (kind == .rathole_client and build_options.rathole_client_mode) {
        const lib = @import("librathole.zig");
        var instance = try lib.Instance.initClient(allocator, content, "external-config-validation");
        instance.deinit();
        return;
    }
    if (kind == .rathole_server and build_options.rathole_server_mode) {
        const lib = @import("librathole.zig");
        var instance = try lib.Instance.initServer(allocator, content, "external-config-validation");
        instance.deinit();
        return;
    }
}

/// Validated content of every external configuration file referenced by a
/// candidate configuration. Content is owned by the map and released by
/// `deinit` or `clear`.
pub const Contents = struct {
    allocator: std.mem.Allocator,
    frpc: std.StringHashMap(Entry),
    frps: std.StringHashMap(Entry),
    rathole_client: std.StringHashMap(Entry),
    rathole_server: std.StringHashMap(Entry),

    pub fn init(allocator: std.mem.Allocator) Contents {
        return .{
            .allocator = allocator,
            .frpc = std.StringHashMap(Entry).init(allocator),
            .frps = std.StringHashMap(Entry).init(allocator),
            .rathole_client = std.StringHashMap(Entry).init(allocator),
            .rathole_server = std.StringHashMap(Entry).init(allocator),
        };
    }

    pub fn deinit(self: *Contents) void {
        self.clear();
        self.frpc.deinit();
        self.frps.deinit();
        self.rathole_client.deinit();
        self.rathole_server.deinit();
        self.* = undefined;
    }

    pub fn clear(self: *Contents) void {
        for (all_kinds) |kind| {
            const map = mapFor(self, kind);
            var it = map.iterator();
            while (it.next()) |entry| {
                self.allocator.free(entry.key_ptr.*);
                self.allocator.free(entry.value_ptr.content);
            }
            map.clearRetainingCapacity();
        }
    }

    pub fn get(self: *const Contents, kind: Kind, name: []const u8) ?Entry {
        return mapFor(self, kind).get(name);
    }

    pub fn count(self: *const Contents) usize {
        var total: usize = 0;
        for (all_kinds) |kind| total += mapFor(self, kind).count();
        return total;
    }

    /// Reads and validates every enabled external-file node. Content that
    /// cannot be loaded or parsed is reported through the returned error in
    /// `strict` mode and skipped with a warning in `lenient` mode.
    pub fn load(self: *Contents, cfg: *const config_types.Config, mode: Mode) !void {
        const root = cfg.frpConfigRoot();
        if (build_options.frpc_mode and cfg.frpc_enabled) try self.loadNodes(.frpc, &cfg.frpc_nodes, root, mode);
        if (build_options.frps_mode and cfg.frps_enabled) try self.loadNodes(.frps, &cfg.frps_nodes, root, mode);
        if (build_options.rathole_client_mode) try self.loadNodes(.rathole_client, &cfg.rathole_client_nodes, root, mode);
        if (build_options.rathole_server_mode) try self.loadNodes(.rathole_server, &cfg.rathole_server_nodes, root, mode);
    }

    fn loadNodes(self: *Contents, comptime kind: Kind, nodes: anytype, root: []const u8, mode: Mode) !void {
        const map = mapFor(self, kind);
        var it = nodes.iterator();
        while (it.next()) |entry| {
            const name = entry.key_ptr.*;
            const node = entry.value_ptr.*;
            if (!node.enabled or node.source.mode != .external_file) continue;
            if (kind == .rathole_client or kind == .rathole_server) {
                if (!std.mem.endsWith(u8, node.source.path, ".toml")) {
                    if (mode == .strict) return error.InvalidArgument;
                    std.log.warn("External configuration {s} of node {s} is not TOML", .{ node.source.path, name });
                    continue;
                }
            }

            const content = config_file.read(self.allocator, root, node.source.path) catch |err| {
                if (mode == .strict) return err;
                std.log.warn("External configuration {s} of node {s} is unreadable: {any}", .{ node.source.path, name, err });
                continue;
            };
            errdefer self.allocator.free(content);

            validate(kind, self.allocator, content, sourceFormat(node)) catch |err| {
                if (mode == .strict) return err;
                std.log.warn("External configuration {s} of node {s} is invalid: {any}", .{ node.source.path, name, err });
                self.allocator.free(content);
                continue;
            };

            const key = try self.allocator.dupe(u8, name);
            errdefer self.allocator.free(key);
            try map.put(key, .{ .content = content, .digest = digestOf(content) });
        }
    }

    /// Adds every node whose validated content differs from what is applied.
    /// Keys are borrowed from this instance and stay valid until `deinit`.
    pub fn collectChanged(
        self: *const Contents,
        applied: *const Digests,
        kind: Kind,
        names: *std.StringHashMap(void),
    ) !void {
        const map = mapFor(self, kind);
        var it = map.iterator();
        while (it.next()) |entry| {
            if (applied.get(kind, entry.key_ptr.*)) |previous| {
                if (std.mem.eql(u8, &previous, &entry.value_ptr.digest)) continue;
            }
            try names.put(entry.key_ptr.*, {});
        }
    }
};

/// Digests of the external content the running runtime was built from.
pub const Digests = struct {
    allocator: std.mem.Allocator,
    frpc: std.StringHashMap(Digest),
    frps: std.StringHashMap(Digest),
    rathole_client: std.StringHashMap(Digest),
    rathole_server: std.StringHashMap(Digest),

    pub fn init(allocator: std.mem.Allocator) Digests {
        return .{
            .allocator = allocator,
            .frpc = std.StringHashMap(Digest).init(allocator),
            .frps = std.StringHashMap(Digest).init(allocator),
            .rathole_client = std.StringHashMap(Digest).init(allocator),
            .rathole_server = std.StringHashMap(Digest).init(allocator),
        };
    }

    pub fn deinit(self: *Digests) void {
        self.clear();
        self.frpc.deinit();
        self.frps.deinit();
        self.rathole_client.deinit();
        self.rathole_server.deinit();
        self.* = undefined;
    }

    pub fn clear(self: *Digests) void {
        for (all_kinds) |kind| {
            const map = mapFor(self, kind);
            var it = map.iterator();
            while (it.next()) |entry| self.allocator.free(entry.key_ptr.*);
            map.clearRetainingCapacity();
        }
    }

    pub fn get(self: *const Digests, kind: Kind, name: []const u8) ?Digest {
        return mapFor(self, kind).get(name);
    }

    pub fn replaceFrom(self: *Digests, contents: *const Contents) !void {
        self.clear();
        for (all_kinds) |kind| {
            const source = mapFor(contents, kind);
            const target = mapFor(self, kind);
            var it = source.iterator();
            while (it.next()) |entry| {
                const key = try self.allocator.dupe(u8, entry.key_ptr.*);
                errdefer self.allocator.free(key);
                try target.put(key, entry.value_ptr.digest);
            }
        }
    }
};
