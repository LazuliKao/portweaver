//! Native rules are installed in fw4's own hooks. Copy the installed fw4
//! dispatch predicates as nft JSON: device sets, address masks, address family
//! and negations retain their kernel semantics without parsing nft source.
const std = @import("std");
const types = @import("../config/types.zig");
const A = std.mem.Allocator;
pub const V = std.json.Value;
const S = []const u8;
const Expr = std.array_list.Managed(V);
const owner = "portweaver:v1:";
const hooks = [_]S{ "input", "forward", "dstnat", "srcnat" };

pub const snapshot_command = "list table inet fw4";

pub fn field(v: V, key: S) V {
    return if (v == .object) v.object.get(key) orelse .null else .null;
}
fn eq(v: V, s: S) bool {
    return v == .string and std.mem.eql(u8, v.string, s);
}
fn node(a: A, x: anytype) !V {
    if (@TypeOf(x) == V) return x;
    return switch (@typeInfo(@TypeOf(x))) {
        .pointer => .{ .string = x },
        .int, .comptime_int => .{ .integer = @intCast(x) },
        .null => .null,
        .@"struct" => blk: {
            var obj: V = .{ .object = .empty };
            inline for (@typeInfo(@TypeOf(x)).@"struct".field_names) |name| try obj.object.put(a, name, try node(a, @field(x, name)));
            break :blk obj;
        },
        else => @compileError("unexpected nft JSON value"),
    };
}

fn port(a: A, s: S) !V {
    for (s) |c| if (!std.ascii.isDigit(c) and c != '-') return error.InvalidPort;
    try types.validatePortString(s);
    var it = std.mem.splitScalar(u8, s, '-');
    const lo = try std.fmt.parseInt(u16, it.next().?, 10);
    const hi = it.next() orelse return node(a, lo);
    var bounds = Expr.init(a);
    try bounds.append(try node(a, lo));
    try bounds.append(try node(a, try std.fmt.parseInt(u16, hi, 10)));
    return node(a, .{ .range = V{ .array = bounds } });
}

fn match(a: A, left: anytype, right: anytype) !V {
    return node(a, .{ .match = .{ .left = left, .op = "==", .right = right } });
}

const Policy = struct {
    // All intermediate JSON, including borrowed snapshot strings, has one arena lifetime.
    a: A,
    objects: []const V,
    allows: Expr,
    fallback: Expr,

    fn familyCompatible(predicates: []const V, ipv4: bool) bool {
        for (predicates) |e| {
            const m = field(e, "match");
            const left = field(m, "left");
            const protocol = field(field(left, "payload"), "protocol");
            if (eq(protocol, if (ipv4) "ip6" else "ip")) return false;
            if (eq(field(field(left, "meta"), "key"), "nfproto") and eq(field(m, "op"), "==") and eq(field(m, "right"), if (ipv4) "ipv6" else "ipv4")) return false;
        }
        return true;
    }

    fn zones(self: *Policy, chain: S, names: []const S) ![]const []const V {
        var result: std.ArrayList([]const V) = .empty;
        for (names) |name| {
            const target = try std.fmt.allocPrint(self.a, "{s}_{s}", .{ chain, name });
            var known = false;
            for (self.objects) |o| {
                const c = field(o, "chain");
                if (eq(field(c, "name"), target)) known = true;
                const r = field(o, "rule");
                if (!eq(field(r, "chain"), chain)) continue;
                const comment = field(r, "comment");
                if (comment != .string or !std.mem.startsWith(u8, comment.string, "!fw4: Handle ")) continue;
                const expr = field(r, "expr");
                if (expr != .array or expr.array.items.len == 0) continue;
                const items = expr.array.items;
                if (!eq(field(field(items[items.len - 1], "jump"), "target"), target)) continue;
                const predicates = items[0 .. items.len - 1];
                // Never transplant a statement with a side effect. A new fw4
                // expression shape must fail closed rather than omit a restriction.
                for (predicates) |e| if (field(e, "match") == .null) return error.UnsupportedZonePredicate;
                try result.append(self.a, predicates);
                known = true;
            }
            if (!known) return error.ZoneNotDispatched;
        }
        return result.items;
    }

    fn rule(self: *Policy, list: *Expr, chain: S, predicates: []const V, verdict: V, comment: S, stats: bool) !void {
        const a = self.a;
        var e = Expr.init(a);
        try e.appendSlice(predicates);
        if (stats) try e.append(try node(a, .{ .counter = null }));
        try e.append(verdict);
        try list.append(try node(a, .{ .insert = .{ .rule = .{ .family = "inet", .table = "fw4", .chain = chain, .expr = V{ .array = e }, .comment = comment } } }));
    }

    fn mapping(self: *Policy, p: types.Project, listen: S, dest: S, proto: S) !void {
        const a = self.a;
        const listen_port = try port(a, listen);
        const accept = try node(a, .{ .accept = null });
        const drop = try node(a, .{ .drop = null });
        const dport = .{ .payload = .{ .protocol = proto, .field = "dport" } };
        var e = Expr.init(a);
        if (p.family != .any) try e.append(try match(a, .{ .meta = .{ .key = "nfproto" } }, @tagName(p.family)));
        try e.append(try match(a, dport, listen_port));
        // A stable section identifier separates counters for projects sharing ports.
        const key = std.hash.Wyhash.hash(0, p.section_name);
        const prefix = try std.fmt.allocPrint(a, owner ++ "{x}:{s}:{s}:", .{ key, listen, proto });
        if (p.open_firewall_port) try self.rule(&self.fallback, "input", e.items, accept, try std.mem.concat(a, u8, &.{ prefix, "input" }), p.enable_firewall_stats);
        if (!p.add_firewall_forward) return;
        const addr = p.target_address;
        for (addr) |c| if (!std.ascii.isHex(c) and c != ':' and c != '.') return error.InvalidDestination;
        const ip = std.Io.net.IpAddress.parse(addr, 0) catch return error.InvalidDestination;
        const ipv4 = ip == .ip4;
        if ((p.family == .ipv4 and !ipv4) or (p.family == .ipv6 and ipv4)) return error.DestinationFamilyMismatch;
        const family: S = if (ipv4) "ip" else "ip6";
        const dest_port = try port(a, dest);
        const ingress = try self.zones("input", if (p.src_zones.len != 0) p.src_zones else &.{"wan"});
        const egress = try self.zones("output", if (p.dest_zones.len != 0) p.dest_zones else &.{"lan"});
        const dnat = try node(a, .{ .dnat = .{ .family = family, .addr = addr, .port = dest_port } });
        try e.append(try match(a, .{ .meta = .{ .key = "nfproto" } }, @as(S, if (ipv4) "ipv4" else "ipv6")));
        for (ingress) |src| {
            if (!familyCompatible(src, ipv4)) continue;
            const n = e.items.len;
            try e.appendSlice(src);
            try self.rule(&self.allows, "dstnat", e.items, dnat, try std.mem.concat(a, u8, &.{ prefix, "dstnat" }), p.enable_firewall_stats);
            e.shrinkRetainingCapacity(n);
            var translated = Expr.init(a);
            try translated.appendSlice(src);
            try translated.append(try node(a, .{ .match = .{ .left = .{ .ct = .{ .key = "status" } }, .op = "in", .right = "dnat" } }));
            try translated.append(try match(a, .{ .ct = .{ .key = "direction" } }, "original"));
            try translated.append(try match(a, .{ .ct = .{ .key = "proto-dst", .dir = "original" } }, listen_port));
            try translated.append(try match(a, .{ .payload = .{ .protocol = family, .field = "daddr" } }, addr));
            try translated.append(try match(a, dport, dest_port));
            // All allowed egress alternatives precede every fallback drop. A
            // generic fw4 `ct status dnat accept` must not bypass dest_zones.
            try self.rule(&self.fallback, "forward", translated.items, drop, owner ++ "zone-guard", false);
            // An unexpectedly local route never traverses a destination zone.
            try self.rule(&self.allows, "input", translated.items, drop, owner ++ "local-guard", false);
            for (egress) |dst| {
                if (!familyCompatible(dst, ipv4)) continue;
                const count = translated.items.len;
                try translated.appendSlice(dst);
                try self.rule(&self.allows, "forward", translated.items, accept, owner ++ "forward", false);
                if (p.preserve_source_ip) try self.rule(&self.allows, "srcnat", translated.items, accept, try std.mem.concat(a, u8, &.{ prefix, "srcnat" }), p.enable_firewall_stats);
                translated.shrinkRetainingCapacity(count);
            }
        }
    }
};

/// Build a single nft JSON transaction. `a` must be a scratch arena; the result
/// and intermediate structures are owned by it. No kernel changes during rendering.
pub fn render(a: A, snapshot: S, projects: []const types.Project) ![:0]const u8 {
    return renderHandoff(a, snapshot, projects, &.{});
}

pub fn renderHandoff(a: A, snapshot: S, projects: []const types.Project, uci_names: []const S) ![:0]const u8 {
    const root = try std.json.parseFromSliceLeaky(V, a, snapshot, .{});
    const objects = field(root, "nftables");
    if (objects != .array) return error.InvalidRuleset;
    var p = Policy{ .a = a, .objects = objects.array.items, .allows = Expr.init(a), .fallback = Expr.init(a) };
    var commands = Expr.init(a);
    // Idempotently retire the legacy base chains in this same transaction.
    const legacy = .{ .table = .{ .family = "inet", .name = "portweaver" } };
    try commands.append(try node(a, .{ .add = legacy }));
    try commands.append(try node(a, .{ .delete = legacy }));
    for (p.objects) |o| {
        const r = field(o, "rule");
        const comment = field(r, "comment");
        if (comment != .string) continue;
        const chain = field(r, "chain");
        if (chain != .string) continue;
        var owned = false;
        if (std.mem.startsWith(u8, comment.string, owner)) {
            for (hooks) |hook| if (eq(chain, hook)) {
                owned = true;
                break;
            };
        } else for (uci_names) |name| {
            if (!std.mem.startsWith(u8, comment.string, name)) continue;
            const suffix = comment.string[name.len..];
            if (suffix.len == 0 or std.mem.eql(u8, suffix, " (reflection)")) {
                owned = true;
                break;
            }
        }
        if (!owned) continue;
        const handle = field(r, "handle");
        if (handle != .integer) return error.MissingRuleHandle;
        try commands.append(try node(a, .{ .delete = .{ .rule = .{ .family = "inet", .table = "fw4", .chain = chain, .handle = handle } } }));
    }
    for (projects) |project| {
        if (!project.enabled or (!project.open_firewall_port and !project.add_firewall_forward)) continue;
        const mappings: []const types.PortMapping = if (project.port_mappings.len != 0) project.port_mappings else &.{.{ .protocol = project.protocol, .listen_port = try std.fmt.allocPrint(a, "{d}", .{project.listen_port}), .target_port = try std.fmt.allocPrint(a, "{d}", .{project.target_port}) }};
        for (mappings) |m| {
            if (m.protocol != .udp) try p.mapping(project, m.listen_port, m.target_port, "tcp");
            if (m.protocol != .tcp) try p.mapping(project, m.listen_port, m.target_port, "udp");
        }
    }
    // `insert` prepends; reverse to retain configured first-match ordering.
    for ([_]Expr{ p.fallback, p.allows }) |list| {
        var i = list.items.len;
        while (i > 0) {
            i -= 1;
            try commands.append(list.items[i]);
        }
    }
    const text = try std.json.Stringify.valueAlloc(a, .{ .nftables = V{ .array = commands } }, .{});
    return a.dupeSentinel(u8, text, 0);
}

pub const Counters = struct { bytes_in: u64 = 0, bytes_out: u64 = 0 };

/// Read only this project's anonymous counters. Shared fw4 counters and other
/// projects' measurements are never reset by a status request.
pub fn counters(root: V, section: S, listen: S, proto: S) Counters {
    var buf: [96]u8 = undefined;
    const prefix = std.fmt.bufPrint(&buf, owner ++ "{x}:{s}:{s}:", .{ std.hash.Wyhash.hash(0, section), listen, proto }) catch return .{};
    var result = Counters{};
    const objects = field(root, "nftables");
    if (objects != .array) return result;
    for (objects.array.items) |o| {
        const r = field(o, "rule");
        const comment = field(r, "comment");
        if (comment != .string or !std.mem.startsWith(u8, comment.string, prefix)) continue;
        const expr = field(r, "expr");
        if (expr != .array) continue;
        for (expr.array.items) |e| {
            const bytes = field(field(e, "counter"), "bytes");
            if (bytes != .integer or bytes.integer < 0) continue;
            const suffix = comment.string[prefix.len..];
            if (std.mem.eql(u8, suffix, "dstnat")) result.bytes_in +|= @intCast(bytes.integer);
            if (std.mem.eql(u8, suffix, "srcnat")) result.bytes_out +|= @intCast(bytes.integer);
        }
    }
    return result;
}

test "fw4 policy retains zone predicates and rejects incomplete snapshots" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const fixture =
        \\{"nftables":[{"rule":{"chain":"input","comment":"!fw4: Handle wan IPv4 input traffic","expr":[{"match":{"left":{"meta":{"key":"iifname"}},"op":"==","right":"pppoe-wan"}},{"jump":{"target":"input_wan"}}]}},{"rule":{"chain":"output","comment":"!fw4: Handle lan IPv4 output traffic","expr":[{"match":{"left":{"meta":{"key":"oifname"}},"op":"==","right":"br-lan"}},{"match":{"left":{"payload":{"protocol":"ip","field":"daddr"}},"op":"==","right":{"prefix":{"addr":"10.0.0.0","len":24}}}},{"jump":{"target":"output_lan"}}]}}]}
    ;
    const project = types.Project{ .listen_port = 4200, .target_port = 80, .target_address = "10.0.0.2", .family = .ipv4, .preserve_source_ip = true };
    const result = try render(a, fixture, &.{project});
    for ([_]S{ "pppoe-wan", "br-lan", "10.0.0.0", "proto-dst", "zone-guard", "srcnat", "4200" }) |s| try std.testing.expect(std.mem.indexOf(u8, result, s) != null);
    try std.testing.expectError(error.ZoneNotDispatched, render(a, "{\"nftables\":[]}", &.{project}));
}

test "fw4 treats labels and zone names as data and validates typed fields" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const snapshot = "{\"nftables\":[]}";
    const label = "引号\"\\;\n两行";
    var project = types.Project{ .section_name = label, .remark = label, .open_firewall_port = true, .add_firewall_forward = false, .listen_port = 1234, .target_address = "127.0.0.1", .target_port = 80 };
    const batch = try render(a, snapshot, &.{project});
    const parsed = try std.json.parseFromSliceLeaky(V, a, batch, .{});
    try std.testing.expect(field(parsed, "nftables") == .array);
    try std.testing.expect(std.mem.indexOf(u8, batch, "引号") == null);
    project.add_firewall_forward = true;
    project.target_address = "bad address";
    try std.testing.expectError(error.InvalidDestination, render(a, snapshot, &.{project}));
    project.target_address = "2001:db8::2";
    project.family = .ipv4;
    try std.testing.expectError(error.DestinationFamilyMismatch, render(a, snapshot, &.{project}));
    project.family = .ipv6;
    project.target_port = 80;
    project.dest_zones = &.{label};
    try std.testing.expectError(error.ZoneNotDispatched, render(a, snapshot, &.{project}));
    try std.testing.expectError(error.InvalidPort, port(a, "80;"));
}
