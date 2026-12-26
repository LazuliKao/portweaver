const std = @import("std");
const types = @import("types.zig");
const helper = @import("helper.zig");
const file_log = @import("../file_log.zig");
const compat = @import("../compat.zig");
const build_options = @import("build_options");

// Rathole records contain only scalars and owned strings. Keep the returned
// records independent of the JSON parser's arena and input buffer.
fn parseRatholeRecord(comptime T: type, allocator: std.mem.Allocator, value: std.json.Value) !T {
    const parsed = try std.json.parseFromValue(T, allocator, value, .{});
    defer parsed.deinit();
    var result = parsed.value;
    const info = @typeInfo(T).@"struct";
    inline for (info.field_names, info.field_types) |name, FieldType| {
        if (FieldType == []const u8) @field(result, name) = "";
    }
    if (comptime @hasField(T, "source")) @field(result, "source") = .{};
    errdefer result.deinit(allocator);
    inline for (info.field_names, info.field_types) |name, FieldType| {
        if (FieldType == []const u8) @field(result, name) = try types.dupeIfNonEmpty(allocator, @field(parsed.value, name));
    }
    if (comptime @hasField(T, "source")) {
        @field(result, "source").path = try types.dupeIfNonEmpty(allocator, @field(parsed.value, "source").path);
        @field(result, "source").content = try types.dupeIfNonEmpty(allocator, @field(parsed.value, "source").content);
    }
    return result;
}

fn parseRatholeNodes(comptime T: type, allocator: std.mem.Allocator, root: std.json.Value, key: []const u8) !std.StringHashMap(T) {
    var result = std.StringHashMap(T).init(allocator);
    errdefer {
        var it = result.iterator();
        while (it.next()) |entry| {
            allocator.free(entry.key_ptr.*);
            entry.value_ptr.deinit(allocator);
        }
        result.deinit();
    }
    if (root != .object) return result;
    const value = root.object.get(key) orelse return result;
    if (value != .object) return types.ConfigError.InvalidValue;
    var it = value.object.iterator();
    while (it.next()) |entry| {
        const name = try allocator.dupe(u8, entry.key_ptr.*);
        errdefer allocator.free(name);
        var node = try parseRatholeRecord(T, allocator, entry.value_ptr.*);
        errdefer node.deinit(allocator);
        try result.put(name, node);
    }
    return result;
}

fn parseRatholeServices(comptime T: type, allocator: std.mem.Allocator, root: std.json.Value, key: []const u8) ![]T {
    var result: std.ArrayList(T) = .empty;
    errdefer {
        for (result.items) |*service| service.deinit(allocator);
        result.deinit(allocator);
    }
    if (root == .object) {
        if (root.object.get(key)) |value| {
            if (value != .array) return types.ConfigError.InvalidValue;
            for (value.array.items) |item| {
                var service = try parseRatholeRecord(T, allocator, item);
                errdefer service.deinit(allocator);
                try result.append(allocator, service);
            }
        }
    }
    return result.toOwnedSlice(allocator);
}

// ── JSON value helpers ──────────────────────────────────────────────────

fn jsonValueTypeName(v: std.json.Value) []const u8 {
    return switch (v) {
        .null => "null",
        .bool => "boolean",
        .integer => "integer",
        .float => "float",
        .string => "string",
        .array => "array",
        .object => "object",
        .number_string => "number_string",
    };
}

// ── Parsing helpers (operate on arena allocator) ────────────────────────

fn parseJsonBool(v: std.json.Value, field: []const u8, ec: *types.ErrorCollector) ?bool {
    return switch (v) {
        .bool => |b| b,
        .integer => |i| i != 0,
        .string => |s| types.parseBool(s) catch {
            ec.addFmt(field, .enum_value_invalid, "true/false/1/0/yes/no", "{s}", .{s}, "invalid boolean string");
            return null;
        },
        else => {
            ec.add(field, .wrong_type, "boolean, integer, or string", jsonValueTypeName(v), "cannot convert to boolean");
            return null;
        },
    };
}

fn parseJsonPort(v: std.json.Value, field: []const u8, ec: *types.ErrorCollector) ?u16 {
    return switch (v) {
        .integer => |i| {
            if (i <= 0 or i > 65535) {
                ec.addFmt(field, .out_of_range, "1-65535", "{d}", .{i}, "port out of range");
                return null;
            }
            return @intCast(i);
        },
        .string => |s| types.parsePort(s) catch {
            ec.addFmt(field, .invalid_format, "integer 1-65535", "{s}", .{s}, "invalid port value");
            return null;
        },
        else => {
            ec.add(field, .wrong_type, "integer or string", jsonValueTypeName(v), "cannot parse as port");
            return null;
        },
    };
}

fn parseJsonString(v: std.json.Value, field: []const u8, ec: *types.ErrorCollector) ?[]const u8 {
    return switch (v) {
        .string => |s| s,
        else => {
            ec.add(field, .wrong_type, "string", jsonValueTypeName(v), "expected a string value");
            return null;
        },
    };
}

/// Parse a port string that may be an integer JSON value or a string (possibly a range).
/// Returns an arena-duped string (needed because integer -> string conversion allocates).
fn parseJsonPortString(v: std.json.Value, arena: std.mem.Allocator, field: []const u8, ec: *types.ErrorCollector) ?[]const u8 {
    switch (v) {
        .integer => |i| {
            if (i <= 0 or i > 65535) {
                ec.addFmt(field, .out_of_range, "1-65535", "{d}", .{i}, "port out of range");
                return null;
            }
            const result = std.fmt.allocPrint(arena, "{d}", .{i}) catch return null;
            types.validatePortString(result) catch {
                ec.addFmt(field, .invalid_format, "port or port-range", "{s}", .{result}, "invalid port string");
                return null;
            };
            return result;
        },
        .string => |str| {
            const trimmed = std.mem.trim(u8, str, " \t\r\n");
            types.validatePortString(trimmed) catch {
                ec.addFmt(field, .invalid_format, "port or port-range (e.g. 8080 or 8080-8090)", "{s}", .{trimmed}, "invalid port string");
                return null;
            };
            return arena.dupe(u8, trimmed) catch return null;
        },
        else => {
            ec.add(field, .wrong_type, "integer or string", jsonValueTypeName(v), "cannot parse as port string");
            return null;
        },
    }
}

fn parseJsonUnsigned(v: std.json.Value, field: []const u8, ec: *types.ErrorCollector) ?usize {
    return switch (v) {
        .integer => |i| std.math.cast(usize, i) orelse blk: {
            ec.addFmt(field, .out_of_range, "0..usize.max", "{d}", .{i}, "value out of range");
            break :blk null;
        },
        .string => |s| {
            const trimmed = std.mem.trim(u8, s, " \t\r\n");
            if (trimmed.len == 0) {
                ec.add(field, .empty_value, "unsigned integer", "", "value cannot be empty");
                return null;
            }
            return std.fmt.parseUnsigned(usize, trimmed, 10) catch blk: {
                ec.addFmt(field, .invalid_format, "unsigned integer", "{s}", .{trimmed}, "invalid unsigned integer string");
                break :blk null;
            };
        },
        else => {
            ec.add(field, .wrong_type, "integer or string", jsonValueTypeName(v), "cannot parse as unsigned integer");
            return null;
        },
    };
}

fn appendZoneString(list: *std.ArrayList([]const u8), arena: std.mem.Allocator, s: []const u8) !void {
    const trimmed = std.mem.trim(u8, s, " \t\r\n");
    if (trimmed.len == 0) return;
    try list.append(arena, try arena.dupe(u8, trimmed));
}

fn parseJsonZones(
    arena: std.mem.Allocator,
    v: std.json.Value,
    out: *std.ArrayList([]const u8),
    field: []const u8,
    ec: *types.ErrorCollector,
) void {
    switch (v) {
        .string => |s| appendZoneString(out, arena, s) catch {},
        .array => |a| {
            for (a.items, 0..) |item, i| {
                const f = ec.fieldPath("{s}[{d}]", .{ field, i });
                const s = parseJsonString(item, f, ec) orelse continue;
                appendZoneString(out, arena, s) catch {};
            }
        },
        else => ec.add(field, .wrong_type, "string or array of strings", jsonValueTypeName(v), "invalid zones value"),
    }
}

fn parseJsonFrpcForwards(
    arena: std.mem.Allocator,
    v: std.json.Value,
    field: []const u8,
    ec: *types.ErrorCollector,
) ?[]types.FrpcForward {
    var list: std.ArrayList(types.FrpcForward) = .empty;

    switch (v) {
        .string => |s| {
            const fwd = helper.parseFrpcForwardString(arena, s) catch {
                ec.addFmt(field, .invalid_format, "node:port", "{s}", .{s}, "invalid FRPC forward string");
                return null;
            };
            list.append(arena, fwd) catch return null;
        },
        .array => |a| {
            for (a.items, 0..) |item, i| {
                const f = ec.fieldPath("{s}[{d}]", .{ field, i });
                const fwd: types.FrpcForward = switch (item) {
                    .string => |s| helper.parseFrpcForwardString(arena, s) catch {
                        ec.addFmt(f, .invalid_format, "node:port", "{s}", .{s}, "invalid FRPC forward string");
                        continue;
                    },
                    .object => |obj| blk: {
                        const node_name_v = obj.get("node_name") orelse {
                            ec.add(ec.fieldPath("{s}.node_name", .{f}), .missing_field, "", "", "required field missing");
                            continue;
                        };
                        const remote_port_v = obj.get("remote_port") orelse {
                            ec.add(ec.fieldPath("{s}.remote_port", .{f}), .missing_field, "", "", "required field missing");
                            continue;
                        };
                        const node_name_str = parseJsonString(node_name_v, ec.fieldPath("{s}.node_name", .{f}), ec) orelse continue;
                        const remote_port = parseJsonPort(remote_port_v, ec.fieldPath("{s}.remote_port", .{f}), ec) orelse continue;
                        break :blk .{
                            .node_name = arena.dupe(u8, std.mem.trim(u8, node_name_str, " \t\r\n")) catch continue,
                            .remote_port = remote_port,
                        };
                    },
                    else => {
                        ec.add(f, .wrong_type, "string or object", jsonValueTypeName(item), "invalid FRPC forward entry");
                        continue;
                    },
                };
                list.append(arena, fwd) catch {};
            }
        },
        else => {
            ec.add(field, .wrong_type, "string or array", jsonValueTypeName(v), "invalid FRPC forwards value");
            return null;
        },
    }

    return list.toOwnedSlice(arena) catch null;
}

// ── Helper: dupe non-empty trimmed string into arena ────────────────────

fn dupeTrimmed(arena: std.mem.Allocator, s: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, s, " \t\r\n");
    if (trimmed.len == 0) return "";
    return arena.dupe(u8, trimmed) catch "";
}

// ── Main loader ─────────────────────────────────────────────────────────

/// Load and parse a JSON configuration file.
///
/// All returned data is owned by the caller's `allocator`.
/// On validation errors the function returns `ConfigError.ValidationFailed`
/// and logs the error report via `std.log.err`.
/// Use `loadFromJsonFileWithErrors` to programmatically access the errors.
pub fn loadFromJsonFile(allocator: std.mem.Allocator, path: []const u8) !types.Config {
    var ec = types.ErrorCollector.init(allocator);
    defer ec.deinit();
    return loadFromJsonFileWithErrors(allocator, path, &ec) catch |err| {
        if (err == types.ConfigError.ValidationFailed) {
            if (ec.formatReport(allocator)) |report| {
                defer allocator.free(report);
                std.log.err("{s}", .{report});
            } else |_| {}
        }
        return err;
    };
}

/// Same as `loadFromJsonFile` but populates `ec` with detailed validation
/// errors.  The caller keeps ownership of `ec` and must call `ec.deinit()`.
pub fn loadFromJsonFileWithErrors(allocator: std.mem.Allocator, path: []const u8, ec: *types.ErrorCollector) !types.Config {
    // All intermediate + final config data is allocated through an arena.
    // Config.deinit (unchanged) still frees everything because the arena's
    // child allocator forwards to the parent allocator.
    // We use the caller's allocator directly so that Config.deinit works.
    const a = allocator;
    var log_config = try file_log.defaultLogConfig(a);
    errdefer log_config.deinit(a);
    var app_forward_loop_mode: types.LoopMode = .per_project;
    var use_nftables: bool = false;
    var watch: bool = false;
    var ddns_enabled = true;
    var frpc_enabled = true;
    var frps_enabled = true;

    std.Io.Dir.cwd().access(compat.io(), path, .{}) catch |err| {
        std.log.debug("File not found: {s}", .{path});
        return err;
    };
    const file = std.Io.Dir.cwd().openFile(compat.io(), path, .{}) catch return types.ConfigError.JsonParseError;
    defer file.close(compat.io());
    var read_buffer: [4096]u8 = undefined;
    var reader = file.reader(compat.io(), &read_buffer);
    const json_text = reader.interface.allocRemaining(a, .limited(1 << 20)) catch return types.ConfigError.JsonParseError;
    defer a.free(json_text);

    const parsed = std.json.parseFromSlice(std.json.Value, a, json_text, .{}) catch return types.ConfigError.JsonParseError;
    defer parsed.deinit();

    // ── Projects ────────────────────────────────────────────────────────
    const root = parsed.value;

    if (root == .object) {
        const obj = root.object;

        if (obj.get("log_enabled")) |v| {
            if (parseJsonBool(v, ec.fieldPath("log_enabled", .{}), ec)) |b| log_config.enabled = b;
        }
        if (obj.get("log_file")) |v| {
            if (parseJsonString(v, ec.fieldPath("log_file", .{}), ec)) |s| {
                const new_path = try types.dupeIfNonEmpty(a, s);
                if (new_path.len != 0) {
                    a.free(log_config.file_path);
                    log_config.file_path = new_path;
                }
            }
        }
        if (obj.get("max_log_size")) |v| {
            if (parseJsonUnsigned(v, ec.fieldPath("max_log_size", .{}), ec)) |size| {
                log_config.max_size = size * 1024;
            }
        }
        if (obj.get("max_log_files")) |v| {
            if (parseJsonUnsigned(v, ec.fieldPath("max_log_files", .{}), ec)) |files| {
                log_config.max_files = files;
            }
        }
        if (obj.get("flush_interval_ms")) |v| {
            if (parseJsonUnsigned(v, ec.fieldPath("flush_interval_ms", .{}), ec)) |interval| {
                log_config.flush_interval_ms = @intCast(interval);
            }
        }
        if (obj.get("format")) |v| {
            if (parseJsonString(v, ec.fieldPath("format", .{}), ec)) |s| {
                log_config.format = file_log.LogFormat.fromString(s) orelse blk: {
                    ec.addFmt(ec.fieldPath("format", .{}), .enum_value_invalid, "plain/json", "{s}", .{s}, "invalid log format");
                    break :blk .plain;
                };
            }
        }
        if (obj.get("app_forward_loop_mode")) |v| {
            if (parseJsonString(v, ec.fieldPath("app_forward_loop_mode", .{}), ec)) |s| {
                app_forward_loop_mode = types.parseLoopMode(s) catch blk: {
                    ec.addFmt(ec.fieldPath("app_forward_loop_mode", .{}), .enum_value_invalid, "per_listener/per_project/global", "{s}", .{s}, "invalid app forward loop mode");
                    break :blk .per_project;
                };
            }
        }
        if (obj.get("use_nftables")) |v| {
            if (parseJsonBool(v, ec.fieldPath("use_nftables", .{}), ec)) |b| {
                use_nftables = b;
            }
        }
        if (obj.get("watch")) |v| {
            if (parseJsonBool(v, ec.fieldPath("watch", .{}), ec)) |b| {
                watch = b;
            }
        }
        if (obj.get("ddns_enabled")) |v| {
            if (parseJsonBool(v, ec.fieldPath("ddns_enabled", .{}), ec)) |b| ddns_enabled = b;
        }
        if (obj.get("frpc_enabled")) |v| {
            if (parseJsonBool(v, ec.fieldPath("frpc_enabled", .{}), ec)) |b| frpc_enabled = b;
        }
        if (obj.get("frps_enabled")) |v| {
            if (parseJsonBool(v, ec.fieldPath("frps_enabled", .{}), ec)) |b| frps_enabled = b;
        }
    }

    const projects_value: std.json.Value = switch (root) {
        .array => root,
        .object => |o| o.get("projects") orelse {
            ec.add("(root)", .missing_field, "", "", "'projects' key is required in root object");
            return types.ConfigError.ValidationFailed;
        },
        else => {
            ec.add("(root)", .wrong_type, "array or object", jsonValueTypeName(root), "root must be an array of projects or an object with a 'projects' key");
            return types.ConfigError.ValidationFailed;
        },
    };

    if (projects_value != .array) {
        ec.add("projects", .wrong_type, "array", jsonValueTypeName(projects_value), "'projects' must be an array");
        return types.ConfigError.ValidationFailed;
    }

    var list: std.ArrayList(types.Project) = .empty;
    errdefer {
        for (list.items) |*p| p.deinit(a);
        list.deinit(a);
    }

    for (projects_value.array.items, 0..) |item, idx| {
        const prefix = ec.fieldPath("projects[{d}]", .{idx});
        if (item != .object) {
            ec.add(prefix, .wrong_type, "object", jsonValueTypeName(item), "project entry must be an object");
            continue;
        }
        const obj = item.object;

        var project = types.Project{
            .listen_port = 0,
            .target_address = "",
            .target_port = 0,
        };
        var project_has_allocs = false;

        var have_listen_port = false;
        var have_target_address = false;
        var have_target_port = false;

        var src_zones_list: std.ArrayList([]const u8) = .empty;
        defer src_zones_list.deinit(a);
        errdefer for (src_zones_list.items) |z| a.free(z);

        var dest_zones_list: std.ArrayList([]const u8) = .empty;
        defer dest_zones_list.deinit(a);
        errdefer for (dest_zones_list.items) |z| a.free(z);

        var detect_protocols_list: std.ArrayList([]const u8) = .empty;
        defer detect_protocols_list.deinit(a);
        errdefer for (detect_protocols_list.items) |p| a.free(p);

        var allowed_protocols_list: std.ArrayList([]const u8) = .empty;
        defer allowed_protocols_list.deinit(a);
        errdefer for (allowed_protocols_list.items) |p| a.free(p);

        var tls_allowed_snis_list: std.ArrayList([]const u8) = .empty;
        defer tls_allowed_snis_list.deinit(a);
        errdefer for (tls_allowed_snis_list.items) |s| a.free(s);

        var port_mappings_list: std.ArrayList(types.PortMapping) = .empty;
        defer port_mappings_list.deinit(a);
        errdefer for (port_mappings_list.items) |*pm| pm.deinit(a);

        if (obj.get("enabled")) |v| {
            if (parseJsonBool(v, ec.fieldPath("{s}.enabled", .{prefix}), ec)) |b| project.enabled = b;
        }

        if (obj.get("remark")) |v| {
            if (parseJsonString(v, ec.fieldPath("{s}.remark", .{prefix}), ec)) |s| {
                project.remark = types.dupeIfNonEmpty(a, s) catch "";
                if (project.remark.len > 0) project_has_allocs = true;
            }
        }

        if (obj.get("section_name")) |v| {
            if (parseJsonString(v, ec.fieldPath("{s}.section_name", .{prefix}), ec)) |s| {
                project.section_name = try types.dupeIfNonEmpty(a, s);
                if (project.section_name.len > 0) project_has_allocs = true;
            }
        }

        if (obj.get("src_zone")) |v| {
            parseJsonZones(a, v, &src_zones_list, ec.fieldPath("{s}.src_zone", .{prefix}), ec);
        }

        if (obj.get("dest_zone")) |v| {
            parseJsonZones(a, v, &dest_zones_list, ec.fieldPath("{s}.dest_zone", .{prefix}), ec);
        }

        if (obj.get("family")) |v| {
            if (parseJsonString(v, ec.fieldPath("{s}.family", .{prefix}), ec)) |s| {
                project.family = types.parseFamily(s) catch blk: {
                    ec.addFmt(ec.fieldPath("{s}.family", .{prefix}), .enum_value_invalid, "any/ipv4/ipv6", "{s}", .{s}, "invalid address family");
                    break :blk .any;
                };
            }
        }

        if (obj.get("protocol")) |v| {
            if (parseJsonString(v, ec.fieldPath("{s}.protocol", .{prefix}), ec)) |s| {
                project.protocol = types.parseProtocol(s) catch blk: {
                    ec.addFmt(ec.fieldPath("{s}.protocol", .{prefix}), .enum_value_invalid, "tcp/udp/both", "{s}", .{s}, "invalid protocol value");
                    break :blk .both;
                };
            }
        }

        if (obj.get("listen_port")) |v| {
            if (parseJsonPort(v, ec.fieldPath("{s}.listen_port", .{prefix}), ec)) |p| {
                project.listen_port = p;
                have_listen_port = true;
            }
        }

        if (obj.get("reuseaddr")) |v| {
            if (parseJsonBool(v, ec.fieldPath("{s}.reuseaddr", .{prefix}), ec)) |b| project.reuseaddr = b;
        }

        if (obj.get("target_address")) |v| {
            if (parseJsonString(v, ec.fieldPath("{s}.target_address", .{prefix}), ec)) |s| {
                const trimmed = std.mem.trim(u8, s, " \t\r\n");
                if (trimmed.len == 0) {
                    ec.add(ec.fieldPath("{s}.target_address", .{prefix}), .empty_value, "non-empty string", "", "target address cannot be empty");
                } else {
                    project.target_address = a.dupe(u8, trimmed) catch "";
                    if (project.target_address.len > 0) {
                        have_target_address = true;
                        project_has_allocs = true;
                    }
                }
            }
        }

        if (obj.get("target_port")) |v| {
            if (parseJsonPort(v, ec.fieldPath("{s}.target_port", .{prefix}), ec)) |p| {
                project.target_port = p;
                have_target_port = true;
            }
        }

        if (obj.get("open_firewall_port")) |v| {
            if (parseJsonBool(v, ec.fieldPath("{s}.open_firewall_port", .{prefix}), ec)) |b| project.open_firewall_port = b;
        }

        if (obj.get("add_firewall_forward")) |v| {
            if (parseJsonBool(v, ec.fieldPath("{s}.add_firewall_forward", .{prefix}), ec)) |b| project.add_firewall_forward = b;
        }

        if (obj.get("preserve_source_ip")) |v| {
            if (parseJsonBool(v, ec.fieldPath("{s}.preserve_source_ip", .{prefix}), ec)) |b| project.preserve_source_ip = b;
        }

        if (obj.get("enable_app_forward")) |v| {
            if (parseJsonBool(v, ec.fieldPath("{s}.enable_app_forward", .{prefix}), ec)) |b| project.enable_app_forward = b;
        }

        if (obj.get("enable_app_stats")) |v| {
            if (parseJsonBool(v, ec.fieldPath("{s}.enable_app_stats", .{prefix}), ec)) |b| project.enable_app_stats = b;
        }

        if (obj.get("enable_firewall_stats")) |v| {
            if (parseJsonBool(v, ec.fieldPath("{s}.enable_firewall_stats", .{prefix}), ec)) |b| project.enable_firewall_stats = b;
        }

        if (obj.get("app_forward_loop_mode")) |v| {
            if (parseJsonString(v, ec.fieldPath("{s}.app_forward_loop_mode", .{prefix}), ec)) |s| {
                project.app_forward_loop_mode = types.parseLoopMode(s) catch blk: {
                    ec.addFmt(ec.fieldPath("{s}.app_forward_loop_mode", .{prefix}), .enum_value_invalid, "per_listener/per_project/global", "{s}", .{s}, "invalid app forward loop mode");
                    break :blk null;
                };
            }
        }

        if (obj.get("connect_timeout_ms")) |v| {
            if (parseJsonUnsigned(v, ec.fieldPath("{s}.connect_timeout_ms", .{prefix}), ec)) |value| {
                project.connect_timeout_ms = std.math.cast(u32, value) orelse blk: {
                    ec.add(ec.fieldPath("{s}.connect_timeout_ms", .{prefix}), .out_of_range, "0-u32.max", "", "connect timeout is out of range");
                    break :blk null;
                };
            }
        }

        if (obj.get("max_connections")) |v| {
            if (parseJsonUnsigned(v, ec.fieldPath("{s}.max_connections", .{prefix}), ec)) |value| {
                project.max_connections = std.math.cast(u32, value) orelse blk: {
                    ec.add(ec.fieldPath("{s}.max_connections", .{prefix}), .out_of_range, "0-u32.max", "", "maximum connections is out of range");
                    break :blk null;
                };
            }
        }

        if (obj.get("enable_wol")) |v| {
            if (parseJsonBool(v, ec.fieldPath("{s}.enable_wol", .{prefix}), ec)) |b| project.enable_wol = b;
        }

        if (obj.get("wol_trigger_mode")) |v| {
            if (parseJsonString(v, ec.fieldPath("{s}.wol_trigger_mode", .{prefix}), ec)) |s| {
                project.wol_trigger_mode = types.parseWolTriggerMode(s) catch blk: {
                    ec.addFmt(ec.fieldPath("{s}.wol_trigger_mode", .{prefix}), .enum_value_invalid, "on_connect/on_protocol", "{s}", .{s}, "invalid WoL trigger mode");
                    break :blk .on_protocol;
                };
            }
        }

        if (obj.get("detect_protocols")) |v| {
            parseJsonZones(a, v, &detect_protocols_list, ec.fieldPath("{s}.detect_protocols", .{prefix}), ec);
        }

        if (obj.get("wol_target")) |v| {
            if (parseJsonString(v, ec.fieldPath("{s}.wol_target", .{prefix}), ec)) |s| {
                project.wol_target = a.dupe(u8, s) catch "";
                if (project.wol_target.len > 0) project_has_allocs = true;
            }
        }

        if (obj.get("enable_protocol_filter")) |v| {
            if (parseJsonBool(v, ec.fieldPath("{s}.enable_protocol_filter", .{prefix}), ec)) |b| project.enable_protocol_filter = b;
        }

        if (obj.get("allowed_protocols")) |v| {
            parseJsonZones(a, v, &allowed_protocols_list, ec.fieldPath("{s}.allowed_protocols", .{prefix}), ec);
        }

        if (obj.get("tls_allowed_snis")) |v| {
            parseJsonZones(a, v, &tls_allowed_snis_list, ec.fieldPath("{s}.tls_allowed_snis", .{prefix}), ec);
        }

        // ── port_mappings ──
        if (obj.get("port_mappings")) |v| {
            if (v != .array) {
                ec.add(ec.fieldPath("{s}.port_mappings", .{prefix}), .wrong_type, "array", jsonValueTypeName(v), "port_mappings must be an array");
            } else {
                for (v.array.items, 0..) |mapping_item, mi| {
                    const mp = ec.fieldPath("{s}.port_mappings[{d}]", .{ prefix, mi });
                    if (mapping_item != .object) {
                        ec.add(mp, .wrong_type, "object", jsonValueTypeName(mapping_item), "port mapping entry must be an object");
                        continue;
                    }
                    const mapping_obj = mapping_item.object;

                    const m_listen = mapping_obj.get("listen_port") orelse {
                        ec.add(ec.fieldPath("{s}.listen_port", .{mp}), .missing_field, "", "", "required field missing");
                        continue;
                    };
                    const m_target = mapping_obj.get("target_port") orelse {
                        ec.add(ec.fieldPath("{s}.target_port", .{mp}), .missing_field, "", "", "required field missing");
                        continue;
                    };

                    const listen_str = parseJsonPortString(m_listen, a, ec.fieldPath("{s}.listen_port", .{mp}), ec) orelse continue;
                    const target_str = parseJsonPortString(m_target, a, ec.fieldPath("{s}.target_port", .{mp}), ec) orelse continue;

                    var pm = types.PortMapping{
                        .listen_port = listen_str,
                        .target_port = target_str,
                    };

                    if (mapping_obj.get("protocol")) |proto_v| {
                        if (parseJsonString(proto_v, ec.fieldPath("{s}.protocol", .{mp}), ec)) |s| {
                            pm.protocol = types.parseProtocol(s) catch blk: {
                                ec.addFmt(ec.fieldPath("{s}.protocol", .{mp}), .enum_value_invalid, "tcp/udp/both", "{s}", .{s}, "invalid protocol");
                                break :blk .tcp;
                            };
                        }
                    }

                    if (mapping_obj.get("frpc")) |frpc_v| {
                        if (parseJsonFrpcForwards(a, frpc_v, ec.fieldPath("{s}.frpc", .{mp}), ec)) |fwds| {
                            pm.frpc = fwds;
                        }
                    }

                    port_mappings_list.append(a, pm) catch {};
                }
            }
        }

        // ── Validation ──
        const has_single_port = have_listen_port and have_target_port;
        const has_port_mappings = port_mappings_list.items.len > 0;

        if (!have_target_address) {
            ec.add(ec.fieldPath("{s}.target_address", .{prefix}), .missing_field, "", "", "required field missing");
        }

        if (has_single_port and has_port_mappings) {
            ec.add(prefix, .conflict, "listen_port/target_port OR port_mappings", "", "cannot specify both single-port and port_mappings modes");
        } else if (!has_single_port and !has_port_mappings) {
            ec.add(prefix, .missing_field, "listen_port+target_port or port_mappings", "", "must specify either single-port (listen_port+target_port) or port_mappings");
        }

        // Skip this project if critical data is missing
        if (!have_target_address or (has_single_port == has_port_mappings)) {
            // Clean up what we allocated for this project
            if (project_has_allocs) {
                if (project.remark.len != 0) a.free(project.remark);
                if (have_target_address) a.free(project.target_address);
            }
            for (src_zones_list.items) |z| a.free(z);
            for (dest_zones_list.items) |z| a.free(z);
            for (detect_protocols_list.items) |p| a.free(p);

            for (allowed_protocols_list.items) |p| a.free(p);
            for (tls_allowed_snis_list.items) |s| a.free(s);
            for (port_mappings_list.items) |*pm| pm.deinit(a);
            // Clear lists so errdefer doesn't double-free
            src_zones_list.clearRetainingCapacity();
            dest_zones_list.clearRetainingCapacity();
            port_mappings_list.clearRetainingCapacity();
            detect_protocols_list.clearRetainingCapacity();

            allowed_protocols_list.clearRetainingCapacity();
            tls_allowed_snis_list.clearRetainingCapacity();
            continue;
        }

        if (src_zones_list.items.len != 0) {
            project.src_zones = src_zones_list.toOwnedSlice(a) catch &[_][]const u8{};
        }
        if (dest_zones_list.items.len != 0) {
            project.dest_zones = dest_zones_list.toOwnedSlice(a) catch &[_][]const u8{};
        }
        if (detect_protocols_list.items.len != 0) {
            project.detect_protocols = detect_protocols_list.toOwnedSlice(a) catch &[_][]const u8{};
        }

        if (allowed_protocols_list.items.len != 0) {
            project.allowed_protocols = allowed_protocols_list.toOwnedSlice(a) catch &[_][]const u8{};
        }
        if (tls_allowed_snis_list.items.len != 0) {
            project.tls_allowed_snis = tls_allowed_snis_list.toOwnedSlice(a) catch &[_][]const u8{};
        }
        if (port_mappings_list.items.len != 0) {
            project.port_mappings = port_mappings_list.toOwnedSlice(a) catch &[_]types.PortMapping{};
        }

        list.append(a, project) catch {};
    }

    // ── FRPC nodes ──────────────────────────────────────────────────────
    var frpc_nodes = std.StringHashMap(types.FrpcNode).init(a);
    errdefer {
        var it = frpc_nodes.iterator();
        while (it.next()) |entry| {
            a.free(entry.key_ptr.*);
            entry.value_ptr.deinit(a);
        }
        frpc_nodes.deinit();
    }

    if (root == .object) {
        if (root.object.get("frpc_nodes")) |frpc_value| {
            if (frpc_value == .object) {
                var node_it = frpc_value.object.iterator();
                while (node_it.next()) |entry| {
                    const node_name = entry.key_ptr.*;
                    const node_obj = entry.value_ptr.*;
                    const np = ec.fieldPath("frpc_nodes.{s}", .{node_name});

                    if (node_obj != .object) continue;

                    var frpc_node = types.FrpcNode{
                        .enabled = true,
                        .server = "",
                        .port = 0,
                        .token = "",
                        .log_level = "",
                    };
                    var have_server = false;
                    var have_port = false;

                    if (node_obj.object.get("config_mode")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.config_mode", .{np}), ec)) |s| {
                            frpc_node.source.mode = types.FrpConfigMode.fromString(s) catch blk: {
                                ec.add(ec.fieldPath("{s}.config_mode", .{np}), .enum_value_invalid, "builtin, external_file, or external_uci", s, "unsupported configuration source");
                                break :blk frpc_node.source.mode;
                            };
                        }
                    }
                    if (node_obj.object.get("config_format")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.config_format", .{np}), ec)) |s| {
                            frpc_node.source.format = types.FrpConfigFormat.fromString(s) catch blk: {
                                ec.add(ec.fieldPath("{s}.config_format", .{np}), .enum_value_invalid, "toml, yaml, or json", s, "unsupported configuration format");
                                break :blk frpc_node.source.format;
                            };
                        }
                    }
                    if (node_obj.object.get("config_path")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.config_path", .{np}), ec)) |s|
                            frpc_node.source.path = types.dupeIfNonEmpty(a, s) catch "";
                    }
                    if (node_obj.object.get("config_content")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.config_content", .{np}), ec)) |s|
                            frpc_node.source.content = types.dupeIfNonEmpty(a, s) catch "";
                    }

                    if (node_obj.object.get("server")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.server", .{np}), ec)) |s| {
                            const trimmed = std.mem.trim(u8, s, " \t\r\n");
                            if (trimmed.len == 0) {
                                ec.add(ec.fieldPath("{s}.server", .{np}), .empty_value, "non-empty string", "", "server cannot be empty");
                            } else {
                                frpc_node.server = a.dupe(u8, trimmed) catch continue;
                                have_server = true;
                            }
                        }
                    }

                    if (node_obj.object.get("port")) |v| {
                        if (parseJsonPort(v, ec.fieldPath("{s}.port", .{np}), ec)) |p| {
                            frpc_node.port = p;
                            have_port = true;
                        }
                    }

                    if (node_obj.object.get("token")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.token", .{np}), ec)) |s|
                            frpc_node.token = types.dupeIfNonEmpty(a, s) catch "";
                    }
                    if (node_obj.object.get("use_encryption")) |v| {
                        if (parseJsonBool(v, ec.fieldPath("{s}.use_encryption", .{np}), ec)) |b| frpc_node.use_encryption = b;
                    }
                    if (node_obj.object.get("use_compression")) |v| {
                        if (parseJsonBool(v, ec.fieldPath("{s}.use_compression", .{np}), ec)) |b| frpc_node.use_compression = b;
                    }
                    if (node_obj.object.get("tls_enable")) |v| {
                        if (parseJsonBool(v, ec.fieldPath("{s}.tls_enable", .{np}), ec)) |b| frpc_node.tls_enable = b;
                    }
                    if (node_obj.object.get("log_level")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.log_level", .{np}), ec)) |s|
                            frpc_node.log_level = types.dupeIfNonEmpty(a, s) catch "";
                    }
                    if (node_obj.object.get("dashboard_addr")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.dashboard_addr", .{np}), ec)) |s|
                            frpc_node.dashboard_addr = types.dupeIfNonEmpty(a, s) catch null;
                    }
                    if (node_obj.object.get("dashboard_port")) |v| {
                        if (parseJsonPort(v, ec.fieldPath("{s}.dashboard_port", .{np}), ec)) |p|
                            frpc_node.dashboard_port = p;
                    }
                    if (node_obj.object.get("dashboard_user")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.dashboard_user", .{np}), ec)) |s|
                            frpc_node.dashboard_user = types.dupeIfNonEmpty(a, s) catch null;
                    }
                    if (node_obj.object.get("dashboard_pwd")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.dashboard_pwd", .{np}), ec)) |s|
                            frpc_node.dashboard_pwd = types.dupeIfNonEmpty(a, s) catch null;
                    }
                    if (node_obj.object.get("enabled")) |v| {
                        if (parseJsonBool(v, ec.fieldPath("{s}.enabled", .{np}), ec)) |b| frpc_node.enabled = b;
                    }

                    const valid_source = switch (frpc_node.source.mode) {
                        .builtin => have_server and have_port,
                        .external_file => std.mem.trim(u8, frpc_node.source.path, " \t\r\n").len != 0,
                        .external_uci => std.mem.trim(u8, frpc_node.source.content, " \t\r\n").len != 0,
                    };
                    if (frpc_node.source.mode == .builtin and !have_server) ec.add(ec.fieldPath("{s}.server", .{np}), .missing_field, "", "", "required field missing");
                    if (frpc_node.source.mode == .builtin and !have_port) ec.add(ec.fieldPath("{s}.port", .{np}), .missing_field, "", "", "required field missing");
                    if (frpc_node.source.mode == .external_file and !valid_source) ec.add(ec.fieldPath("{s}.config_path", .{np}), .missing_field, "", "", "required for external file source");
                    if (frpc_node.source.mode == .external_uci and !valid_source) ec.add(ec.fieldPath("{s}.config_content", .{np}), .missing_field, "", "", "required for UCI text source");
                    if (!valid_source) {
                        // Clean up partial node
                        frpc_node.deinit(a);
                        continue;
                    }

                    const key = a.dupe(u8, node_name) catch continue;
                    frpc_nodes.put(key, frpc_node) catch {};
                }
            }
        }
    }

    // ── FRPS nodes ──────────────────────────────────────────────────────
    var frps_nodes = std.StringHashMap(types.FrpsNode).init(a);
    errdefer {
        var it = frps_nodes.iterator();
        while (it.next()) |entry| {
            a.free(entry.key_ptr.*);
            entry.value_ptr.deinit(a);
        }
        frps_nodes.deinit();
    }

    if (root == .object) {
        if (root.object.get("frps_nodes")) |frps_value| {
            if (frps_value == .object) {
                var node_it = frps_value.object.iterator();
                while (node_it.next()) |entry| {
                    const node_name = entry.key_ptr.*;
                    const node_obj = entry.value_ptr.*;
                    const np = ec.fieldPath("frps_nodes.{s}", .{node_name});

                    if (node_obj != .object) continue;

                    var frps_node = types.FrpsNode{
                        .enabled = true,
                    };

                    if (node_obj.object.get("config_mode")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.config_mode", .{np}), ec)) |s| {
                            frps_node.source.mode = types.FrpConfigMode.fromString(s) catch blk: {
                                ec.add(ec.fieldPath("{s}.config_mode", .{np}), .enum_value_invalid, "builtin, external_file, or external_uci", s, "unsupported configuration source");
                                break :blk frps_node.source.mode;
                            };
                        }
                    }
                    if (node_obj.object.get("config_format")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.config_format", .{np}), ec)) |s| {
                            frps_node.source.format = types.FrpConfigFormat.fromString(s) catch blk: {
                                ec.add(ec.fieldPath("{s}.config_format", .{np}), .enum_value_invalid, "toml, yaml, or json", s, "unsupported configuration format");
                                break :blk frps_node.source.format;
                            };
                        }
                    }
                    if (node_obj.object.get("config_path")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.config_path", .{np}), ec)) |s|
                            frps_node.source.path = types.dupeIfNonEmpty(a, s) catch "";
                    }
                    if (node_obj.object.get("config_content")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.config_content", .{np}), ec)) |s|
                            frps_node.source.content = types.dupeIfNonEmpty(a, s) catch "";
                    }

                    // Accept both "bind_port" and "port" (FRP v1 naming)
                    if (node_obj.object.get("bind_port")) |v| {
                        if (parseJsonPort(v, ec.fieldPath("{s}.bind_port", .{np}), ec)) |p|
                            frps_node.bind_port = p;
                    }
                    if (node_obj.object.get("port")) |v| {
                        if (parseJsonPort(v, ec.fieldPath("{s}.port", .{np}), ec)) |p|
                            frps_node.bind_port = p;
                    }
                    // Accept both "auth_token" and "token" (FRP v1 naming)
                    if (node_obj.object.get("auth_token")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.auth_token", .{np}), ec)) |s|
                            frps_node.auth_token = types.dupeIfNonEmpty(a, s) catch null;
                    }
                    if (node_obj.object.get("token")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.token", .{np}), ec)) |s|
                            frps_node.auth_token = types.dupeIfNonEmpty(a, s) catch null;
                    }
                    if (node_obj.object.get("log_level")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.log_level", .{np}), ec)) |s|
                            frps_node.log_level = types.dupeIfNonEmpty(a, s) catch null;
                    }
                    if (node_obj.object.get("allow_ports")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.allow_ports", .{np}), ec)) |s|
                            frps_node.allow_ports = types.dupeIfNonEmpty(a, s) catch null;
                    }
                    if (node_obj.object.get("bind_addr")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.bind_addr", .{np}), ec)) |s|
                            frps_node.bind_addr = types.dupeIfNonEmpty(a, s) catch null;
                    }
                    if (node_obj.object.get("max_pool_count")) |v| {
                        frps_node.max_pool_count = switch (v) {
                            .integer => |i| @intCast(i),
                            .string => |s| std.fmt.parseUnsigned(u32, s, 10) catch null,
                            else => null,
                        };
                    }
                    if (node_obj.object.get("max_ports_per_client")) |v| {
                        frps_node.max_ports_per_client = switch (v) {
                            .integer => |i| @intCast(i),
                            .string => |s| std.fmt.parseUnsigned(u32, s, 10) catch null,
                            else => null,
                        };
                    }
                    if (node_obj.object.get("tcp_mux")) |v| {
                        if (parseJsonBool(v, ec.fieldPath("{s}.tcp_mux", .{np}), ec)) |b| frps_node.tcp_mux = b;
                    }
                    if (node_obj.object.get("tls_force")) |v| {
                        if (parseJsonBool(v, ec.fieldPath("{s}.tls_force", .{np}), ec)) |b| frps_node.tls_force = b;
                    }
                    if (node_obj.object.get("dashboard_addr")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.dashboard_addr", .{np}), ec)) |s|
                            frps_node.dashboard_addr = types.dupeIfNonEmpty(a, s) catch null;
                    }
                    if (node_obj.object.get("dashboard_port")) |v| {
                        if (parseJsonPort(v, ec.fieldPath("{s}.dashboard_port", .{np}), ec)) |p|
                            frps_node.dashboard_port = p;
                    }
                    if (node_obj.object.get("dashboard_user")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.dashboard_user", .{np}), ec)) |s|
                            frps_node.dashboard_user = types.dupeIfNonEmpty(a, s) catch null;
                    }
                    if (node_obj.object.get("dashboard_pwd")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.dashboard_pwd", .{np}), ec)) |s|
                            frps_node.dashboard_pwd = types.dupeIfNonEmpty(a, s) catch null;
                    }
                    if (node_obj.object.get("enabled")) |v| {
                        if (parseJsonBool(v, ec.fieldPath("{s}.enabled", .{np}), ec)) |b| frps_node.enabled = b;
                    }

                    const valid_source = switch (frps_node.source.mode) {
                        .builtin => true,
                        .external_file => std.mem.trim(u8, frps_node.source.path, " \t\r\n").len != 0,
                        .external_uci => std.mem.trim(u8, frps_node.source.content, " \t\r\n").len != 0,
                    };
                    if (frps_node.source.mode == .external_file and !valid_source) ec.add(ec.fieldPath("{s}.config_path", .{np}), .missing_field, "", "", "required for external file source");
                    if (frps_node.source.mode == .external_uci and !valid_source) ec.add(ec.fieldPath("{s}.config_content", .{np}), .missing_field, "", "", "required for UCI text source");
                    if (!valid_source) {
                        frps_node.deinit(a);
                        continue;
                    }

                    const key = a.dupe(u8, node_name) catch continue;
                    frps_nodes.put(key, frps_node) catch {};
                }
            }
        }
    }

    // ── DDNS configs ────────────────────────────────────────────────────
    var ddns_list: std.ArrayList(types.DdnsConfig) = .empty;
    errdefer {
        for (ddns_list.items) |*d| d.deinit(a);
        ddns_list.deinit(a);
    }

    if (root == .object) {
        if (root.object.get("ddns")) |ddns_value| {
            if (ddns_value == .array) {
                for (ddns_value.array.items, 0..) |item, di| {
                    const dp = ec.fieldPath("ddns[{d}]", .{di});
                    if (item != .object) continue;
                    const obj = item.object;

                    var ddns_cfg = types.DdnsConfig{
                        .enabled = true,
                    };
                    var have_name = false;
                    var have_provider = false;

                    if (obj.get("name")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.name", .{dp}), ec)) |s| {
                            ddns_cfg.name = types.dupeIfNonEmpty(a, s) catch "";
                            have_name = ddns_cfg.name.len > 0;
                        }
                    }
                    if (obj.get("dns_provider")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.dns_provider", .{dp}), ec)) |s| {
                            ddns_cfg.dns_provider = types.dupeIfNonEmpty(a, s) catch "";
                            have_provider = ddns_cfg.dns_provider.len > 0;
                        }
                    }

                    if (obj.get("dns_id")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.dns_id", .{dp}), ec)) |s|
                            ddns_cfg.dns_id = types.dupeIfNonEmpty(a, s) catch "";
                    }
                    if (obj.get("dns_secret")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.dns_secret", .{dp}), ec)) |s|
                            ddns_cfg.dns_secret = types.dupeIfNonEmpty(a, s) catch "";
                    }
                    if (obj.get("dns_ext_param")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.dns_ext_param", .{dp}), ec)) |s|
                            ddns_cfg.dns_ext_param = types.dupeIfNonEmpty(a, s) catch "";
                    }

                    if (obj.get("ttl")) |v| {
                        ddns_cfg.ttl = switch (v) {
                            .integer => |i| @intCast(i),
                            .string => |s| std.fmt.parseUnsigned(u32, s, 10) catch 3600,
                            else => 3600,
                        };
                    }

                    // IPv4 config
                    if (obj.get("ipv4_enable")) |v| {
                        if (parseJsonBool(v, ec.fieldPath("{s}.ipv4_enable", .{dp}), ec)) |b| ddns_cfg.ipv4.enable = b;
                    }
                    if (obj.get("ipv4_get_type")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.ipv4_get_type", .{dp}), ec)) |s| {
                            ddns_cfg.ipv4.get_type = types.DdnsIpGetType.fromString(s) catch blk: {
                                ec.addFmt(ec.fieldPath("{s}.ipv4_get_type", .{dp}), .enum_value_invalid, "url/net_interface/cmd", "{s}", .{s}, "invalid IP get type");
                                break :blk .url;
                            };
                        }
                    }
                    if (obj.get("ipv4_url")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.ipv4_url", .{dp}), ec)) |s|
                            ddns_cfg.ipv4.url = types.dupeIfNonEmpty(a, s) catch "";
                    }
                    if (obj.get("ipv4_net_interface")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.ipv4_net_interface", .{dp}), ec)) |s|
                            ddns_cfg.ipv4.net_interface = types.dupeIfNonEmpty(a, s) catch "";
                    }
                    if (obj.get("ipv4_cmd")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.ipv4_cmd", .{dp}), ec)) |s|
                            ddns_cfg.ipv4.cmd = types.dupeIfNonEmpty(a, s) catch "";
                    }
                    if (obj.get("ipv4_domains")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.ipv4_domains", .{dp}), ec)) |s|
                            ddns_cfg.ipv4.domains = types.dupeIfNonEmpty(a, s) catch "";
                    }

                    // IPv6 config
                    if (obj.get("ipv6_enable")) |v| {
                        if (parseJsonBool(v, ec.fieldPath("{s}.ipv6_enable", .{dp}), ec)) |b| ddns_cfg.ipv6.enable = b;
                    }
                    if (obj.get("ipv6_get_type")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.ipv6_get_type", .{dp}), ec)) |s| {
                            ddns_cfg.ipv6.get_type = types.DdnsIpGetType.fromString(s) catch blk: {
                                ec.addFmt(ec.fieldPath("{s}.ipv6_get_type", .{dp}), .enum_value_invalid, "url/net_interface/cmd", "{s}", .{s}, "invalid IP get type");
                                break :blk .url;
                            };
                        }
                    }
                    if (obj.get("ipv6_url")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.ipv6_url", .{dp}), ec)) |s|
                            ddns_cfg.ipv6.url = types.dupeIfNonEmpty(a, s) catch "";
                    }
                    if (obj.get("ipv6_net_interface")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.ipv6_net_interface", .{dp}), ec)) |s|
                            ddns_cfg.ipv6.net_interface = types.dupeIfNonEmpty(a, s) catch "";
                    }
                    if (obj.get("ipv6_cmd")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.ipv6_cmd", .{dp}), ec)) |s|
                            ddns_cfg.ipv6.cmd = types.dupeIfNonEmpty(a, s) catch "";
                    }
                    if (obj.get("ipv6_reg")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.ipv6_reg", .{dp}), ec)) |s|
                            ddns_cfg.ipv6.reg = types.dupeIfNonEmpty(a, s) catch "";
                    }
                    if (obj.get("ipv6_domains")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.ipv6_domains", .{dp}), ec)) |s|
                            ddns_cfg.ipv6.domains = types.dupeIfNonEmpty(a, s) catch "";
                    }

                    // Other optional fields
                    if (obj.get("not_allow_wan_access")) |v| {
                        if (parseJsonBool(v, ec.fieldPath("{s}.not_allow_wan_access", .{dp}), ec)) |b| ddns_cfg.not_allow_wan_access = b;
                    }
                    if (obj.get("username")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.username", .{dp}), ec)) |s|
                            ddns_cfg.username = types.dupeIfNonEmpty(a, s) catch "";
                    }
                    if (obj.get("password")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.password", .{dp}), ec)) |s|
                            ddns_cfg.password = types.dupeIfNonEmpty(a, s) catch "";
                    }
                    if (obj.get("webhook_url")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.webhook_url", .{dp}), ec)) |s|
                            ddns_cfg.webhook_url = types.dupeIfNonEmpty(a, s) catch "";
                    }
                    if (obj.get("webhook_body")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.webhook_body", .{dp}), ec)) |s|
                            ddns_cfg.webhook_body = types.dupeIfNonEmpty(a, s) catch "";
                    }
                    if (obj.get("webhook_headers")) |v| {
                        if (parseJsonString(v, ec.fieldPath("{s}.webhook_headers", .{dp}), ec)) |s|
                            ddns_cfg.webhook_headers = types.dupeIfNonEmpty(a, s) catch "";
                    }
                    if (obj.get("enabled")) |v| {
                        if (parseJsonBool(v, ec.fieldPath("{s}.enabled", .{dp}), ec)) |b| ddns_cfg.enabled = b;
                    }

                    if (!have_name) ec.add(ec.fieldPath("{s}.name", .{dp}), .missing_field, "", "", "required field missing");
                    if (!have_provider) ec.add(ec.fieldPath("{s}.dns_provider", .{dp}), .missing_field, "", "", "required field missing");
                    if (!have_name or !have_provider) {
                        ddns_cfg.deinit(a);
                        continue;
                    }

                    ddns_list.append(a, ddns_cfg) catch {};
                }
            }
        }
    }

    // ── WOL targets ─────────────────────────────────────────────────────
    var wol_targets = std.StringHashMap(types.WolTarget).init(a);
    errdefer {
        var it = wol_targets.iterator();
        while (it.next()) |entry| {
            a.free(entry.key_ptr.*);
            entry.value_ptr.deinit(a);
        }
        wol_targets.deinit();
    }

    if (root == .object) {
        if (root.object.get("wol_targets")) |wol_value| {
            if (wol_value == .object) {
                var node_it = wol_value.object.iterator();
                while (node_it.next()) |entry| {
                    const target_name = entry.key_ptr.*;
                    const target_obj = entry.value_ptr.*;
                    const np = ec.fieldPath("wol_targets.{s}", .{target_name});

                    if (target_obj != .object) continue;

                    var wol_target = types.WolTarget{
                        .enabled = true,
                        .mac_addresses = &.{},
                        .cooldown_ms = 30000,
                    };
                    var mac_list: std.ArrayList([]const u8) = .empty;
                    defer mac_list.deinit(a);
                    errdefer for (mac_list.items) |m| a.free(m);

                    if (target_obj.object.get("mac_addresses")) |v| {
                        parseJsonZones(a, v, &mac_list, ec.fieldPath("{s}.mac_addresses", .{np}), ec);
                    } else if (target_obj.object.get("mac")) |v| {
                        parseJsonZones(a, v, &mac_list, ec.fieldPath("{s}.mac", .{np}), ec);
                    }

                    if (target_obj.object.get("cooldown_ms")) |v| {
                        if (parseJsonUnsigned(v, ec.fieldPath("{s}.cooldown_ms", .{np}), ec)) |value| {
                            wol_target.cooldown_ms = std.math.cast(u64, value) orelse blk: {
                                ec.add(ec.fieldPath("{s}.cooldown_ms", .{np}), .out_of_range, "1000-300000", "", "WoL cooldown is out of range");
                                break :blk 30000;
                            };
                        }
                    }

                    if (target_obj.object.get("wake_delay_ms")) |v| {
                        if (parseJsonUnsigned(v, ec.fieldPath("{s}.wake_delay_ms", .{np}), ec)) |value| {
                            wol_target.wake_delay_ms = std.math.cast(u64, value) orelse 1000;
                        }
                    }

                    if (target_obj.object.get("retry_interval_ms")) |v| {
                        if (parseJsonUnsigned(v, ec.fieldPath("{s}.retry_interval_ms", .{np}), ec)) |value| {
                            wol_target.retry_interval_ms = std.math.cast(u64, value) orelse 1000;
                        }
                    }

                    if (target_obj.object.get("retry_window_ms")) |v| {
                        if (parseJsonUnsigned(v, ec.fieldPath("{s}.retry_window_ms", .{np}), ec)) |value| {
                            wol_target.retry_window_ms = std.math.cast(u64, value) orelse 30000;
                        }
                    }

                    if (target_obj.object.get("enabled")) |v| {
                        if (parseJsonBool(v, ec.fieldPath("{s}.enabled", .{np}), ec)) |b| wol_target.enabled = b;
                    }

                    if (target_obj.object.get("log_enabled")) |v| {
                        if (parseJsonBool(v, ec.fieldPath("{s}.log_enabled", .{np}), ec)) |b| wol_target.log_enabled = b;
                    }

                    if (mac_list.items.len > 0) {
                        wol_target.mac_addresses = mac_list.toOwnedSlice(a) catch return error.OutOfMemory;
                    }

                    const key = a.dupe(u8, target_name) catch continue;
                    wol_targets.put(key, wol_target) catch {};
                }
            }
        }
    }

    var rathole_client_nodes = try parseRatholeNodes(types.RatholeClientNode, a, root, "rathole_client_nodes");
    errdefer {
        var it = rathole_client_nodes.iterator();
        while (it.next()) |entry| {
            a.free(entry.key_ptr.*);
            entry.value_ptr.deinit(a);
        }
        rathole_client_nodes.deinit();
    }
    var rathole_server_nodes = try parseRatholeNodes(types.RatholeServerNode, a, root, "rathole_server_nodes");
    errdefer {
        var it = rathole_server_nodes.iterator();
        while (it.next()) |entry| {
            a.free(entry.key_ptr.*);
            entry.value_ptr.deinit(a);
        }
        rathole_server_nodes.deinit();
    }
    const rathole_client_services = try parseRatholeServices(types.RatholeClientService, a, root, "rathole_client_services");
    errdefer {
        for (rathole_client_services) |*service| service.deinit(a);
        a.free(rathole_client_services);
    }
    const rathole_server_services = try parseRatholeServices(types.RatholeServerService, a, root, "rathole_server_services");
    errdefer {
        for (rathole_server_services) |*service| service.deinit(a);
        a.free(rathole_server_services);
    }
    for (rathole_client_services) |*service| {
        if (service.project_name.len == 0) continue;
        if (service.local_address.len != 0) return types.ConfigError.InvalidValue;
        var found: ?types.Project = null;
        for (list.items) |project| {
            if (std.mem.eql(u8, project.section_name, service.project_name)) {
                if (found != null) return types.ConfigError.InvalidValue;
                found = project;
            }
        }
        const project = found orelse return types.ConfigError.InvalidValue;
        service.local_address = try a.dupe(u8, project.target_address);
        if (service.local_port == 0) service.local_port = if (project.port_mappings.len == 0) project.target_port else return types.ConfigError.MissingField;
    }

    var validation_config = types.Config{
        .app_forward_loop_mode = app_forward_loop_mode,
        .use_nftables = use_nftables,
        .watch = watch,
        .ddns_enabled = ddns_enabled,
        .frpc_enabled = frpc_enabled,
        .frps_enabled = frps_enabled,
        .log_config = log_config,
        .projects = list.items,
        .frpc_nodes = frpc_nodes,
        .frps_nodes = frps_nodes,
        .rathole_client_nodes = rathole_client_nodes,
        .rathole_client_services = rathole_client_services,
        .rathole_server_nodes = rathole_server_nodes,
        .rathole_server_services = rathole_server_services,
        .wol_targets = wol_targets,
        .ddns_configs = ddns_list.items,
    };
    helper.validateConfig(a, &validation_config) catch |err| {
        if (err == error.OutOfMemory) return err;
        ec.add("features", .conflict, "valid Rathole, WoL and protocol-filter configuration", "", "invalid feature configuration");
    };
    helper.validateFeatureAvailability(&validation_config, build_options.wol_mode) catch {
        ec.add("projects[].enable_wol", .conflict, "WoL support enabled at build time", "false", "WoL is not available in this build");
    };

    // ── Final check ─────────────────────────────────────────────────────
    if (ec.hasErrors()) {
        // errdefer blocks above will clean up list, frpc_nodes, frps_nodes, wol_targets, ddns_list
        return types.ConfigError.ValidationFailed;
    }

    var cfg = types.Config{
        .app_forward_loop_mode = app_forward_loop_mode,
        .use_nftables = use_nftables,
        .watch = watch,
        .ddns_enabled = ddns_enabled,
        .frpc_enabled = frpc_enabled,
        .frps_enabled = frps_enabled,
        .log_config = log_config,
        .projects = list.toOwnedSlice(a) catch return error.OutOfMemory,
        .frpc_nodes = frpc_nodes,
        .frps_nodes = frps_nodes,
        .rathole_client_nodes = rathole_client_nodes,
        .rathole_client_services = rathole_client_services,
        .rathole_server_nodes = rathole_server_nodes,
        .rathole_server_services = rathole_server_services,
        .wol_targets = wol_targets,
        .ddns_configs = ddns_list.toOwnedSlice(a) catch return error.OutOfMemory,
    };
    cfg.resolveWolTargets();
    return cfg;
}

// ═══════════════════════════════════════════════════════════════════════
//                              TESTS
// ═══════════════════════════════════════════════════════════════════════

const testing = std.testing;

/// Write `content` to a temporary file and return its absolute path.
fn writeTmpJson(alloc: std.mem.Allocator, content: []const u8) ![]const u8 {
    const io = testing.io;
    const tmp = testing.tmpDir(.{});
    const dir = tmp.dir;
    var file = dir.createFile(io, "test.json", .{}) catch return error.TestFailed;
    defer file.close(io);
    file.writeStreamingAll(io, content) catch return error.TestFailed;
    return std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}/test.json", .{tmp.sub_path});
}

// ── Normal-case tests ───────────────────────────────────────────────────

test "json: minimal valid config" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{
        \\    "remark": "echo",
        \\    "target_address": "127.0.0.1",
        \\    "listen_port": 8080,
        \\    "target_port": 80,
        \\    "protocol": "tcp",
        \\    "family": "any",
        \\    "enable_app_forward": true
        \\  }]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();

    var cfg = try loadFromJsonFileWithErrors(alloc, path, &ec);
    defer cfg.deinit(alloc);

    try testing.expect(!ec.hasErrors());
    try testing.expectEqual(@as(usize, 1), cfg.projects.len);
    try testing.expectEqualStrings("echo", cfg.projects[0].remark);
    try testing.expectEqual(@as(u16, 8080), cfg.projects[0].listen_port);
    try testing.expectEqual(@as(u16, 80), cfg.projects[0].target_port);
    try testing.expectEqual(types.Protocol.tcp, cfg.projects[0].protocol);
    try testing.expect(cfg.projects[0].enable_app_forward);
    try testing.expect(cfg.ddns_enabled and cfg.frpc_enabled and cfg.frps_enabled);
}

test "json: global feature switches are independent of node flags" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [],
        \\  "ddns_enabled": false,
        \\  "frpc_enabled": true,
        \\  "frps_enabled": false,
        \\  "frpc_nodes": {"client": {"enabled": false, "server": "localhost", "port": 7000}},
        \\  "frps_nodes": {"server": {"enabled": true}}
        \\}
    );
    defer alloc.free(path);
    var cfg = try loadFromJsonFile(alloc, path);
    defer cfg.deinit(alloc);

    try testing.expect(!cfg.ddns_enabled and cfg.frpc_enabled and !cfg.frps_enabled);
    try testing.expect(!cfg.frpc_nodes.get("client").?.enabled);
    try testing.expect(cfg.frps_nodes.get("server").?.enabled);
}

test "json: multiple projects" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [
        \\    {"target_address": "10.0.0.1", "listen_port": 1000, "target_port": 2000, "family": "ipv4", "protocol": "tcp"},
        \\    {"target_address": "::1",       "listen_port": 3000, "target_port": 4000, "family": "ipv6", "protocol": "udp"}
        \\  ]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var cfg = try loadFromJsonFileWithErrors(alloc, path, &ec);
    defer cfg.deinit(alloc);

    try testing.expect(!ec.hasErrors());
    try testing.expectEqual(@as(usize, 2), cfg.projects.len);
    try testing.expectEqual(types.AddressFamily.ipv4, cfg.projects[0].family);
    try testing.expectEqual(types.AddressFamily.ipv6, cfg.projects[1].family);
    try testing.expectEqual(types.Protocol.udp, cfg.projects[1].protocol);
}

test "json: port mappings" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{
        \\    "target_address": "192.168.1.1",
        \\    "port_mappings": [
        \\      {"listen_port": "8080-8085", "target_port": "80-85", "protocol": "tcp"},
        \\      {"listen_port": 9090,        "target_port": 90,      "protocol": "udp"}
        \\    ]
        \\  }]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var cfg = try loadFromJsonFileWithErrors(alloc, path, &ec);
    defer cfg.deinit(alloc);

    try testing.expect(!ec.hasErrors());
    try testing.expectEqual(@as(usize, 2), cfg.projects[0].port_mappings.len);
    try testing.expectEqualStrings("8080-8085", cfg.projects[0].port_mappings[0].listen_port);
    try testing.expectEqualStrings("80-85", cfg.projects[0].port_mappings[0].target_port);
}

test "json: boolean as integer and string" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{
        \\    "target_address": "127.0.0.1",
        \\    "listen_port": 80,
        \\    "target_port": 80,
        \\    "enable_app_forward": 1,
        \\    "open_firewall_port": 0,
        \\    "add_firewall_forward": "yes"
        \\  }]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var cfg = try loadFromJsonFileWithErrors(alloc, path, &ec);
    defer cfg.deinit(alloc);

    try testing.expect(!ec.hasErrors());
    try testing.expect(cfg.projects[0].enable_app_forward);
    try testing.expect(!cfg.projects[0].open_firewall_port);
    try testing.expect(cfg.projects[0].add_firewall_forward);
}

test "json: app forward loop mode top-level default and project override" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "app_forward_loop_mode": "global",
        \\  "projects": [
        \\    {"target_address": "127.0.0.1", "listen_port": 1000, "target_port": 2000, "enable_app_forward": true},
        \\    {"target_address": "127.0.0.1", "listen_port": 1001, "target_port": 2001, "enable_app_forward": true, "app_forward_loop_mode": "per_listener"}
        \\  ]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var cfg = try loadFromJsonFileWithErrors(alloc, path, &ec);
    defer cfg.deinit(alloc);

    try testing.expect(!ec.hasErrors());
    try testing.expectEqual(types.LoopMode.global, cfg.app_forward_loop_mode);
    try testing.expectEqual(types.LoopMode.global, cfg.projects[0].effectiveAppForwardLoopMode(cfg.app_forward_loop_mode));
    try testing.expectEqual(types.LoopMode.per_listener, cfg.projects[1].effectiveAppForwardLoopMode(cfg.app_forward_loop_mode));
}

test "json: app forward loop mode missing value defaults to per_project" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{"target_address": "127.0.0.1", "listen_port": 1002, "target_port": 2002, "enable_app_forward": true}]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var cfg = try loadFromJsonFileWithErrors(alloc, path, &ec);
    defer cfg.deinit(alloc);

    try testing.expect(!ec.hasErrors());
    try testing.expectEqual(types.LoopMode.per_project, cfg.app_forward_loop_mode);
    try testing.expectEqual(types.LoopMode.per_project, cfg.projects[0].effectiveAppForwardLoopMode(cfg.app_forward_loop_mode));
}

test "json: invalid app forward loop mode is rejected" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{"target_address": "127.0.0.1", "listen_port": 1003, "target_port": 2003, "app_forward_loop_mode": "bad_mode"}]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    try testing.expectError(types.ConfigError.ValidationFailed, loadFromJsonFileWithErrors(alloc, path, &ec));

    var found = false;
    for (ec.errors.items) |e| {
        if (std.mem.indexOf(u8, e.field_path, "app_forward_loop_mode") != null and e.error_type == .enum_value_invalid) {
            found = true;
            break;
        }
    }
    try testing.expect(found);
}

test "json: frpc nodes" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{"target_address": "127.0.0.1", "listen_port": 80, "target_port": 80}],
        \\  "frpc_nodes": {"n1": {"server": "1.2.3.4", "port": 7000, "token": "abc"}}
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var cfg = try loadFromJsonFileWithErrors(alloc, path, &ec);
    defer cfg.deinit(alloc);

    try testing.expect(!ec.hasErrors());
    try testing.expectEqual(@as(u32, 1), cfg.frpc_nodes.count());
    const n1 = cfg.frpc_nodes.get("n1").?;
    try testing.expectEqualStrings("1.2.3.4", n1.server);
    try testing.expectEqual(@as(u16, 7000), n1.port);
}

test "json: empty projects array" {
    const alloc = testing.allocator;
    const json_str = "{\"projects\": []}";
    const path = try writeTmpJson(alloc, json_str);
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var cfg = try loadFromJsonFileWithErrors(alloc, path, &ec);
    defer cfg.deinit(alloc);

    try testing.expect(!ec.hasErrors());
    try testing.expectEqual(@as(usize, 0), cfg.projects.len);
}

test "json: port boundary 1 and 65535" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [
        \\    {"target_address": "127.0.0.1", "listen_port": 1,     "target_port": 1},
        \\    {"target_address": "127.0.0.1", "listen_port": 65535, "target_port": 65535}
        \\  ]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var cfg = try loadFromJsonFileWithErrors(alloc, path, &ec);
    defer cfg.deinit(alloc);

    try testing.expect(!ec.hasErrors());
    try testing.expectEqual(@as(u16, 1), cfg.projects[0].listen_port);
    try testing.expectEqual(@as(u16, 65535), cfg.projects[1].listen_port);
}

test "json: root array shorthand" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\[{"target_address": "127.0.0.1", "listen_port": 80, "target_port": 80}]
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var cfg = try loadFromJsonFileWithErrors(alloc, path, &ec);
    defer cfg.deinit(alloc);

    try testing.expect(!ec.hasErrors());
    try testing.expectEqual(@as(usize, 1), cfg.projects.len);
}

// ── Error-case tests ────────────────────────────────────────────────────

test "json: malformed JSON" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc, "{ invalid json }}}");
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    try testing.expectError(types.ConfigError.JsonParseError, loadFromJsonFileWithErrors(alloc, path, &ec));
}

test "json: missing target_address" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{"projects": [{"listen_port": 80, "target_port": 80}]}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    try testing.expectError(types.ConfigError.ValidationFailed, loadFromJsonFileWithErrors(alloc, path, &ec));
    try testing.expect(ec.hasErrors());

    var found = false;
    for (ec.errors.items) |e| {
        if (std.mem.indexOf(u8, e.field_path, "target_address") != null) {
            found = true;
            break;
        }
    }
    try testing.expect(found);
}

test "json: port out of range" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{"projects": [{"target_address": "127.0.0.1", "listen_port": 70000, "target_port": 80}]}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    try testing.expectError(types.ConfigError.ValidationFailed, loadFromJsonFileWithErrors(alloc, path, &ec));

    var found = false;
    for (ec.errors.items) |e| {
        if (std.mem.indexOf(u8, e.field_path, "listen_port") != null and e.error_type == .out_of_range) {
            found = true;
            break;
        }
    }
    try testing.expect(found);
}

test "json: invalid protocol" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{"projects": [{"target_address": "127.0.0.1", "listen_port": 80, "target_port": 80, "protocol": "http"}]}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    try testing.expectError(types.ConfigError.ValidationFailed, loadFromJsonFileWithErrors(alloc, path, &ec));

    var found = false;
    for (ec.errors.items) |e| {
        if (std.mem.indexOf(u8, e.field_path, "protocol") != null and e.error_type == .enum_value_invalid) {
            found = true;
            break;
        }
    }
    try testing.expect(found);
}

test "json: empty target_address" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{"projects": [{"target_address": "", "listen_port": 80, "target_port": 80}]}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    try testing.expectError(types.ConfigError.ValidationFailed, loadFromJsonFileWithErrors(alloc, path, &ec));
    try testing.expect(ec.hasErrors());
}

test "json: single-port and port_mappings conflict" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{"projects": [{"target_address": "127.0.0.1", "listen_port": 80, "target_port": 80, "port_mappings": [{"listen_port": 90, "target_port": 90}]}]}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    try testing.expectError(types.ConfigError.ValidationFailed, loadFromJsonFileWithErrors(alloc, path, &ec));

    var found = false;
    for (ec.errors.items) |e| {
        if (e.error_type == .conflict) {
            found = true;
            break;
        }
    }
    try testing.expect(found);
}

test "json: missing port_mapping required fields" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{"projects": [{"target_address": "127.0.0.1", "port_mappings": [{"listen_port": 80}]}]}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    try testing.expectError(types.ConfigError.ValidationFailed, loadFromJsonFileWithErrors(alloc, path, &ec));
    try testing.expect(ec.hasErrors());
}

test "json: multiple errors from multiple projects" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [
        \\    {"listen_port": -1, "target_port": 80, "target_address": "127.0.0.1"},
        \\    {"listen_port": 80, "target_port": 80, "target_address": "", "protocol": "ftp"},
        \\    {"listen_port": 80, "target_port": 80, "family": "ipv7", "target_address": "1.1.1.1"}
        \\  ]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    try testing.expectError(types.ConfigError.ValidationFailed, loadFromJsonFileWithErrors(alloc, path, &ec));
    try testing.expect(ec.errors.items.len >= 3);
}

test "json: error report formatting" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{"projects": [{"listen_port": 70000, "target_port": 80, "target_address": "127.0.0.1"}]}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};

    const report = try ec.formatReport(alloc);
    defer alloc.free(report);
    try testing.expect(report.len > 0);
    try testing.expect(std.mem.indexOf(u8, report, "error") != null);
}

// ── Memory safety tests ─────────────────────────────────────────────────

test "json: no leak on successful load" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{"projects": [{"remark": "leak test", "target_address": "127.0.0.1", "listen_port": 80, "target_port": 80}]}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var cfg = try loadFromJsonFileWithErrors(alloc, path, &ec);
    defer cfg.deinit(alloc);
}

test "json: no leak on validation error" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{"projects": [{"listen_port": 70000, "target_port": 80, "target_address": "127.0.0.1"}]}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};
}

test "json: no leak on malformed JSON" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc, "{{{bad");
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};
}

test "json: repeated load/free (no double-free)" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{"target_address": "127.0.0.1", "listen_port": 80, "target_port": 80, "remark": "cycle"}],
        \\  "frpc_nodes": {"n1": {"server": "1.1.1.1", "port": 7000}}
        \\}
    );
    defer alloc.free(path);

    for (0..5) |_| {
        var ec = types.ErrorCollector.init(alloc);
        defer ec.deinit();
        var cfg = try loadFromJsonFileWithErrors(alloc, path, &ec);
        cfg.deinit(alloc);
    }
}

test "json: no leak with partial parse (valid + invalid)" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [
        \\    {"target_address": "127.0.0.1", "listen_port": 80, "target_port": 80},
        \\    {"target_address": "127.0.0.1", "listen_port": -999, "target_port": 80}
        \\  ]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};
}

test "json: complex config no leak" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{
        \\    "remark": "full",
        \\    "target_address": "10.0.0.1",
        \\    "port_mappings": [
        \\      {"listen_port": "8080-8085", "target_port": "80-85", "protocol": "tcp"},
        \\      {"listen_port": 9090, "target_port": 90}
        \\    ],
        \\    "family": "ipv4",
        \\    "src_zone": ["wan", "lan"],
        \\    "dest_zone": "lan",
        \\    "enable_app_forward": true
        \\  }],
        \\  "frpc_nodes": {
        \\    "node1": {"server": "1.2.3.4", "port": 7000, "token": "s3cret"},
        \\    "node2": {"server": "5.6.7.8", "port": 7001}
        \\  },
        \\  "frps_nodes": {
        \\    "srv1": {"port": 7000, "token": "tk", "bind_addr": "0.0.0.0"}
        \\  },
        \\  "ddns": [{
        \\    "name": "test", "dns_provider": "cloudflare",
        \\    "dns_secret": "token123", "ipv4_enable": true, "ipv4_domains": "example.com"
        \\  }]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var cfg = try loadFromJsonFileWithErrors(alloc, path, &ec);
    defer cfg.deinit(alloc);

    try testing.expect(!ec.hasErrors());
    try testing.expectEqual(@as(usize, 1), cfg.projects.len);
    try testing.expectEqual(@as(u32, 2), cfg.frpc_nodes.count());
    try testing.expectEqual(@as(u32, 1), cfg.frps_nodes.count());
    try testing.expectEqual(@as(usize, 1), cfg.ddns_configs.len);
}

// ── Additional memory safety tests (parse-failure edge cases) ───────────

test "json: no leak - frpc node missing server" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{"target_address": "127.0.0.1", "listen_port": 80, "target_port": 80}],
        \\  "frpc_nodes": {"bad": {"port": 7000, "token": "tk123", "log_level": "debug"}}
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    // frpc_node missing server -> error, but valid project still present
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};
    try testing.expect(ec.hasErrors());
}

test "json: no leak - frpc node missing port" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{"target_address": "127.0.0.1", "listen_port": 80, "target_port": 80}],
        \\  "frpc_nodes": {"bad": {"server": "1.2.3.4", "token": "secret"}}
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};
    try testing.expect(ec.hasErrors());
}

test "json: no leak - frps node with all optional fields" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{"target_address": "127.0.0.1", "listen_port": 80, "target_port": 80}],
        \\  "frps_nodes": {
        \\    "node1": {"bind_port": 7000, "auth_token": "abc", "bind_addr": "0.0.0.0", "dashboard_addr": "0.0.0.0", "dashboard_user": "admin", "dashboard_pwd": "pwd", "allow_ports": "5000-6000", "log_level": "info", "max_pool_count": 10, "max_ports_per_client": 5, "tcp_mux": true}
        \\  }
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var result = loadFromJsonFileWithErrors(alloc, path, &ec) catch {
        try testing.expect(false); // Should not fail
        return;
    };
    defer result.deinit(alloc);
    // bind_port is now optional - this is a valid config, no errors expected
    try testing.expect(!ec.hasErrors());
    try testing.expectEqual(@as(?bool, null), result.frps_nodes.get("node1").?.tls_force);
}

test "json: frpc tls_enable and frps tls_force defaults and explicit values" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{"target_address": "127.0.0.1", "listen_port": 80, "target_port": 80}],
        \\  "frpc_nodes": {
        \\    "default_node": {"server": "127.0.0.1", "port": 7000},
        \\    "plain_node": {"server": "127.0.0.1", "port": 7000, "tls_enable": false},
        \\    "tls_node": {"server": "127.0.0.1", "port": 7000, "tls_enable": true}
        \\  },
        \\  "frps_nodes": {
        \\    "default_srv": {"bind_port": 7000},
        \\    "allow_plain_srv": {"bind_port": 7001, "tls_force": false},
        \\    "force_tls_srv": {"bind_port": 7002, "tls_force": true}
        \\  }
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var result = try loadFromJsonFileWithErrors(alloc, path, &ec);
    defer result.deinit(alloc);
    try testing.expect(!ec.hasErrors());

    try testing.expectEqual(true, result.frpc_nodes.get("default_node").?.tls_enable);
    try testing.expectEqual(false, result.frpc_nodes.get("plain_node").?.tls_enable);
    try testing.expectEqual(true, result.frpc_nodes.get("tls_node").?.tls_enable);

    try testing.expectEqual(@as(?bool, null), result.frps_nodes.get("default_srv").?.tls_force);
    try testing.expectEqual(@as(?bool, false), result.frps_nodes.get("allow_plain_srv").?.tls_force);
    try testing.expectEqual(@as(?bool, true), result.frps_nodes.get("force_tls_srv").?.tls_force);
}

test "json: no leak - ddns missing name and dns_provider" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{"target_address": "127.0.0.1", "listen_port": 80, "target_port": 80}],
        \\  "ddns": [{
        \\    "dns_secret": "token123",
        \\    "ipv4_enable": true,
        \\    "ipv4_url": "https://api.ipify.org",
        \\    "ipv4_domains": "example.com",
        \\    "username": "user",
        \\    "password": "pass",
        \\    "webhook_url": "https://hooks.example.com/update",
        \\    "webhook_body": "{\"ip\": \"$ip\"}",
        \\    "webhook_headers": "Authorization: Bearer token"
        \\  }]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};
    try testing.expect(ec.hasErrors());
}

test "json: no leak - ddns partial (has name, missing provider)" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{"target_address": "127.0.0.1", "listen_port": 80, "target_port": 80}],
        \\  "ddns": [{
        \\    "name": "partial_ddns",
        \\    "dns_id": "id123",
        \\    "dns_secret": "secret",
        \\    "dns_ext_param": "extra"
        \\  }]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};
    try testing.expect(ec.hasErrors());
}

test "json: no leak - project with remark + zones but missing ports" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{
        \\    "remark": "alloc'd remark that should not leak",
        \\    "target_address": "10.0.0.1",
        \\    "src_zone": ["wan", "vpn", "guest"],
        \\    "dest_zone": ["lan", "dmz"],
        \\    "family": "ipv4",
        \\    "protocol": "tcp"
        \\  }]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};
    try testing.expect(ec.hasErrors());
}

test "json: no leak - project with port_mappings containing invalid entries" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{
        \\    "target_address": "192.168.1.1",
        \\    "port_mappings": [
        \\      {"listen_port": "8080-8085", "target_port": "80-85"},
        \\      {"listen_port": 99999, "target_port": 80},
        \\      {"listen_port": "bad", "target_port": 80},
        \\      {"target_port": 80},
        \\      42
        \\    ]
        \\  }]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};
    try testing.expect(ec.hasErrors());
}

test "json: no leak - mix of valid and invalid frpc nodes" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{"target_address": "127.0.0.1", "listen_port": 80, "target_port": 80}],
        \\  "frpc_nodes": {
        \\    "good": {"server": "1.2.3.4", "port": 7000, "token": "abc", "log_level": "warn"},
        \\    "bad_no_server": {"port": 7001, "token": "xyz"},
        \\    "bad_no_port": {"server": "5.6.7.8", "token": "def", "log_level": "error"},
        \\    "good2": {"server": "9.0.1.2", "port": 7002}
        \\  }
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};
    // Has errors from bad nodes, but also valid nodes that need cleanup
    try testing.expect(ec.hasErrors());
}

test "json: no leak - multiple valid frps nodes" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{"target_address": "127.0.0.1", "listen_port": 80, "target_port": 80}],
        \\  "frps_nodes": {
        \\    "node1": {"bind_port": 7000, "auth_token": "tk", "bind_addr": "0.0.0.0", "dashboard_addr": "0.0.0.0", "dashboard_user": "admin", "dashboard_pwd": "pwd"},
        \\    "node2": {"auth_token": "tk2", "bind_addr": "::0", "allow_ports": "5000-6000"}
        \\  }
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var result = loadFromJsonFileWithErrors(alloc, path, &ec) catch {
        try testing.expect(false); // Should not fail
        return;
    };
    defer result.deinit(alloc);
    // bind_port is now optional - both nodes are valid, no errors expected
    try testing.expect(!ec.hasErrors());
}

test "json: no leak - wrong type for every field" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{
        \\    "target_address": 12345,
        \\    "listen_port": "not_a_number",
        \\    "target_port": [],
        \\    "remark": 42,
        \\    "enabled": "not_bool_string",
        \\    "family": 99,
        \\    "protocol": true,
        \\    "src_zone": 123,
        \\    "dest_zone": false,
        \\    "open_firewall_port": "garbage",
        \\    "enable_app_forward": []
        \\  }]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};
    try testing.expect(ec.errors.items.len >= 5);
}

test "json: no leak - root is a string" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc, "\"just a string\"");
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    try testing.expectError(types.ConfigError.ValidationFailed, loadFromJsonFileWithErrors(alloc, path, &ec));
}

test "json: no leak - root is a number" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc, "42");
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    try testing.expectError(types.ConfigError.ValidationFailed, loadFromJsonFileWithErrors(alloc, path, &ec));
}

test "json: no leak - root object missing projects key" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{"frpc_nodes": {"n1": {"server": "1.1.1.1", "port": 7000}}, "not_projects": []}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    try testing.expectError(types.ConfigError.ValidationFailed, loadFromJsonFileWithErrors(alloc, path, &ec));
}

test "json: no leak - projects is not an array" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{"projects": "not_an_array"}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    try testing.expectError(types.ConfigError.ValidationFailed, loadFromJsonFileWithErrors(alloc, path, &ec));
}

test "json: no leak - project entry is not an object" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{"projects": ["string_entry", 42, true, null]}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};
    try testing.expect(ec.hasErrors());
}

test "json: no leak - valid projects + invalid frpc = all cleaned up" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [
        \\    {"remark": "proj1", "target_address": "10.0.0.1", "listen_port": 80, "target_port": 80, "src_zone": ["wan"]},
        \\    {"remark": "proj2", "target_address": "10.0.0.2", "listen_port": 81, "target_port": 81, "dest_zone": "lan"}
        \\  ],
        \\  "frpc_nodes": {
        \\    "bad": {"port": 7000}
        \\  }
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};
    try testing.expect(ec.hasErrors());
}

test "json: no leak - valid projects + invalid ddns = all cleaned up" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [
        \\    {"remark": "r1", "target_address": "10.0.0.1", "listen_port": 80, "target_port": 80}
        \\  ],
        \\  "ddns": [
        \\    {"name": "ok_ddns", "dns_provider": "cloudflare"},
        \\    {"dns_secret": "orphan_secret", "ipv4_domains": "orphan.com"}
        \\  ]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};
    try testing.expect(ec.hasErrors());
}

test "json: no leak - all sections have errors simultaneously" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [
        \\    {"remark": "bad_project", "target_address": "", "listen_port": 80, "target_port": 80, "src_zone": ["wan", "lan"]}
        \\  ],
        \\  "frpc_nodes": {
        \\    "bad_frpc": {"token": "tk", "log_level": "debug"}
        \\  },
        \\  "frps_nodes": {
        \\    "bad_frps": {"token": "tk", "bind_addr": "0.0.0.0", "allow_ports": "1000-2000", "dashboard_user": "admin"}
        \\  },
        \\  "ddns": [
        \\    {"dns_secret": "sec", "ipv4_url": "https://example.com", "webhook_url": "https://hook.example.com"}
        \\  ]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};
    try testing.expect(ec.errors.items.len >= 4);
}

test "json: no leak - port_mappings with frpc forwards (valid)" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{
        \\    "target_address": "192.168.1.1",
        \\    "port_mappings": [
        \\      {
        \\        "listen_port": 8080,
        \\        "target_port": 80,
        \\        "protocol": "tcp",
        \\        "frpc": [
        \\          {"node_name": "node1", "remote_port": 9000},
        \\          {"node_name": "node2", "remote_port": 9001}
        \\        ]
        \\      }
        \\    ]
        \\  }],
        \\  "frpc_nodes": {
        \\    "node1": {"server": "1.2.3.4", "port": 7000},
        \\    "node2": {"server": "5.6.7.8", "port": 7001}
        \\  }
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var cfg = try loadFromJsonFileWithErrors(alloc, path, &ec);
    defer cfg.deinit(alloc);

    try testing.expect(!ec.hasErrors());
    try testing.expectEqual(@as(usize, 2), cfg.projects[0].port_mappings[0].frpc.len);
}

test "json: no leak - port_mappings with invalid frpc forwards" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{
        \\    "target_address": "192.168.1.1",
        \\    "port_mappings": [
        \\      {
        \\        "listen_port": 8080,
        \\        "target_port": 80,
        \\        "frpc": [
        \\          {"node_name": "n1"},
        \\          "bad:format:extra",
        \\          42
        \\        ]
        \\      }
        \\    ]
        \\  }]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};
    try testing.expect(ec.hasErrors());
}

test "json: no leak - deeply nested errors don't leak" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [
        \\    {
        \\      "remark": "complex_failure",
        \\      "target_address": "10.0.0.1",
        \\      "port_mappings": [
        \\        {"listen_port": "8080-8085", "target_port": "80-85", "protocol": "tcp"},
        \\        {"listen_port": 99999, "target_port": 80},
        \\        {"listen_port": "bad_range", "target_port": "also_bad"}
        \\      ],
        \\      "src_zone": ["wan", "vpn"],
        \\      "dest_zone": "lan",
        \\      "listen_port": 80,
        \\      "target_port": 80
        \\    }
        \\  ]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    // This has both single-port AND port_mappings -> conflict, plus invalid mappings
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};
    try testing.expect(ec.hasErrors());
}

test "json: no leak - repeated error/success cycle" {
    const alloc = testing.allocator;

    const bad_path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{"remark": "fail", "target_address": "", "listen_port": 80, "target_port": 80}],
        \\  "frpc_nodes": {"n": {"server": "1.1.1.1", "port": 7000, "token": "t"}}
        \\}
    );
    defer alloc.free(bad_path);

    const good_path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{"remark": "ok", "target_address": "127.0.0.1", "listen_port": 80, "target_port": 80}],
        \\  "frpc_nodes": {"n": {"server": "1.1.1.1", "port": 7000, "token": "t"}}
        \\}
    );
    defer alloc.free(good_path);

    for (0..5) |i| {
        var ec = types.ErrorCollector.init(alloc);
        defer ec.deinit();
        const p = if (i % 2 == 0) bad_path else good_path;
        if (loadFromJsonFileWithErrors(alloc, p, &ec)) |cfg_val| {
            var cfg = cfg_val;
            cfg.deinit(alloc);
        } else |_| {}
    }
}

test "json: no leak - empty string values everywhere" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{
        \\    "remark": "",
        \\    "target_address": "127.0.0.1",
        \\    "listen_port": 80,
        \\    "target_port": 80,
        \\    "src_zone": ["", "wan", ""],
        \\    "dest_zone": ""
        \\  }]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var cfg = try loadFromJsonFileWithErrors(alloc, path, &ec);
    defer cfg.deinit(alloc);
}

test "json: no leak - whitespace-only strings" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{
        \\    "remark": "  \t  ",
        \\    "target_address": "  127.0.0.1  ",
        \\    "listen_port": 80,
        \\    "target_port": 80
        \\  }]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var cfg = try loadFromJsonFileWithErrors(alloc, path, &ec);
    defer cfg.deinit(alloc);
}

test "json: no leak - ddns with all ipv4/ipv6 fields filled then missing required" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{"target_address": "127.0.0.1", "listen_port": 80, "target_port": 80}],
        \\  "ddns": [{
        \\    "name": "full_ddns",
        \\    "ipv4_enable": true,
        \\    "ipv4_get_type": "url",
        \\    "ipv4_url": "https://api4.ipify.org",
        \\    "ipv4_net_interface": "eth0",
        \\    "ipv4_cmd": "curl ifconfig.me",
        \\    "ipv4_domains": "v4.example.com",
        \\    "ipv6_enable": true,
        \\    "ipv6_get_type": "net_interface",
        \\    "ipv6_url": "https://api6.ipify.org",
        \\    "ipv6_net_interface": "eth0",
        \\    "ipv6_cmd": "ip -6 addr",
        \\    "ipv6_reg": "fe80::.*",
        \\    "ipv6_domains": "v6.example.com",
        \\    "ttl": 300,
        \\    "not_allow_wan_access": false,
        \\    "username": "user",
        \\    "password": "pass",
        \\    "webhook_url": "https://hook.example.com",
        \\    "webhook_body": "data",
        \\    "webhook_headers": "X-Key: val"
        \\  }]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    // Missing dns_provider -> error. All those allocated strings must be freed.
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};
    try testing.expect(ec.hasErrors());
}

test "json: no leak - multiple valid ddns then one invalid" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{"target_address": "127.0.0.1", "listen_port": 80, "target_port": 80}],
        \\  "ddns": [
        \\    {"name": "d1", "dns_provider": "cloudflare", "dns_secret": "s1"},
        \\    {"name": "d2", "dns_provider": "aliyun", "dns_id": "id2", "dns_secret": "s2"},
        \\    {"dns_secret": "orphan"}
        \\  ]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};
    try testing.expect(ec.hasErrors());
}

test "json: no leak - frps nodes with all optional fields filled" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{"target_address": "127.0.0.1", "listen_port": 80, "target_port": 80}],
        \\  "frps_nodes": {
        \\    "full": {
        \\      "port": 7000,
        \\      "token": "secret_token",
        \\      "log_level": "trace",
        \\      "allow_ports": "1000-9000",
        \\      "bind_addr": "0.0.0.0",
        \\      "max_pool_count": 10,
        \\      "max_ports_per_client": 5,
        \\      "tcp_mux": true,
        \\      "udp_mux": false,
        \\      "kcp_mux": true,
        \\      "dashboard_addr": "127.0.0.1",
        \\      "dashboard_port": 7500,
        \\      "dashboard_user": "admin",
        \\      "dashboard_pwd": "admin_pwd",
        \\      "enabled": true
        \\    }
        \\  }
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var cfg = try loadFromJsonFileWithErrors(alloc, path, &ec);
    defer cfg.deinit(alloc);

    try testing.expect(!ec.hasErrors());
    try testing.expectEqual(@as(u32, 1), cfg.frps_nodes.count());
    try testing.expectEqual(@as(?u16, 7500), cfg.frps_nodes.get("full").?.dashboard_port);
}

test "json: parses frpc and frps dashboard fields" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [{"target_address": "127.0.0.1", "listen_port": 80, "target_port": 80}],
        \\  "frpc_nodes": {
        \\    "cli": {
        \\      "server": "127.0.0.1",
        \\      "port": 7000,
        \\      "dashboard_addr": "127.0.0.1",
        \\      "dashboard_port": 7400,
        \\      "dashboard_user": "cuser",
        \\      "dashboard_pwd": "cpwd"
        \\    }
        \\  },
        \\  "frps_nodes": {
        \\    "srv": {
        \\      "bind_port": 7000,
        \\      "dashboard_addr": "127.0.0.1",
        \\      "dashboard_port": "7501",
        \\      "dashboard_user": "suser",
        \\      "dashboard_pwd": "spwd"
        \\    }
        \\  }
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var cfg = try loadFromJsonFileWithErrors(alloc, path, &ec);
    defer cfg.deinit(alloc);

    try testing.expect(!ec.hasErrors());
    const cli = cfg.frpc_nodes.get("cli").?;
    try testing.expectEqualStrings("127.0.0.1", cli.dashboard_addr.?);
    try testing.expectEqual(@as(?u16, 7400), cli.dashboard_port);
    try testing.expectEqualStrings("cuser", cli.dashboard_user.?);
    try testing.expectEqualStrings("cpwd", cli.dashboard_pwd.?);

    const srv = cfg.frps_nodes.get("srv").?;
    try testing.expectEqualStrings("127.0.0.1", srv.dashboard_addr.?);
    try testing.expectEqual(@as(?u16, 7501), srv.dashboard_port);
    try testing.expectEqualStrings("suser", srv.dashboard_user.?);
    try testing.expectEqualStrings("spwd", srv.dashboard_pwd.?);
}

test "json: no leak - large number of invalid projects" {
    const alloc = testing.allocator;
    // 10 projects, all missing target_address
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [
        \\    {"remark": "p0", "listen_port": 80, "target_port": 80, "src_zone": ["wan"]},
        \\    {"remark": "p1", "listen_port": 81, "target_port": 81, "dest_zone": "lan"},
        \\    {"remark": "p2", "listen_port": 82, "target_port": 82, "family": "ipv4"},
        \\    {"remark": "p3", "listen_port": 83, "target_port": 83, "protocol": "tcp"},
        \\    {"remark": "p4", "listen_port": 84, "target_port": 84, "enable_app_forward": true},
        \\    {"remark": "p5", "listen_port": 85, "target_port": 85, "src_zone": ["wan", "vpn"]},
        \\    {"remark": "p6", "listen_port": 86, "target_port": 86, "dest_zone": ["lan", "dmz"]},
        \\    {"remark": "p7", "listen_port": 87, "target_port": 87, "reuseaddr": false},
        \\    {"remark": "p8", "listen_port": 88, "target_port": 88, "open_firewall_port": false},
        \\    {"remark": "p9", "listen_port": 89, "target_port": 89, "add_firewall_forward": false}
        \\  ]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};
    try testing.expect(ec.errors.items.len >= 10);
}

test "json: no leak - port 0 and negative ports" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\  "projects": [
        \\    {"target_address": "127.0.0.1", "listen_port": 0, "target_port": 80},
        \\    {"target_address": "127.0.0.1", "listen_port": 80, "target_port": -1},
        \\    {"target_address": "127.0.0.1", "listen_port": 80, "target_port": 99999}
        \\  ]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    _ = loadFromJsonFileWithErrors(alloc, path, &ec) catch {};
    try testing.expect(ec.hasErrors());
}

test "json: wol and protocol filter fields" {
    if (!build_options.wol_mode) return error.SkipZigTest;
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\"wol_targets": {
        \\  "my_pc": {
        \\    "mac_addresses": ["AA:BB:CC:DD:EE:FF"],
        \\    "cooldown_ms": 60000,
        \\    "wake_delay_ms": 2000,
        \\    "retry_interval_ms": 500,
        \\    "retry_window_ms": 45000
        \\  }
        \\},
        \\"projects": [{
        \\"target_address": "192.168.1.1",
        \\"listen_port": 80,
        \\"target_port": 80,
        \\"protocol": "tcp",
        \\"enable_app_forward": true,
        \\"enable_wol": true,
        \\"wol_trigger_mode": "on_protocol",
        \\"detect_protocols": ["rdp", "tls"],
        \\"wol_target": "my_pc",
        \\"enable_protocol_filter": true,
        \\"allowed_protocols": ["rdp", "tls"]
        \\}]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var cfg = try loadFromJsonFileWithErrors(alloc, path, &ec);
    defer cfg.deinit(alloc);

    try testing.expect(!ec.hasErrors());
    try testing.expectEqual(@as(usize, 1), cfg.projects.len);
    const p = cfg.projects[0];
    try testing.expect(p.enable_wol);
    try testing.expectEqual(types.WolTriggerMode.on_protocol, p.wol_trigger_mode);
    try testing.expectEqualStrings("my_pc", p.wol_target);
    try testing.expectEqual(@as(usize, 2), p.detect_protocols.len);
    try testing.expectEqualStrings("rdp", p.detect_protocols[0]);
    try testing.expectEqualStrings("tls", p.detect_protocols[1]);
    try testing.expectEqual(@as(usize, 1), p.resolved_wol_macs.len);
    try testing.expectEqualStrings("AA:BB:CC:DD:EE:FF", p.resolved_wol_macs[0]);
    try testing.expectEqual(@as(u64, 60000), p.resolved_wol_cooldown_ms);
    try testing.expectEqual(@as(u64, 2000), p.resolved_wol_wake_delay_ms);
    try testing.expectEqual(@as(u64, 500), p.resolved_wol_retry_interval_ms);
    try testing.expectEqual(@as(u64, 45000), p.resolved_wol_retry_window_ms);
    try testing.expect(p.enable_protocol_filter);
    try testing.expectEqual(@as(usize, 2), p.allowed_protocols.len);
    try testing.expectEqualStrings("rdp", p.allowed_protocols[0]);
    try testing.expectEqualStrings("tls", p.allowed_protocols[1]);
}

test "json: WoL fallback owns the selected target name" {
    if (!build_options.wol_mode) return error.SkipZigTest;
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\"wol_targets": {
        \\  "my_pc": {"mac_addresses": ["AA:BB:CC:DD:EE:FF"]}
        \\},
        \\"projects": [
        \\  {"target_address": "192.168.1.1", "listen_port": 80, "target_port": 80, "enable_app_forward": true, "enable_wol": true, "wol_trigger_mode": "on_connect"},
        \\  {"target_address": "192.168.1.2", "listen_port": 81, "target_port": 81, "enable_app_forward": true, "enable_wol": true, "wol_trigger_mode": "on_connect"}
        \\]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var cfg = try loadFromJsonFileWithErrors(alloc, path, &ec);
    defer cfg.deinit(alloc);

    var targets = cfg.wol_targets.iterator();
    const target_name = targets.next().?.key_ptr.*;
    try testing.expect(!ec.hasErrors());
    try testing.expectEqual(@as(usize, 2), cfg.projects.len);
    for (cfg.projects) |project| {
        try testing.expectEqualStrings("my_pc", project.wol_target);
        try testing.expect(project.wol_target.ptr != target_name.ptr);
    }
}

test "json: invalid protocol filter configuration is rejected" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\"projects": [{
        \\"target_address": "192.168.1.1",
        \\"listen_port": 80,
        \\"target_port": 80,
        \\"enable_app_forward": true,
        \\"enable_protocol_filter": true,
        \\"allowed_protocols": ["tcp", "udp"]
        \\}]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    try testing.expectError(types.ConfigError.ValidationFailed, loadFromJsonFileWithErrors(alloc, path, &ec));
    try testing.expect(ec.hasErrors());
}

test "json: tls_allowed_snis parsing" {
    const alloc = testing.allocator;
    const path = try writeTmpJson(alloc,
        \\{
        \\"projects": [{
        \\"target_address": "192.168.1.1",
        \\"listen_port": 443,
        \\"target_port": 443,
        \\"protocol": "tcp",
        \\"enable_app_forward": true,
        \\"enable_protocol_filter": true,
        \\"allowed_protocols": ["tls"],
        \\"tls_allowed_snis": ["*.example.com", "specific.host.org"]
        \\}]
        \\}
    );
    defer alloc.free(path);

    var ec = types.ErrorCollector.init(alloc);
    defer ec.deinit();
    var cfg = try loadFromJsonFileWithErrors(alloc, path, &ec);
    defer cfg.deinit(alloc);

    try testing.expect(!ec.hasErrors());
    try testing.expectEqual(@as(usize, 1), cfg.projects.len);
    const p = cfg.projects[0];
    try testing.expect(p.enable_protocol_filter);
    try testing.expectEqual(@as(usize, 1), p.allowed_protocols.len);
    try testing.expectEqualStrings("tls", p.allowed_protocols[0]);
    try testing.expectEqual(@as(usize, 2), p.tls_allowed_snis.len);
    try testing.expectEqualStrings("*.example.com", p.tls_allowed_snis[0]);
    try testing.expectEqualStrings("specific.host.org", p.tls_allowed_snis[1]);
}
