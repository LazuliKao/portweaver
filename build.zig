const std = @import("std");

/// Patched Go toolchain release (LazuliKao/build-golang) used for musl cgo builds.
const musl_go_version = "1.26.12";
const musl_go_goargs_fix = "argslice = []string{\"\"}";

/// Resolve source-owned paths only; generated paths must stay lazy until make.
fn sourcePath(b: *std.Build, path: std.Build.LazyPath) []const u8 {
    return switch (path) {
        .src_path => |src| src.owner.root.joinString(b.allocator, src.sub_path) catch @panic("OOM"),
        .cwd_relative => |raw| raw,
        else => @panic("expected a source path"),
    };
}

/// External toolchains keep their mutable caches separate from Zig's make cache.
fn toolCachePath(b: *std.Build, parts: []const []const u8) []const u8 {
    return b.root.joinString(b.allocator, b.pathJoin(&.{ ".zig-cache", b.pathJoin(parts) })) catch @panic("OOM");
}
fn applyLinkOptimization(_: *std.Build, target: std.Build.ResolvedTarget, exe: *std.Build.Step.Compile, optimize: std.lang.Optimize) void {
    // fix x_cgo_setenv crash
    if (target.result.abi.isMusl()) {
        exe.link_function_sections = true;
        exe.link_data_sections = true;
        exe.link_gc_sections = true;
    }
    if (target.result.os.tag == .linux) {
        if (target.result.cpu.arch == .aarch64 or target.result.cpu.arch == .x86_64) {
            if (optimize == .small) {
                exe.lto = .full;
            }
        }
    }

    if (optimize == .small) {
        // Windows' CRT uses SEH directives and requires unwind frames even in small builds.
        if (target.result.os.tag != .windows) exe.root_module.unwind_tables = .none;
        exe.root_module.strip = true;
    }
}
fn applyCOptimizationCmd(_: *std.Build, optimize: std.lang.Optimize) []const u8 {
    if (optimize == .small) {
        return "-Os -ffunction-sections -fdata-sections -fno-asynchronous-unwind-tables -fno-unwind-tables -fomit-frame-pointer";
    } else {
        return "-O1 -ffunction-sections -fdata-sections";
    }
}
fn applyLinkOptimizationCmd(_: *std.Build, optimize: std.lang.Optimize) []const u8 {
    if (optimize == .small) {
        return "-Wl,--gc-sections,--strip-all,--strip-debug,--discard-all,--no-eh-frame-hdr";
    } else {
        return "-Wl,--gc-sections";
    }
}
/// Go runs its own compiler driver with CGO_CFLAGS, so the SDK chosen for
/// `zig build` is never forwarded to cgo. `zig cc` also compiles with
/// `-nostdsysteminc`, which makes `-isysroot` ineffective for header lookup, so
/// point cgo at the SDK's include directory directly. Without this, SDK-only
/// headers such as <mach/mach_vm.h> cannot be found when building the Go
/// libraries on macOS.
fn macosSdkCflags(b: *std.Build, target: std.Build.ResolvedTarget) []const u8 {
    if (target.result.os.tag != .macos) return "";
    const sdkroot = b.graph.environ_map.get("SDKROOT") orelse return "";
    if (sdkroot.len == 0) return "";
    return b.fmt("-isystem {s}/usr/include ", .{sdkroot});
}
fn addLibuv(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize) *std.Build.Step.Compile {
    // MIPS targets use -mabicalls by default (required by the N32/N64 ABI),
    // which is incompatible with -fno-PIC that Zig passes to static libs.
    // Force PIC on MIPS so clang doesn't error out.
    const is_mips = switch (target.result.cpu.arch) {
        .mips, .mipsel, .mips64, .mips64el => true,
        else => false,
    };
    const uv = b.addLibrary(.{
        .name = "uv",
        .linkage = .static,
        .root_module = b.createModule(.{
            .link_libc = true,
            .target = target,
            .optimize = optimize,
            .pic = if (is_mips) true else null,
        }),
    });
    applyLinkOptimization(b, target, uv, optimize);

    // Zig (as of 0.14) does not inject musl libc header search paths for MIPS
    // targets when compiling C files via the build system (unlike `zig cc`).
    // Manually add them so that <stdio.h> and friends are found.
    if (is_mips) {
        const libc_include = b.graph.path(.zig_lib, "libc/include");
        const arch_tag = switch (target.result.cpu.arch) {
            .mips64, .mips64el => "mips64-linux-musl",
            .mips, .mipsel => "mips-linux-musl",
            else => unreachable,
        };
        uv.root_module.addSystemIncludePath(libc_include.path(b, arch_tag));
        uv.root_module.addSystemIncludePath(libc_include.path(b, "generic-musl"));
        uv.root_module.addSystemIncludePath(libc_include.path(b, "mips-linux-any"));
        uv.root_module.addSystemIncludePath(libc_include.path(b, "any-linux-any"));
    }
    const libuv_dep = b.dependency("libuv", .{});

    uv.root_module.addIncludePath(libuv_dep.path("include"));
    // libuv has internal headers included from its own C sources.
    uv.root_module.addIncludePath(libuv_dep.path("src"));

    // Base sources from libuv/CMakeLists.txt (uv_sources)
    uv.root_module.addCSourceFiles(.{
        .root = libuv_dep.path(""),
        .files = &.{
            "src/fs-poll.c",
            "src/idna.c",
            "src/inet.c",
            "src/random.c",
            "src/strscpy.c",
            "src/strtok.c",
            "src/thread-common.c",
            "src/threadpool.c",
            "src/timer.c",
            "src/uv-common.c",
            "src/uv-data-getter-setters.c",
            "src/version.c",
        },
        .flags = &.{},
    });
    const os_tag = target.result.os.tag;
    if (os_tag == .windows) {
        // libuv 1.53 pipeline cancellation uses WaitOnAddress. MinGW exposes
        // it through the API-set import library, while MSVC uses the umbrella
        // synchronization.lib (SDK 26100 ships no API-set .lib).
        if (target.result.abi == .msvc) {
            uv.root_module.linkSystemLibrary("synchronization", .{});
        } else {
            uv.root_module.linkSystemLibrary("api-ms-win-core-synch-l1-2-0", .{});
        }
        uv.root_module.linkSystemLibrary("ws2_32", .{});
        uv.root_module.linkSystemLibrary("dbghelp", .{});
        uv.root_module.linkSystemLibrary("ole32", .{});
        uv.root_module.linkSystemLibrary("userenv", .{});
        uv.root_module.linkSystemLibrary("iphlpapi", .{});
        uv.root_module.linkSystemLibrary("advapi32", .{});
        uv.root_module.linkSystemLibrary("user32", .{});
        uv.root_module.linkSystemLibrary("shell32", .{});
        uv.root_module.addCMacro("WIN32_LEAN_AND_MEAN", "1");
        uv.root_module.addCMacro("_WIN32_WINNT", "0x0A00");
        uv.root_module.addCMacro("_CRT_DECLARE_NONSTDC_NAMES", "0");

        uv.root_module.addCSourceFiles(.{
            .root = libuv_dep.path(""),
            .files = &.{
                "src/win/async.c",
                "src/win/core.c",
                "src/win/detect-wakeup.c",
                "src/win/dl.c",
                "src/win/error.c",
                "src/win/fs.c",
                "src/win/fs-event.c",
                "src/win/getaddrinfo.c",
                "src/win/getnameinfo.c",
                "src/win/handle.c",
                "src/win/loop-watcher.c",
                "src/win/pipe.c",
                "src/win/thread.c",
                "src/win/poll.c",
                "src/win/process.c",
                "src/win/process-stdio.c",
                "src/win/signal.c",
                "src/win/snprintf.c",
                "src/win/stream.c",
                "src/win/tcp.c",
                "src/win/tty.c",
                "src/win/udp.c",
                "src/win/util.c",
                "src/win/winapi.c",
                "src/win/winsock.c",
            },
            .flags = &.{},
        });
    } else {
        // Unix-like base from libuv/CMakeLists.txt
        // uv.root_module.addCMacro("_FILE_OFFSET_BITS", "64");
        // uv.root_module.addCMacro("_LARGEFILE_SOURCE", "1");

        uv.root_module.addCSourceFiles(.{
            .root = libuv_dep.path(""),
            .files = &.{
                "src/unix/async.c",
                "src/unix/core.c",
                "src/unix/dl.c",
                "src/unix/fs.c",
                "src/unix/getaddrinfo.c",
                "src/unix/getnameinfo.c",
                "src/unix/loop-watcher.c",
                "src/unix/loop.c",
                "src/unix/pipe.c",
                "src/unix/poll.c",
                "src/unix/process.c",
                "src/unix/random-devurandom.c",
                "src/unix/signal.c",
                "src/unix/stream.c",
                "src/unix/tcp.c",
                "src/unix/thread.c",
                "src/unix/tty.c",
                "src/unix/udp.c",
            },
            .flags = &.{},
        });

        if (os_tag == .linux) {
            uv.root_module.linkSystemLibrary("pthread", .{});
            uv.root_module.linkSystemLibrary("dl", .{});
            uv.root_module.linkSystemLibrary("rt", .{});
            uv.root_module.linkSystemLibrary("m", .{});
            // Linux specifics from libuv/CMakeLists.txt
            uv.root_module.addCMacro("_GNU_SOURCE", "1");
            uv.root_module.addCMacro("_POSIX_C_SOURCE", "200112");
            uv.root_module.addCSourceFiles(.{
                .root = libuv_dep.path(""),
                .files = &.{
                    "src/unix/proctitle.c",
                    "src/unix/linux.c",
                    "src/unix/procfs-exepath.c",
                    "src/unix/random-getrandom.c",
                    "src/unix/random-sysctl-linux.c",
                },
                .flags = &.{},
            });
        }
        if (os_tag == .macos) {
            uv.root_module.addCMacro("_DARWIN_USE_64_BIT_INODE", "1");
            uv.root_module.addCMacro("_DARWIN_UNLIMITED_SELECT", "1");

            uv.root_module.addCSourceFiles(.{
                .root = libuv_dep.path(""),
                .files = &.{
                    "src/unix/proctitle.c",
                    "src/unix/bsd-ifaddrs.c",
                    "src/unix/darwin.c",
                    "src/unix/darwin-proctitle.c",
                    "src/unix/fsevents.c",
                    "src/unix/kqueue.c",
                    "src/unix/random-getentropy.c",
                },
                .flags = &.{},
            });
        }
    }

    return uv;
}

/// On Unix hosts Go finds the executable wrapper by name in PATH.
fn wrapperCommand(b: *std.Build, wrapper: std.Build.LazyPath) []const u8 {
    return std.fs.path.basename(sourcePath(b, wrapper));
}
fn createWrapperScript(
    b: *std.Build,
    wrapper_dir: std.Build.LazyPath,
    script_name: []const u8,
    zig_exe: []const u8,
    target_triple: ?[]const u8,
    is_cxx: bool,
    is_msvc: bool,
) !std.Build.LazyPath {
    const zig_dropin = b.fmt("zig-{s}", .{script_name});
    const wrapper_path = try wrapper_dir.join(b.allocator, zig_dropin);
    const cc_or_cxx = if (is_cxx) "c++" else "cc";
    const is_win = @import("builtin").os.tag == .windows;
    // Convert Windows backslash paths to forward slashes at build time.
    // "C:\Program Files\zig\zig.exe" → "C:/Program Files/zig/zig.exe"
    // Forward slashes work in bash and in Windows' CreateProcess.
    const zig_fwd = if (is_win) blk: {
        const buf = b.allocator.alloc(u8, zig_exe.len) catch @panic("OOM");
        for (zig_exe, 0..) |c, i| {
            buf[i] = if (c == '\\') '/' else c;
        }
        break :blk @as([]const u8, buf);
    } else zig_exe;
    const script_content = if (target_triple) |triple| blk: {
        if (is_msvc) {
            // Zig's MSVC driver rejects Go's Windows-specific -mthreads flag.
            break :blk b.fmt(
                "#!/usr/bin/env bash\n" ++
                    "zig='{s}'\n" ++
                    "args=()\n" ++
                    "for a in \"$@\"; do\n" ++
                    "  if [ \"$a\" = -mthreads ]; then continue; fi\n" ++
                    "  args+=(\"$a\")\n" ++
                    "done\n" ++
                    "exec \"$zig\" {s} -target {s} \"${{args[@]}}\"\n",
                .{ zig_fwd, cc_or_cxx, triple },
            );
        } else {
            break :blk b.fmt(
                "#!/bin/sh\n'{s}' {s} -target {s} \"$@\"\n",
                .{ zig_fwd, cc_or_cxx, triple },
            );
        }
    } else b.fmt(
        "#!/bin/sh\n'{s}' ar \"$@\"\n",
        .{zig_fwd},
    );
    const io = b.graph.io;
    const file = if (@import("builtin").os.tag == .windows)
        try std.Io.Dir.cwd().createFile(io, sourcePath(b, wrapper_path), .{
            .truncate = true,
        })
    else
        try std.Io.Dir.cwd().createFile(io, sourcePath(b, wrapper_path), .{
            .truncate = true,
            .permissions = .fromMode(0o755),
        });
    defer file.close(io);
    try file.writeStreamingAll(io, script_content);
    return wrapper_path;
}
fn detectCustomGoBin(b: *std.Build, host_os: std.Target.Os.Tag, go_root_path: []const u8) ?[]const u8 {
    const go_bin = findGoBin(b, host_os, go_root_path) orelse return null;
    const go_root = goRootFromBin(go_bin);
    if (!versionMarkerMatches(b, go_root)) return null;
    return go_bin;
}

fn findGoBin(b: *std.Build, host_os: std.Target.Os.Tag, go_root_path: []const u8) ?[]const u8 {
    const default_go_bin = if (host_os == .windows)
        b.pathJoin(&.{ go_root_path, "bin", "go.exe" })
    else
        b.pathJoin(&.{ go_root_path, "bin", "go" });

    if (customGoRootComplete(b, go_root_path) and pathExists(b, default_go_bin)) {
        return default_go_bin;
    }

    // Windows zip often extracts under a top-level "go" folder.
    if (host_os == .windows) {
        const nested_go_root = b.pathJoin(&.{ go_root_path, "go" });
        const nested_go_bin = b.pathJoin(&.{ go_root_path, "go", "bin", "go.exe" });
        if (customGoRootComplete(b, nested_go_root) and pathExists(b, nested_go_bin)) {
            return nested_go_bin;
        }
    }

    return null;
}

fn goRootFromBin(go_bin: []const u8) []const u8 {
    const bin_dir = std.fs.path.dirname(go_bin) orelse @panic("Invalid go executable path");
    return std.fs.path.dirname(bin_dir) orelse @panic("Invalid go bin directory path");
}

fn versionMarkerMatches(b: *std.Build, go_root_path: []const u8) bool {
    const marker_path = b.pathJoin(&.{ go_root_path, ".portweaver-go-version" });
    const marker = std.Io.Dir.cwd().readFileAlloc(b.graph.io, marker_path, b.allocator, .limited(64)) catch return false;
    defer b.allocator.free(marker);
    return std.mem.eql(u8, std.mem.trim(u8, marker, " \t\r\n"), musl_go_version);
}

fn pathExists(b: *std.Build, path: []const u8) bool {
    std.Io.Dir.cwd().access(b.graph.io, path, .{}) catch return false;
    return true;
}

fn customGoRootComplete(b: *std.Build, go_root_path: []const u8) bool {
    const required_paths = [_][]const u8{
        "src/unsafe/unsafe.go",
        "src/runtime/runtime.go",
        "src/sync/mutex.go",
        "src/net/net.go",
        "src/math/bits/bits.go",
    };

    for (required_paths) |required_path| {
        const path = b.pathJoin(&.{ go_root_path, required_path });
        if (!pathExists(b, path)) return false;
    }

    return true;
}

fn downloadFileWithFallback(b: *std.Build, host_os: std.Target.Os.Tag, url: []const u8, output_path: []const u8) void {
    const io = b.graph.io;
    var downloaded = false;

    const wget_argv = [_][]const u8{
        "wget",
        "-q",
        "-O",
        output_path,
        url,
    };
    const wget_result = std.process.run(b.allocator, io, .{ .argv = &wget_argv }) catch null;
    if (wget_result) |result| {
        defer b.allocator.free(result.stdout);
        defer b.allocator.free(result.stderr);
        if (result.term == .exited and result.term.exited == 0) {
            downloaded = true;
        }
    }

    if (!downloaded) {
        const curl_argv = [_][]const u8{
            "curl",
            "-L",
            "-f",
            "-sS",
            "-o",
            output_path,
            url,
        };
        const curl_result = std.process.run(b.allocator, io, .{ .argv = &curl_argv }) catch null;
        if (curl_result) |result| {
            defer b.allocator.free(result.stdout);
            defer b.allocator.free(result.stderr);
            if (result.term == .exited and result.term.exited == 0) {
                downloaded = true;
            }
        }
    }

    if (!downloaded and host_os == .windows) {
        const ps_cmd = b.fmt("Invoke-WebRequest -Uri \"{s}\" -OutFile \"{s}\"", .{ url, output_path });
        const ps_argv = [_][]const u8{
            "powershell",
            "-NoProfile",
            "-Command",
            ps_cmd,
        };
        const ps_result = std.process.run(b.allocator, io, .{ .argv = &ps_argv }) catch null;
        if (ps_result) |result| {
            defer b.allocator.free(result.stdout);
            defer b.allocator.free(result.stderr);
            if (result.term == .exited and result.term.exited == 0) {
                downloaded = true;
            }
        }
    }

    if (!downloaded) {
        @panic("Failed to download Go toolchain (tried wget, curl, and PowerShell on Windows)");
    }
}

fn ensureMuslGoToolchain(b: *std.Build) ?[]const u8 {
    const host_os = b.graph.host.result.os.tag;
    const host_arch = b.graph.host.result.cpu.arch;

    // Only support x86_64 hosts for now
    if (host_arch != .x86_64) {
        return null;
    }

    // Support both Linux and Windows hosts
    if (host_os != .linux and host_os != .windows) {
        return null;
    }
    const go_root_path = toolCachePath(b, &.{"portweaver-go"});

    if (detectCustomGoBin(b, host_os, go_root_path)) |cached_go_bin| {
        std.debug.print("Using cached patched Go: {s}\n", .{cached_go_bin});
        return cached_go_bin;
    }

    {
        // Need to download Go toolchain synchronously at config time
        std.debug.print("Downloading patched Go {s} for musl builds...\n", .{musl_go_version});
        std.Io.Dir.cwd().deleteTree(b.graph.io, go_root_path) catch |err| {
            std.debug.print("Warning: failed to clean incomplete Go toolchain cache: {}\n", .{err});
        };
        const tarball_ext = if (host_os == .windows) ".zip" else ".tar.gz";
        const temp_tarball_path = toolCachePath(b, &.{b.fmt("portweaver-go{s}", .{tarball_ext})});

        // Determine download URL based on host OS
        const go_url = switch (host_os) {
            .linux => b.fmt("https://github.com/LazuliKao/build-golang/releases/download/go{s}/go{s}.linux-amd64.tar.gz", .{ musl_go_version, musl_go_version }),
            .windows => b.fmt("https://github.com/LazuliKao/build-golang/releases/download/go{s}/go{s}.windows-amd64.zip", .{ musl_go_version, musl_go_version }),
            else => return null,
        };

        // Download tarball with fallbacks
        downloadFileWithFallback(b, host_os, go_url, temp_tarball_path);

        // Create go_root directory
        std.Io.Dir.cwd().createDirPath(b.graph.io, go_root_path) catch @panic("Failed to create go_root directory");
        // Extract based on file type
        if (host_os == .windows) {
            // Windows: use PowerShell to extract zip
            const unzip_argv = [_][]const u8{
                "powershell",
                "-Command",
                b.fmt("Expand-Archive -Path '{s}' -DestinationPath '{s}' -Force", .{ temp_tarball_path, go_root_path }),
            };
            const unzip_result = std.process.run(b.allocator, b.graph.io, .{ .argv = &unzip_argv }) catch @panic("Failed to run PowerShell");
            defer b.allocator.free(unzip_result.stdout);
            defer b.allocator.free(unzip_result.stderr);
            if (unzip_result.term != .exited or unzip_result.term.exited != 0) {
                @panic("zip extraction failed");
            }
        } else {
            // Linux: use tar
            const tar_argv = [_][]const u8{
                "tar",
                "xzf",
                temp_tarball_path,
                "-C",
                go_root_path,
                "--strip-components=1",
            };
            const tar_result = std.process.run(b.allocator, b.graph.io, .{ .argv = &tar_argv }) catch @panic("Failed to run tar");
            defer b.allocator.free(tar_result.stdout);
            defer b.allocator.free(tar_result.stderr);
            if (tar_result.term != .exited or tar_result.term.exited != 0) {
                @panic("tar extraction failed");
            }
        }
        // Remove tarball
        std.Io.Dir.cwd().deleteFile(b.graph.io, temp_tarball_path) catch {};

        const extracted_go_bin = findGoBin(b, host_os, go_root_path) orelse
            @panic("Downloaded Go toolchain but go binary was not found");
        prepareMuslGoToolchain(b, goRootFromBin(extracted_go_bin));
        return extracted_go_bin;
    }
}

/// Verify that the downloaded toolchain really contains the PR 75048 goargs
/// fix and stamp the cache so a stale toolchain is re-downloaded on upgrades.
fn prepareMuslGoToolchain(b: *std.Build, go_root_path: []const u8) void {
    const io = b.graph.io;

    const runtime1_path = b.pathJoin(&.{ go_root_path, "src", "runtime", "runtime1.go" });
    const runtime1 = std.Io.Dir.cwd().readFileAlloc(io, runtime1_path, b.allocator, .limited(1024 * 1024)) catch |err| {
        std.debug.print("Failed to read {s}: {}\n", .{ runtime1_path, err });
        @panic("Downloaded Go toolchain is incomplete");
    };
    defer b.allocator.free(runtime1);
    if (std.mem.indexOf(u8, runtime1, musl_go_goargs_fix) == null) {
        @panic("Go toolchain lacks the PR 75048 pflag-compatible goargs fix");
    }

    std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = b.pathJoin(&.{ go_root_path, ".portweaver-go-version" }),
        .data = musl_go_version,
    }) catch |err| {
        std.debug.print("Failed to write Go version marker: {}\n", .{err});
        @panic("Failed to write Go toolchain version marker");
    };
}

const upx_version = "5.1.1";

fn ensureUpx(b: *std.Build) ?[]const u8 {
    const host_os = b.graph.host.result.os.tag;
    const host_arch = b.graph.host.result.cpu.arch;

    // Only x86_64 and aarch64 hosts are supported
    if (host_arch != .x86_64 and host_arch != .aarch64) {
        return null;
    }
    // Only Linux and Windows hosts
    if (host_os != .linux and host_os != .windows) {
        return null;
    }

    const upx_root_path = toolCachePath(b, &.{"portweaver-upx"});

    // Check for cached binary
    const upx_bin = if (host_os == .windows)
        b.pathJoin(&.{ upx_root_path, "upx.exe" })
    else
        b.pathJoin(&.{ upx_root_path, "upx" });

    if (pathExists(b, upx_bin)) {
        std.debug.print("Using cached UPX: {s}\n", .{upx_bin});
        return upx_bin;
    }

    {
        std.debug.print("Downloading UPX {s}...\n", .{upx_version});
        std.Io.Dir.cwd().deleteTree(b.graph.io, upx_root_path) catch |err| {
            std.debug.print("Warning: failed to clean incomplete UPX cache: {}\n", .{err});
        };

        // Determine download URL based on host OS and arch
        const arch_suffix = switch (host_arch) {
            .x86_64 => "amd64",
            .aarch64 => "arm64",
            else => return null,
        };
        const url = switch (host_os) {
            .linux => b.fmt(
                "https://github.com/upx/upx/releases/download/v{s}/upx-{s}-{s}_linux.tar.xz",
                .{ upx_version, upx_version, arch_suffix },
            ),
            .windows => b.fmt(
                "https://github.com/upx/upx/releases/download/v{s}/upx-{s}-win64.zip",
                .{ upx_version, upx_version },
            ),
            else => return null,
        };

        const is_zip = (host_os == .windows);
        const archive_ext = if (is_zip) ".zip" else ".tar.xz";
        const temp_archive_path = toolCachePath(b, &.{b.fmt("portweaver-upx{s}", .{archive_ext})});

        downloadFileWithFallback(b, host_os, url, temp_archive_path);

        // Create upx_root directory
        std.Io.Dir.cwd().createDirPath(b.graph.io, upx_root_path) catch @panic("Failed to create UPX cache directory");

        // Extract based on file type
        if (is_zip) {
            const unzip_argv = [_][]const u8{
                "powershell",
                "-NoProfile",
                "-Command",
                b.fmt("Expand-Archive -Path '{s}' -DestinationPath '{s}' -Force", .{ temp_archive_path, upx_root_path }),
            };
            const result = std.process.run(b.allocator, b.graph.io, .{ .argv = &unzip_argv }) catch @panic("Failed to run PowerShell");
            defer b.allocator.free(result.stdout);
            defer b.allocator.free(result.stderr);
            if (result.term != .exited or result.term.exited != 0) {
                @panic("UPX zip extraction failed");
            }
            // UPX win64 zip extracts with a version-prefixed directory — move files up
            const nested = b.pathJoin(&.{ upx_root_path, b.fmt("upx-{s}-win64", .{upx_version}) });
            if (pathExists(b, nested)) {
                const io = b.graph.io;
                var src_dir = std.Io.Dir.cwd().openDir(io, nested, .{ .iterate = true }) catch @panic("Failed to open nested UPX dir");
                defer src_dir.close(io);
                const upx_name = "upx.exe";
                // Use cross-directory rename: from nested/upx.exe → upx_root/upx.exe
                var dst_dir = std.Io.Dir.cwd().openDir(io, upx_root_path, .{}) catch @panic("Failed to open UPX cache dir");
                defer dst_dir.close(io);
                src_dir.rename(upx_name, dst_dir, upx_name, io) catch {};
            }
        } else {
            // Linux/macOS: tar.xz
            const tar_argv = [_][]const u8{
                "tar",
                "xJf",
                temp_archive_path,
                "-C",
                upx_root_path,
                "--strip-components=1",
            };
            const result = std.process.run(b.allocator, b.graph.io, .{ .argv = &tar_argv }) catch @panic("Failed to run tar");
            defer b.allocator.free(result.stdout);
            defer b.allocator.free(result.stderr);
            if (result.term != .exited or result.term.exited != 0) {
                @panic("UPX tar extraction failed");
            }
        }

        // Remove archive
        std.Io.Dir.cwd().deleteFile(b.graph.io, temp_archive_path) catch {};

        if (!pathExists(b, upx_bin)) {
            @panic("Downloaded UPX but binary was not found");
        }
        return upx_bin;
    }
}

fn addGoLibrary(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    output_path: []const u8, // Full output path including directory and filename
    tags: ?[]const u8,
) *std.Build.Step {
    const os_tag = target.result.os.tag;
    const arch_tag = target.result.cpu.arch;

    if (!goCArchiveSupported(os_tag, arch_tag)) {
        return &b.addFail("Go -buildmode=c-archive is not supported for this target; disable -Dfrpc/-Dfrps/-Dddns or choose a supported architecture").step;
    }

    // Check if we should use custom Go toolchain for musl targets
    const use_custom_go = target.result.abi.isMusl() and
        (b.graph.host.result.os.tag == .linux or b.graph.host.result.os.tag == .windows) and
        b.graph.host.result.cpu.arch == .x86_64;

    // Get custom Go path if needed
    const custom_go_path = if (use_custom_go) ensureMuslGoToolchain(b) else null;

    const goos = switch (os_tag) {
        .windows => "windows",
        .linux => "linux",
        .macos => "darwin",
        else => "linux",
    };

    const goarch = switch (arch_tag) {
        .x86 => "386",
        .x86_64 => "amd64",
        .aarch64 => "arm64",
        .aarch64_be => "arm64be",
        .arm => "arm",
        .armeb => "armbe",
        .loongarch64 => "loong64",
        .mips => "mips",
        .mipsel => "mipsle",
        .mips64 => "mips64",
        .mips64el => "mips64le",
        .powerpc => "ppc",
        .powerpc64 => "ppc64",
        .powerpc64le => "ppc64le",
        .riscv32 => "riscv",
        .riscv64 => "riscv64",
        .s390x => "s390x",
        .sparc => "sparc",
        .sparc64 => "sparc64",
        else => @panic("Unsupported architecture"),
    };
    const goarm = if (arch_tag == .arm) switch (target.result.abi) {
        .gnueabi, .musleabi => "5",
        .gnueabihf, .musleabihf => "7",
        else => null,
    } else null;

    var go_args = std.ArrayListUnmanaged([]const u8).empty;
    // Resolve Go before scheduling a subprocess: Zig 0.17.1 can panic while
    // reporting failed make steps, including a missing executable or addFail.
    const go_name = custom_go_path orelse "go";
    const go_exe = b.findProgram(.{ .names = &.{go_name} }) orelse
        std.process.fatal(
            "Go compiler not found: '{s}'. Install Go and add its bin directory to PATH, or disable -Dfrpc/-Dfrps/-Dddns.",
            .{go_name},
        );
    go_args.appendSlice(b.allocator, &.{
        go_exe,
        "build",
        "-buildmode=c-archive",
    }) catch @panic("OOM");

    const effective_tags = if (os_tag == .linux)
        if (tags) |t|
            b.fmt("{s},netgo,osusergo", .{t})
        else
            "netgo,osusergo"
    else
        tags;

    if (effective_tags) |t| {
        go_args.append(b.allocator, b.fmt("-tags={s}", .{t})) catch @panic("OOM");
    }

    if (optimize == .small) {
        go_args.appendSlice(b.allocator, &.{
            "-trimpath",
            "-ldflags=-linkmode external -s -w -buildid= -extldflags=-static",
            "-gcflags=all=-l -C",
            "-o",
            output_path,
            ".",
        }) catch @panic("OOM");
    } else {
        go_args.appendSlice(b.allocator, &.{
            "-ldflags=-linkmode external -extldflags=-static",
            "-o",
            output_path,
            ".",
        }) catch @panic("OOM");
    }

    const go_cmd = b.addSystemCommand(go_args.items);

    // Go source files are always in src/impl/golibs
    go_cmd.setCwd(b.path("src/impl/golibs"));

    go_cmd.setEnvironmentVariable("GOOS", goos);
    go_cmd.setEnvironmentVariable("GOARCH", goarch);
    if (goarm) |goarm_value| {
        go_cmd.setEnvironmentVariable("GOARM", goarm_value);
    }

    // Use architecture-specific GOCACHE to avoid conflicts during parallel builds
    // GOCACHE must be an absolute path, use zig's cache root
    const target_triple_for_cache = target.result.linuxTriple(b.allocator) catch @panic("Failed to get target triple");
    const go_cache_rel = toolCachePath(b, &.{ "go", goos, target_triple_for_cache });

    // std.debug.print("Go cache path: {s}\n", .{go_cache_rel});

    go_cmd.setEnvironmentVariable("GOCACHE", go_cache_rel);
    // Force module mode explicitly so cross-builds behave consistently.
    go_cmd.setEnvironmentVariable("GO111MODULE", "on");

    // For musl targets, use sanitized environment with custom Go toolchain
    // This prevents conflicts with system Go installation
    if (use_custom_go) {
        go_cmd.setEnvironmentVariable("GOENV", "off");
        go_cmd.setEnvironmentVariable("GOTOOLDIR", "");
        go_cmd.setEnvironmentVariable("GOROOT_FINAL", "");

        // Set GOROOT to the actual root that contains src/pkg/bin.
        // On Windows zip builds this can be either <cache>/portweaver-go or
        // <cache>/portweaver-go/go depending on archive layout.
        const go_exe_path = custom_go_path orelse @panic("custom_go_path is null in use_custom_go branch");
        const go_bin_dir = std.fs.path.dirname(go_exe_path) orelse @panic("Invalid go executable path");
        const go_root_path = std.fs.path.dirname(go_bin_dir) orelse @panic("Invalid go bin directory path");
        go_cmd.setEnvironmentVariable("GOROOT", go_root_path);

        // Set GOMODCACHE to cache path for isolation
        const go_modcache_path = toolCachePath(b, &.{ "go", "modcache" });
        go_cmd.setEnvironmentVariable("GOMODCACHE", go_modcache_path);
        go_cmd.setEnvironmentVariable("GOFLAGS", "-modcacherw");

        // Set GOPATH as well to avoid GOPATH-derived defaults becoming invalid.
        go_cmd.setEnvironmentVariable("GOPATH", toolCachePath(b, &.{"go"}));

        // Prevent empty/invalid GOPROXY inherited from host from breaking module downloads.
        if (b.graph.environ_map.get("GOPROXY")) |goproxy| {
            if (goproxy.len > 0) {
                go_cmd.setEnvironmentVariable("GOPROXY", goproxy);
            } else {
                go_cmd.setEnvironmentVariable("GOPROXY", "https://proxy.golang.org,direct");
            }
        } else {
            go_cmd.setEnvironmentVariable("GOPROXY", "https://proxy.golang.org,direct");
        }

        if (b.graph.environ_map.get("GOSUMDB")) |gosumdb| {
            if (gosumdb.len > 0) {
                go_cmd.setEnvironmentVariable("GOSUMDB", gosumdb);
            } else {
                go_cmd.setEnvironmentVariable("GOSUMDB", "sum.golang.org");
            }
        } else {
            go_cmd.setEnvironmentVariable("GOSUMDB", "sum.golang.org");
        }

        std.debug.print("Using sanitized Go environment for musl target\n", .{});
    } else {
        // Pass through GOROOT from environment if set - critical for using custom Go installation
        // Without this, Go may use system's default GOROOT which can cause conflicts
        if (b.graph.environ_map.get("GOROOT")) |goroot| {
            std.debug.print("Using GOROOT from environment: {s}\n", .{goroot});
            go_cmd.setEnvironmentVariable("GOROOT", goroot);
        } else {
            // std.debug.print("GOROOT not set in environment, Go will use its default\n", .{});
        }

        // Also pass through GOPATH and GOMODCACHE if set
        if (b.graph.environ_map.get("GOPATH")) |gopath| {
            go_cmd.setEnvironmentVariable("GOPATH", gopath);
        } else {}
        if (b.graph.environ_map.get("GOMODCACHE")) |gomodcache| {
            go_cmd.setEnvironmentVariable("GOMODCACHE", gomodcache);
        } else {}
    }
    const zig_exe = b.graph.zig_exe;
    // 构建目标三元组
    const target_triple = target.result.linuxTriple(b.allocator) catch @panic("Failed to get target triple");
    go_cmd.setEnvironmentVariable("CGO_ENABLED", "1");
    const is_msvc = target.result.os.tag == .windows and target.result.abi == .msvc;
    // Different cross-builds must not overwrite one another's compiler wrappers.
    const wrapper_dir: std.Build.LazyPath = .{ .cwd_relative = toolCachePath(b, &.{ "wrapper", target_triple }) };
    std.Io.Dir.cwd().createDirPath(b.graph.io, sourcePath(b, wrapper_dir)) catch @panic("Failed to create compiler wrapper directory");
    go_cmd.setEnvironmentVariable("PATH", b.fmt("{s}{c}{s}", .{
        sourcePath(b, wrapper_dir),
        std.fs.path.delimiter,
        b.graph.environ_map.get("PATH") orelse "",
    }));
    const is_win_host = b.graph.host.result.os.tag == .windows;
    if (is_win_host) {
        const wrapper = b.addExecutable(.{
            .name = "zig-cc-wrapper",
            .root_module = b.createModule(.{
                .root_source_file = b.path("src/impl/golibs/tools/zig-cc-wrapper.zig"),
                .target = b.graph.host,
                .optimize = .small,
            }),
        });
        const copies = b.addUpdateSourceFiles();
        const wrapper_subdir = b.pathJoin(&.{ ".zig-cache", "wrapper", target_triple });
        copies.addCopyFileToSource(wrapper.getEmittedBin(), b.pathJoin(&.{ wrapper_subdir, "ar.exe" }));
        if (is_msvc) copies.addCopyFileToSource(wrapper.getEmittedBin(), b.pathJoin(&.{ wrapper_subdir, "zig-cc-wrapper.exe" }));
        go_cmd.step.dependOn(&copies.step);
        go_cmd.setEnvironmentVariable("PORTWEAVER_ZIG", zig_exe);
    }
    if (is_msvc and is_win_host) {
        // CGO expects a native executable on Windows. Build a small host tool
        // to filter GCC-only flags without depending on a shell installation.
        const wrapper_path = b.pathJoin(&.{ sourcePath(b, wrapper_dir), "zig-cc-wrapper.exe" });
        go_cmd.setEnvironmentVariable("PORTWEAVER_ZIG", zig_exe);
        go_cmd.setEnvironmentVariable("PORTWEAVER_ZIG_TARGET", target_triple);
        go_cmd.setEnvironmentVariable("CC", b.fmt("\"{s}\" cc", .{wrapper_path}));
        go_cmd.setEnvironmentVariable("CXX", b.fmt("\"{s}\" c++", .{wrapper_path}));
        go_cmd.setEnvironmentVariable("AR", b.fmt("\"{s}\" ar", .{zig_exe}));
        go_cmd.setEnvironmentVariable("CGO_CFLAGS", applyCOptimizationCmd(b, optimize));
        go_cmd.setEnvironmentVariable("CGO_CXXFLAGS", applyCOptimizationCmd(b, optimize));
        go_cmd.setEnvironmentVariable("CGO_LDFLAGS", "");
    } else if (is_msvc) {
        // MSVC targets: Go CGO adds -mthreads and GOGCCFLAGS which Zig rejects.
        // Use bash wrapper scripts that filter out GCC-only flags.
        const cc_wrapper = createWrapperScript(b, wrapper_dir, "cc", zig_exe, target_triple, false, true) catch @panic("Failed to create CC wrapper");
        const cxx_wrapper = createWrapperScript(b, wrapper_dir, "c++", zig_exe, target_triple, true, true) catch @panic("Failed to create CXX wrapper");
        const ar_wrapper = createWrapperScript(b, wrapper_dir, "ar", zig_exe, null, false, false) catch @panic("Failed to create AR wrapper");
        go_cmd.setEnvironmentVariable("CC", wrapperCommand(b, cc_wrapper));
        go_cmd.setEnvironmentVariable("CXX", wrapperCommand(b, cxx_wrapper));
        go_cmd.setEnvironmentVariable("AR", std.fs.path.basename(sourcePath(b, ar_wrapper)));
        // MSVC doesn't support GCC-style -static / -Wl flags
        go_cmd.setEnvironmentVariable("CGO_CFLAGS", applyCOptimizationCmd(b, optimize));
        go_cmd.setEnvironmentVariable("CGO_CXXFLAGS", applyCOptimizationCmd(b, optimize));
        go_cmd.setEnvironmentVariable("CGO_LDFLAGS", "");
    } else if (is_win_host) {
        // Windows host compiling for non-MSVC target (e.g. linux-musl):
        // No GCC flag filtering is needed, and we can invoke zig directly without wrapper scripts.
        const cc_cmd = b.fmt("\"{s}\" cc -target {s}", .{ zig_exe, target_triple });
        const cxx_cmd = b.fmt("\"{s}\" c++ -target {s}", .{ zig_exe, target_triple });
        const ar_cmd = b.fmt("\"{s}\" ar", .{zig_exe});
        go_cmd.setEnvironmentVariable("CC", cc_cmd);
        go_cmd.setEnvironmentVariable("CXX", cxx_cmd);
        go_cmd.setEnvironmentVariable("AR", ar_cmd);
        go_cmd.setEnvironmentVariable("CGO_CFLAGS", b.fmt("-static {s}", .{applyCOptimizationCmd(b, optimize)}));
        go_cmd.setEnvironmentVariable("CGO_CXXFLAGS", b.fmt("-static {s}", .{applyCOptimizationCmd(b, optimize)}));
        go_cmd.setEnvironmentVariable("CGO_LDFLAGS", b.fmt("-static {s}", .{applyLinkOptimizationCmd(b, optimize)}));
    } else {
        // Non-MSVC targets on non-Windows host (e.g. compiling on Linux):
        // Use wrapper scripts.
        const cc_wrapper = createWrapperScript(b, wrapper_dir, "cc", zig_exe, target_triple, false, false) catch @panic("Failed to create CC wrapper");
        const cxx_wrapper = createWrapperScript(b, wrapper_dir, "c++", zig_exe, target_triple, true, false) catch @panic("Failed to create CXX wrapper");
        const ar_wrapper = createWrapperScript(b, wrapper_dir, "ar", zig_exe, null, false, false) catch @panic("Failed to create AR wrapper");
        go_cmd.setEnvironmentVariable("CC", wrapperCommand(b, cc_wrapper));
        go_cmd.setEnvironmentVariable("CXX", wrapperCommand(b, cxx_wrapper));
        go_cmd.setEnvironmentVariable("AR", std.fs.path.basename(sourcePath(b, ar_wrapper)));
        const sdk_cflags = macosSdkCflags(b, target);
        go_cmd.setEnvironmentVariable("CGO_CFLAGS", b.fmt("{s}-static {s}", .{ sdk_cflags, applyCOptimizationCmd(b, optimize) }));
        go_cmd.setEnvironmentVariable("CGO_CXXFLAGS", b.fmt("{s}-static {s}", .{ sdk_cflags, applyCOptimizationCmd(b, optimize) }));
        go_cmd.setEnvironmentVariable("CGO_LDFLAGS", b.fmt("-static {s}", .{applyLinkOptimizationCmd(b, optimize)}));
    }
    return &go_cmd.step;
}

fn goCArchiveSupported(os_tag: std.Target.Os.Tag, arch_tag: std.Target.Cpu.Arch) bool {
    return switch (os_tag) {
        .linux => switch (arch_tag) {
            .x86,
            .x86_64,
            .arm,
            .aarch64,
            .loongarch64,
            .powerpc64,
            .powerpc64le,
            .riscv64,
            .s390x,
            => true,
            else => false,
        },
        else => true,
    };
}

const LibResult = struct { step: *std.Build.Step, dir: std.Build.LazyPath, libname: []const u8, libfilename: []const u8 };
const RatholeLibResult = struct { archive: LibResult, root: std.Build.LazyPath };

fn ratholeRustTarget(target: std.Build.ResolvedTarget) ?[]const u8 {
    // Rust's MSVC archive must not be linked against Zig's GNU Windows CRT.
    if (target.result.os.tag == .windows and target.result.abi != .msvc) return null;
    const arch = target.result.cpu.arch;
    const os = target.result.os.tag;
    const musl = target.result.abi.isMusl();
    return switch (os) {
        .windows => switch (arch) {
            .x86 => "i686-pc-windows-msvc",
            .x86_64 => "x86_64-pc-windows-msvc",
            .aarch64 => "aarch64-pc-windows-msvc",
            else => null,
        },
        .linux => switch (arch) {
            .x86 => if (musl) "i686-unknown-linux-musl" else "i686-unknown-linux-gnu",
            .x86_64 => if (musl) "x86_64-unknown-linux-musl" else "x86_64-unknown-linux-gnu",
            .aarch64 => if (musl) "aarch64-unknown-linux-musl" else "aarch64-unknown-linux-gnu",
            .arm => switch (target.result.abi) {
                .musleabi => "arm-unknown-linux-musleabi",
                .musleabihf => "armv7-unknown-linux-musleabihf",
                .gnueabi => "arm-unknown-linux-gnueabi",
                .gnueabihf => "armv7-unknown-linux-gnueabihf",
                else => null,
            },
            .loongarch64 => if (musl) "loongarch64-unknown-linux-musl" else "loongarch64-unknown-linux-gnu",
            .riscv64 => if (musl) "riscv64gc-unknown-linux-musl" else "riscv64gc-unknown-linux-gnu",
            else => null,
        },
        .macos => switch (arch) {
            .x86_64 => "x86_64-apple-darwin",
            .aarch64 => "aarch64-apple-darwin",
            else => null,
        },
        else => null,
    };
}

fn addRatholeLibrary(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
) RatholeLibResult {
    const rust_target = ratholeRustTarget(target) orelse {
        return .{
            .archive = .{
                .step = &b.addFail("Rathole static embedding is not supported for this target; on Windows use -Dtarget=x86_64-windows-msvc; otherwise disable Rathole or choose a supported Rust target").step,
                .dir = b.path("."),
                .libname = "rathole",
                .libfilename = "librathole.a",
            },
            .root = b.path("."),
        };
    };
    const rathole_dep = b.lazyDependency("rathole", .{}) orelse {
        return .{
            .archive = .{
                .step = &b.addFail("Rathole dependency is being fetched; rerun Zig after it is available").step,
                .dir = b.path("."),
                .libname = "rathole",
                .libfilename = "librathole.a",
            },
            .root = b.path("."),
        };
    };
    const profile_name = if (optimize == .small) "minimal" else "debug";
    const libfilename = if (target.result.os.tag == .windows) "rathole.lib" else "librathole.a";
    const cargo_cmd = b.addSystemCommand(&.{
        "cargo",
        "build",
        "--manifest-path",
        "Cargo.toml",
        "--lib",
        "--no-default-features",
        "--features",
        "client,server,noise,embedded-ffi",
        "--target",
        rust_target,
    });
    if (optimize == .small) cargo_cmd.addArgs(&.{ "--profile", "minimal" });
    cargo_cmd.addArg("--target-dir");
    // Cargo owns its target directory. Registering it as a Run output causes Zig
    // 0.16 to emit a spurious "failed command" diagnostic after a successful build.
    const cargo_target_dir_path = std.fs.path.resolve(b.allocator, &.{
        b.root.toString(b.allocator) catch @panic("OOM"),
        toolCachePath(b, &.{}),
        "rathole-target",
    }) catch @panic("Failed to determine Rathole target directory");
    const cargo_target_dir: std.Build.LazyPath = .{ .cwd_relative = cargo_target_dir_path };
    cargo_cmd.addArg(cargo_target_dir_path);
    cargo_cmd.setCwd(rathole_dep.path(""));
    cargo_cmd.setEnvironmentVariable("CARGO_TERM_COLOR", "never");

    return .{
        .archive = .{
            .step = &cargo_cmd.step,
            .dir = cargo_target_dir.join(b.allocator, b.fmt("{s}/{s}", .{ rust_target, profile_name })) catch @panic("Failed to determine Rathole archive directory"),
            .libname = "rathole",
            .libfilename = libfilename,
        },
        .root = rathole_dep.path(""),
    };
}

fn linkRatholeLibrary(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    rathole: RatholeLibResult,
    module: *std.Build.Module,
    step: *std.Build.Step,
) void {
    if (target.result.os.tag == .windows) {
        module.linkSystemLibrary("bcrypt", .{});
    }
    module.addIncludePath(rathole.root.join(b.allocator, "include") catch @panic("Failed to get Rathole include path"));
    module.addObjectFile(rathole.archive.dir.join(b.allocator, rathole.archive.libfilename) catch @panic("Failed to get Rathole archive path"));
    step.dependOn(rathole.archive.step);
}

fn addCombinedGoLib(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    frpc: bool,
    ddns: bool,
    frps: bool,
    frpc_dashboard: bool,
    frps_dashboard: bool,
) LibResult {
    // Determine build tags based on feature flags
    // Handle all possible combinations of frpc, ddns, and frps

    if (!frpc and !ddns and !frps) {
        @panic("At least one of frpc, ddns, or frps must be true when calling addCombinedGoLib");
    }

    // Build tag lists dynamically based on feature flags
    var tag_parts: std.ArrayList([]const u8) = .empty;
    defer tag_parts.deinit(b.allocator);
    tag_parts.append(b.allocator, "noweb") catch @panic("OOM");
    if (frpc) {
        tag_parts.append(b.allocator, "libfrpc") catch @panic("OOM");
    }
    if (ddns) {
        tag_parts.append(b.allocator, "libddns") catch @panic("OOM");
    }
    if (frps) {
        tag_parts.append(b.allocator, "libfrps") catch @panic("OOM");
    }
    if (frpc_dashboard) {
        tag_parts.append(b.allocator, "libfrpc_dashboard") catch @panic("OOM");
    }
    if (frps_dashboard) {
        tag_parts.append(b.allocator, "libfrps_dashboard") catch @panic("OOM");
    }

    const tags = std.mem.join(b.allocator, ",", tag_parts.items) catch @panic("OOM");
    defer b.allocator.free(tags);
    const tags_dir = std.mem.join(b.allocator, "-", tag_parts.items) catch @panic("OOM");
    defer b.allocator.free(tags_dir);

    // Use architecture- and feature-specific output directory for parallel build support
    const target_triple = target.result.linuxTriple(b.allocator) catch @panic("Failed to get target triple");
    const arch_dir = b.fmt("src/impl/golibs/dist/{s}/{s}", .{ target_triple, tags_dir });
    const filename = if (target.result.os.tag == .windows) "golibs.lib" else "libgolibs.a";
    // Output path is relative to the Go working directory (src/impl/golibs)
    const output_path = b.fmt("dist/{s}/{s}/{s}", .{ target_triple, tags_dir, filename });

    // Ensure output directory exists (at build script parse time)
    std.Io.Dir.cwd().createDirPath(b.graph.io, arch_dir) catch {};

    const go_step = addGoLibrary(b, target, optimize, output_path, tags);
    // Go's Windows ARM64 archive index is not understood by lld-link. Rebuild
    // it after Go finishes rather than enumerating not-yet-generated objects.
    const link_step = if (target.result.os.tag == .windows and target.result.cpu.arch == .aarch64) blk: {
        const reindex = b.addSystemCommand(&.{ b.graph.zig_exe, "ar", "s", sourcePath(b, b.path(b.pathJoin(&.{ arch_dir, filename }))) });
        reindex.step.dependOn(go_step);
        break :blk &reindex.step;
    } else go_step;
    return .{
        .step = link_step,
        .dir = b.path(arch_dir),
        .libname = "golibs",
        .libfilename = filename,
    };
}

const ForwardBackend = enum { libuv, asio, io_uring };

const LibUringResult = struct {
    lib: *std.Build.Step.Compile,
    compat_h: *std.Build.Step.ConfigHeader,
    version_h: *std.Build.Step.ConfigHeader,
};

fn addLiburing(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
) ?LibUringResult {
    const liburing_dep = b.lazyDependency("liburing", .{}) orelse return null;
    const is_mips = switch (target.result.cpu.arch) {
        .mips, .mipsel, .mips64, .mips64el => true,
        else => false,
    };
    const lib = b.addLibrary(.{
        .name = "uring",
        .linkage = .static,
        .root_module = b.createModule(.{
            .link_libc = true,
            .target = target,
            .optimize = optimize,
            .pic = if (is_mips) true else null,
        }),
    });

    const compat_h = b.addConfigHeader(.{
        .style = .{ .cmake = b.path("src/impl/app_forward/forwarder/impl_io_uring/compat.h.in") },
        .include_path = "liburing/compat.h",
    }, .{});
    lib.root_module.addConfigHeader(compat_h);

    const version_h = b.addConfigHeader(.{
        .style = .{ .cmake = b.path("src/impl/app_forward/forwarder/impl_io_uring/io_uring_version.h.in") },
        .include_path = "liburing/io_uring_version.h",
    }, .{
        .IO_URING_VERSION_MAJOR = 2,
        .IO_URING_VERSION_MINOR = 15,
    });
    lib.root_module.addConfigHeader(version_h);

    lib.root_module.addCSourceFiles(.{
        .root = liburing_dep.path(""),
        .files = &.{
            "src/setup.c",
            "src/queue.c",
            "src/register.c",
            "src/syscall.c",
        },
        .flags = &.{ "-D_GNU_SOURCE", "-D_LARGEFILE_SOURCE", "-D_FILE_OFFSET_BITS=64" },
    });
    lib.root_module.addIncludePath(liburing_dep.path("src/include"));
    lib.root_module.addIncludePath(liburing_dep.path("src"));
    return .{
        .lib = lib,
        .compat_h = compat_h,
        .version_h = version_h,
    };
}

fn addForwarderBackend(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    backend: ForwardBackend,
    root_module: *std.Build.Module,
    test_hooks: bool,
) void {
    root_module.addIncludePath(b.path("src/impl/app_forward/forwarder"));
    if (target.result.os.tag != .windows) {
        root_module.addCSourceFile(.{ .file = b.path("src/process_wake.c") });
    }
    root_module.addCSourceFile(.{
        .file = b.path("src/impl/app_forward/forwarder/udp_budget.c"),
        .flags = if (test_hooks) &.{"-DPORTWEAVER_TEST"} else &.{},
    });

    switch (backend) {
        .libuv => {
            const libuv_dep = b.dependency("libuv", .{});
            const uv = addLibuv(b, target, optimize);
            root_module.linkLibrary(uv);
            root_module.addIncludePath(libuv_dep.path("include"));
            root_module.addIncludePath(libuv_dep.path("src"));
            root_module.addCSourceFile(.{
                .file = b.path("src/impl/app_forward/forwarder/impl_libuv/runtime.c"),
                .flags = if (optimize == .debug) &.{"-DDEBUG"} else &.{},
            });
            root_module.addCSourceFile(.{
                .file = b.path("src/impl/app_forward/forwarder/impl_libuv/tcp_forwarder.c"),
                .flags = if (test_hooks and optimize == .debug)
                    &.{ "-DDEBUG", "-DPORTWEAVER_TEST" }
                else if (test_hooks)
                    &.{"-DPORTWEAVER_TEST"}
                else if (optimize == .debug)
                    &.{"-DDEBUG"}
                else
                    &.{},
            });
            root_module.addCSourceFile(.{
                .file = b.path("src/impl/app_forward/forwarder/impl_libuv/udp_forwarder.c"),
                .flags = if (optimize == .debug) &.{"-DDEBUG"} else &.{},
            });
            root_module.addCSourceFile(.{
                .file = b.path("src/impl/file_watcher.c"),
                .flags = if (optimize == .debug) &.{"-DDEBUG"} else &.{},
            });
        },
        .asio => {
            const libuv_dep = b.dependency("libuv", .{});
            const uv = addLibuv(b, target, optimize);
            root_module.linkLibrary(uv);
            root_module.addIncludePath(libuv_dep.path("include"));
            root_module.addIncludePath(libuv_dep.path("src"));
            const asio_dep = b.dependency("asio", .{});
            root_module.addIncludePath(asio_dep.path("include"));
            root_module.addCSourceFile(.{
                .file = b.path("src/impl/app_forward/forwarder/impl_asio/runtime.cpp"),
                .flags = if (optimize == .debug) &.{ "-std=c++17", "-DDEBUG" } else &.{"-std=c++17"},
            });
            root_module.addCSourceFile(.{
                .file = b.path("src/impl/app_forward/forwarder/impl_asio/tcp_forwarder.cpp"),
                .flags = if (test_hooks and optimize == .debug)
                    &.{ "-std=c++17", "-DDEBUG", "-DPORTWEAVER_TEST" }
                else if (test_hooks)
                    &.{ "-std=c++17", "-DPORTWEAVER_TEST" }
                else if (optimize == .debug)
                    &.{ "-std=c++17", "-DDEBUG" }
                else
                    &.{"-std=c++17"},
            });
            root_module.addCSourceFile(.{
                .file = b.path("src/impl/app_forward/forwarder/impl_asio/udp_forwarder.cpp"),
                .flags = if (optimize == .debug) &.{ "-std=c++17", "-DDEBUG" } else &.{"-std=c++17"},
            });
            root_module.addCSourceFile(.{
                .file = b.path("src/impl/file_watcher.c"),
                .flags = if (optimize == .debug) &.{"-DDEBUG"} else &.{},
            });
            root_module.linkSystemLibrary("c++", .{});
            if (target.result.os.tag == .windows) {
                root_module.linkSystemLibrary("ws2_32", .{});
                root_module.linkSystemLibrary("mswsock", .{});
            }
        },
        .io_uring => {
            if (target.result.os.tag != .linux) {
                @panic("io_uring backend requires Linux target. Use -Dforward_backend=libuv or asio for non-Linux targets.");
            }
            // The configuration file watcher remains libuv-based; only the
            // application-layer forwarding executor is replaced by io_uring.
            const libuv_dep = b.dependency("libuv", .{});
            const uv = addLibuv(b, target, optimize);
            root_module.linkLibrary(uv);
            root_module.addIncludePath(libuv_dep.path("include"));
            root_module.addIncludePath(libuv_dep.path("src"));
            root_module.addCSourceFile(.{
                .file = b.path("src/impl/file_watcher.c"),
                .flags = if (optimize == .debug) &.{"-DDEBUG"} else &.{},
            });
            const liburing_dep = b.lazyDependency("liburing", .{}) orelse return;
            const uring_res = addLiburing(b, target, optimize) orelse return;
            root_module.linkLibrary(uring_res.lib);
            root_module.addConfigHeader(uring_res.compat_h);
            root_module.addConfigHeader(uring_res.version_h);
            root_module.addIncludePath(liburing_dep.path("src/include"));
            root_module.addCSourceFile(.{
                .file = b.path("src/impl/app_forward/forwarder/impl_io_uring/runtime.c"),
                .flags = if (optimize == .debug) &.{ "-DDEBUG", "-D_GNU_SOURCE" } else &.{"-D_GNU_SOURCE"},
            });
            root_module.addCSourceFile(.{
                .file = b.path("src/impl/app_forward/forwarder/impl_io_uring/tcp_forwarder.c"),
                .flags = if (test_hooks and optimize == .debug)
                    &.{ "-DDEBUG", "-D_GNU_SOURCE", "-DPORTWEAVER_TEST" }
                else if (test_hooks)
                    &.{ "-D_GNU_SOURCE", "-DPORTWEAVER_TEST" }
                else if (optimize == .debug)
                    &.{ "-DDEBUG", "-D_GNU_SOURCE" }
                else
                    &.{"-D_GNU_SOURCE"},
            });
            root_module.addCSourceFile(.{
                .file = b.path("src/impl/app_forward/forwarder/impl_io_uring/udp_forwarder.c"),
                .flags = if (optimize == .debug) &.{ "-DDEBUG", "-D_GNU_SOURCE" } else &.{"-D_GNU_SOURCE"},
            });
        },
    }
}
// Although this function looks imperative, it does not perform the build
// directly and instead it mutates the build graph (`b`) that will be then
// executed by an external runner. The functions in `std.Build` implement a DSL
// for defining build steps and express dependencies between them, allowing the
// build runner to parallelize the build automatically (and the cache system to
// know when a step doesn't need to be re-run).
fn addCBindings(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, root: *std.Build.Module, go_step: ?*std.Build.Step, rathole: bool, uci: bool, ubus: bool) void {
    const Binding = struct { name: []const u8, header: []const u8 };
    const bindings = [_]Binding{
        .{ .name = "c_forwarder", .header = "#include <forwarder.h>\n" },
        .{ .name = "c_uci", .header = "#include <uci.h>\n" },
        // Avoid translate-c synthesizing a blob_attr.data method that collides
        // with its flexible-array accessor. Only inline helpers are renamed.
        .{ .name = "c_ubus", .header = "#define blob_data portweaver_blob_payload\n#define blobmsg_data portweaver_blobmsg_payload\n#include <posix_missing_fix.h>\n#include <libubox/blobmsg_json.h>\n#include <libubox/uloop.h>\n#include <libubus.h>\n" },
        .{ .name = "c_nftables", .header = "#include <libnftables.h>\n" },
        .{ .name = "c_golibs", .header = if (target.result.os.tag == .windows) "#include <golibs.h>\n" else "#include <libgolibs.h>\n" },
        .{ .name = "c_rathole", .header = "#include <rathole.h>\n" },
    };
    for (bindings) |binding| {
        const is_go = std.mem.eql(u8, binding.name, "c_golibs");
        if (go_step == null and is_go) continue;
        if (!rathole and std.mem.eql(u8, binding.name, "c_rathole")) continue;
        if (!uci and std.mem.eql(u8, binding.name, "c_uci")) continue;
        if (!ubus and std.mem.eql(u8, binding.name, "c_ubus")) continue;
        const header = b.addWriteFiles().add(b.fmt("{s}.h", .{binding.name}), binding.header);
        const translate = b.addTranslateC(.{ .root_source_file = header, .target = target, .optimize = optimize });
        // Go emits its C header alongside the archive; translation must wait for it.
        if (is_go) translate.step.dependOn(go_step.?);
        translate.include_dirs.appendSlice(b.allocator, root.include_dirs.items) catch @panic("OOM");
        for (root.include_dirs.items) |include| switch (include) {
            .path, .path_system, .path_after, .framework_path, .framework_path_system, .embed_path => |path| path.addStepDependencies(&translate.step),
            .config_header_step => |config| translate.step.dependOn(&config.step),
            .other_step => |compile| {
                compile.getEmittedIncludeTree().addStepDependencies(&translate.step);
                translate.step.dependOn(&compile.step);
            },
        };
        root.addImport(binding.name, translate.createModule());
    }
}

const frp_dashboard_release_tag = "v0.72.1-embed";
const frpc_dashboard_zip_sha256 = "99a1af2cec693df1229e685924331da579fb23a547deac738ad85d458111e996";
const frps_dashboard_zip_sha256 = "62065127012741dd5b916110be9d6bc807031a0362c64efea8260c5e7ee8aa7b";

fn fileSha256Matches(b: *std.Build, path: []const u8, expected_hex: []const u8) bool {
    const data = std.Io.Dir.cwd().readFileAlloc(b.graph.io, path, b.allocator, .limited(32 * 1024 * 1024)) catch return false;
    defer b.allocator.free(data);
    var digest: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
    const actual_hex = std.fmt.bytesToHex(digest, .lower);
    return std.mem.eql(u8, &actual_hex, expected_hex);
}

fn ensureDashboardArchive(b: *std.Build, role: []const u8, expected_sha256: []const u8) []const u8 {
    const asset_name = b.fmt("{s}-dashboard.zip", .{role});
    const cache_dir = toolCachePath(b, &.{"dashboard-assets"});
    const cached_path = b.pathJoin(&.{ cache_dir, asset_name });

    if (fileSha256Matches(b, cached_path, expected_sha256)) {
        std.debug.print("Using cached dashboard archive: {s}\n", .{cached_path});
        return cached_path;
    }

    std.Io.Dir.cwd().createDirPath(b.graph.io, cache_dir) catch @panic("Failed to create dashboard asset cache directory");
    std.Io.Dir.cwd().deleteFile(b.graph.io, cached_path) catch {};

    const url = b.fmt(
        "https://github.com/LazuliKao/frp/releases/download/{s}/{s}",
        .{ frp_dashboard_release_tag, asset_name },
    );
    std.debug.print("Downloading {s} from {s}...\n", .{ asset_name, url });
    downloadFileWithFallback(b, b.graph.host.result.os.tag, url, cached_path);

    if (!fileSha256Matches(b, cached_path, expected_sha256)) {
        std.Io.Dir.cwd().deleteFile(b.graph.io, cached_path) catch {};
        std.process.fatal(
            "SHA-256 mismatch for downloaded dashboard archive '{s}' (expected {s}).",
            .{ asset_name, expected_sha256 },
        );
    }
    return cached_path;
}

fn createDashboardAssetsModule(
    b: *std.Build,
    role: []const u8,
    enabled: bool,
    zip_path_opt: ?[]const u8,
    expected_sha256: []const u8,
) *std.Build.Module {
    const wf = b.addWriteFiles();
    if (!enabled) {
        const src = wf.add(b.fmt("{s}_dashboard_assets.zig", .{role}), "pub const data: []const u8 = &.{};\n");
        return b.createModule(.{ .root_source_file = src });
    }
    const zip_path = if (zip_path_opt) |override| blk: {
        if (!pathExists(b, override)) {
            std.process.fatal("Dashboard archive not found for {s}: '{s}'", .{ role, override });
        }
        break :blk override;
    } else ensureDashboardArchive(b, role, expected_sha256);

    const asset_name = b.fmt("{s}-dashboard.zip", .{role});
    _ = wf.addCopyFile(.{ .cwd_relative = zip_path }, asset_name);
    const src = wf.add(
        b.fmt("{s}_dashboard_assets.zig", .{role}),
        b.fmt("pub const data: []const u8 = @embedFile(\"{s}\");\n", .{asset_name}),
    );
    return b.createModule(.{ .root_source_file = src });
}

pub fn build(b: *std.Build) void {
    // Discovery, downloads, and wrapper generation have configure-time side effects.
    b.graph.poisonCache();
    const options = b.addOptions();

    const uci = b.option(bool, "uci", "UCI Mode") orelse false;
    options.addOption(bool, "uci_mode", uci);
    options.addOption(bool, "test_libuci", b.option(bool, "test-libuci", "Run ownership tests with target libuci installed") orelse false);

    const ubus = b.option(bool, "ubus", "Ubus Support") orelse false;
    options.addOption(bool, "ubus_mode", ubus);

    const frpc = b.option(bool, "frpc", "FRP Client Support") orelse false;
    options.addOption(bool, "frpc_mode", frpc);

    const ddns = b.option(bool, "ddns", "DDNS Support") orelse false;
    options.addOption(bool, "ddns_mode", ddns);

    const frps = b.option(bool, "frps", "FRP Server Support") orelse false;
    options.addOption(bool, "frps_mode", frps);

    const frpc_dashboard = b.option(bool, "frpc_dashboard", "Embed FRPC Dashboard web assets") orelse false;
    options.addOption(bool, "frpc_dashboard_mode", frpc_dashboard);

    const frps_dashboard = b.option(bool, "frps_dashboard", "Embed FRPS Dashboard web assets") orelse false;
    options.addOption(bool, "frps_dashboard_mode", frps_dashboard);

    const frpc_dashboard_zip = b.option([]const u8, "frpc_dashboard_zip", "Path to Store-mode frpc-dashboard.zip");
    const frps_dashboard_zip = b.option([]const u8, "frps_dashboard_zip", "Path to Store-mode frps-dashboard.zip");

    if (frpc_dashboard and !frpc) {
        std.process.fatal("-Dfrpc_dashboard=true requires -Dfrpc=true.", .{});
    }
    if (frps_dashboard and !frps) {
        std.process.fatal("-Dfrps_dashboard=true requires -Dfrps=true.", .{});
    }

    const rathole_client = b.option(bool, "rathole_client", "Rathole Client Support") orelse false;
    options.addOption(bool, "rathole_client_mode", rathole_client);

    const rathole_server = b.option(bool, "rathole_server", "Rathole Server Support") orelse false;
    options.addOption(bool, "rathole_server_mode", rathole_server);

    const nftables = b.option(bool, "nftables", "nftables Support") orelse false;
    options.addOption(bool, "nftables_mode", nftables);

    const wol = b.option(bool, "wol", "Wake-on-LAN Support") orelse false;
    options.addOption(bool, "wol_mode", wol);

    const upx = b.option(bool, "upx", "Compress executable with UPX (auto-downloads if not cached)") orelse false;

    const forward_backend = b.option(ForwardBackend, "forward_backend", "Forwarding backend (libuv, asio or io_uring)") orelse .libuv;
    options.addOption(ForwardBackend, "forward_backend", forward_backend);
    const test_filter = b.option([]const u8, "test-filter", "Run only tests matching this name");

    const options_mod = options.createModule();

    // Standard target options allow the person running `zig build` to choose
    // what target to build for. Here we set the default to x86_64-linux-musl
    // for OpenWrt compatibility, but can be overridden.
    const target = b.standardTargetOptions(.{
        // .default_target = .{
        //     .cpu_arch = .x86_64,
        //     .os_tag = .linux,
        //     .abi = .musl,
        // },
    });
    // Standard optimization options allow the person running `zig build` to select
    // between debug, safe, fast, and small. Here we do not
    // set a preferred release mode, allowing the user to decide how to optimize.
    const optimize = b.standardOptimizeOption(.{});
    // It's also possible to define more custom flags to toggle optional features
    // of this build script using `b.option()`. All defined flags (including
    // target and optimize options) will be listed when running `zig build --help`
    // in this directory.
    const rathole = if (rathole_client or rathole_server)
        addRatholeLibrary(b, target, optimize)
    else
        null;
    const frpc_assets_mod = createDashboardAssetsModule(b, "frpc", frpc_dashboard, frpc_dashboard_zip, frpc_dashboard_zip_sha256);
    const frps_assets_mod = createDashboardAssetsModule(b, "frps", frps_dashboard, frps_dashboard_zip, frps_dashboard_zip_sha256);
    const golibs = if (frpc or ddns or frps)
        addCombinedGoLib(b, target, optimize, frpc, ddns, frps, frpc_dashboard, frps_dashboard)
    else
        null;

    // This creates a module, which represents a collection of source files alongside
    // some compilation options, such as optimization mode and linked system libraries.
    // Zig modules are the preferred way of making Zig code available to consumers.
    // addModule defines a module that we intend to make available for importing
    // to our consumers. We must give it a name because a Zig package can expose
    // multiple modules and consumers will need to be able to specify which
    // module they want to access.
    const mod = b.addModule("PortWeaver", .{
        // The root source file is the "entry point" of this module. Users of
        // this module will only be able to access public declarations contained
        // in this file, which means that if you have declarations that you
        // intend to expose to consumers that were defined in other files part
        // of this module, you will have to make sure to re-export them from
        // the root file.
        .root_source_file = b.path("src/main.zig"),
        // Later on we'll use this module as the root module of a test executable
        // which requires us to specify a target.
        .target = target,
    });

    if (optimize == .small and target.result.os.tag != .windows) {
        mod.unwind_tables = .none;
    }
    mod.addImport("build_options", options_mod);
    mod.addImport("frpc_dashboard_assets", frpc_assets_mod);
    mod.addImport("frps_dashboard_assets", frps_assets_mod);

    // Here we define an executable. An executable needs to have a root module
    // which needs to expose a `main` function. While we could add a main function
    // to the module defined above, it's sometimes preferable to split business
    // logic and the CLI into two separate modules.
    //
    // If your goal is to create a Zig library for others to use, consider if
    // it might benefit from also exposing a CLI tool. A parser library for a
    // data serialization format could also bundle a CLI syntax checker, for example.
    //
    // If instead your goal is to create an executable, consider if users might
    // be interested in also being able to embed the core functionality of your
    // program in their own executable in order to avoid the overhead involved in
    // subprocessing your CLI tool.
    //
    // If neither case applies to you, feel free to delete the declaration you
    // don't need and to put everything under a single module.
    const exe = b.addExecutable(.{
        .name = "portweaver",
        .root_module = b.createModule(.{
            .link_libc = true,
            // b.createModule defines a new module just like b.addModule but,
            // unlike b.addModule, it does not expose the module to consumers of
            // this package, which is why in this case we don't have to give it a name.
            .root_source_file = b.path("src/main.zig"),
            // Target and optimization levels must be explicitly wired in when
            // defining an executable or library (in the root module), and you
            // can also hardcode a specific target for an executable or library
            // definition if desireable (e.g. firmware for embedded devices).
            .target = target,
            .optimize = optimize,
            // List of modules available for import in source files part of the
            // root module.
            .imports = &.{
                // Here "PortWeaver" is the name you will use in your source code to
                // import this module (e.g. `@import("PortWeaver")`). The name is
                // repeated because you are allowed to rename your imports, which
                // can be extremely useful in case of collisions (which can happen
                // importing modules from different packages).
                .{ .name = "portweaver", .module = mod },
                .{ .name = "build_options", .module = options_mod },
                .{ .name = "frpc_dashboard_assets", .module = frpc_assets_mod },
                .{ .name = "frps_dashboard_assets", .module = frps_assets_mod },
            },
        }),
    });

    // Build and link combined Go library (FRP, DDNS, and FRPS) when any feature is enabled
    if (golibs) |libgolibs_build_step| {

        // Add combined library header file path
        exe.root_module.addIncludePath(libgolibs_build_step.dir);

        const libgolibs_path = libgolibs_build_step.dir.join(b.allocator, libgolibs_build_step.libfilename) catch @panic("Failed to get path for combined Go library");
        exe.root_module.addObjectFile(libgolibs_path);

        // Ensure libgolibs is built before the executable
        exe.step.dependOn(libgolibs_build_step.step);
    }

    if (rathole) |rathole_lib| {
        linkRatholeLibrary(b, target, rathole_lib, exe.root_module, &exe.step);
    }

    // Add C/C++ forwarder implementation (selected via -Dforward_backend)
    addForwarderBackend(b, target, optimize, forward_backend, exe.root_module, false);

    // Add C include paths for UCI library headers
    exe.root_module.addIncludePath(b.path("deps/uci"));
    // Add C include paths for Ubus library headers
    exe.root_module.addIncludePath(b.path("deps/fix"));
    exe.root_module.addIncludePath(b.path("deps/openwrt-tools"));
    exe.root_module.addIncludePath(b.path("deps/ubus"));
    exe.root_module.addIncludePath(b.path("deps/nftables"));

    if (target.result.os.tag == .windows) {
        exe.root_module.linkSystemLibrary("ws2_32", .{});
        exe.root_module.linkSystemLibrary("advapi32", .{});
        exe.root_module.linkSystemLibrary("user32", .{});
        exe.root_module.linkSystemLibrary("shell32", .{});
        exe.root_module.linkSystemLibrary("iphlpapi", .{});
        exe.root_module.linkSystemLibrary("dbghelp", .{});
        exe.root_module.linkSystemLibrary("ole32", .{});
        exe.root_module.linkSystemLibrary("userenv", .{});
        exe.root_module.linkSystemLibrary("psapi", .{});
    }

    if (target.result.os.tag == .macos) {
        exe.root_module.linkFramework("CoreFoundation", .{});
        exe.root_module.linkFramework("Security", .{});
        exe.root_module.linkFramework("IOKit", .{});
    }
    if (target.result.os.tag == .macos or target.result.os.tag == .linux) {
        exe.root_module.linkSystemLibrary("resolv", .{ .search_strategy = .mode_first });
    }

    exe.linkage = .dynamic;
    applyLinkOptimization(b, target, exe, optimize);

    // This declares intent for the executable to be installed into the
    // install prefix when running `zig build` (i.e. when executing the default
    // step). By default the install prefix is `zig-out/` but can be overridden
    // by passing `--prefix` or `-p`.
    if (upx) {
        // Chain: compile → install artifact → UPX compress → install step
        if (ensureUpx(b)) |upx_bin| {
            const install_artifact = b.addInstallArtifact(exe, .{});
            const upx_cmd = b.addSystemCommand(&.{ upx_bin, "--best" });
            upx_cmd.addFileArg(b.graph.path(.install_bin, exe.out_filename));
            upx_cmd.step.dependOn(&install_artifact.step);
            b.getInstallStep().dependOn(&upx_cmd.step);
        } else {
            @panic("UPX requested (-Dupx=true) but not available for this host platform");
        }
    } else {
        b.installArtifact(exe);
    }

    // This creates a top level step. Top level steps have a name and can be
    // invoked by name when running `zig build` (e.g. `zig build run`).
    // This will evaluate the `run` step rather than the default step.
    // For a top level step to actually do something, it must depend on other
    // steps (e.g. a Run step, as we will see in a moment).
    const run_step = b.step("run", "Run the app");

    // This creates a RunArtifact step in the build graph. A RunArtifact step
    // invokes an executable compiled by Zig. Steps will only be executed by the
    // runner if invoked directly by the user (in the case of top level steps)
    // or if another step depends on it, so it's up to you to define when and
    // how this Run step will be executed. In our case we want to run it when
    // the user runs `zig build run`, so we create a dependency link.
    const run_cmd = b.addRunArtifact(exe);
    run_step.dependOn(&run_cmd.step);

    // By making the run step depend on the default step, it will be run from the
    // installation directory rather than directly from within the cache directory.
    run_cmd.step.dependOn(b.getInstallStep());

    // This allows the user to pass arguments to the application in the build
    // command itself, like this: `zig build run -- arg1 arg2 etc`
    run_cmd.addPassthruArgs();

    // Creates an executable that will run `test` blocks from the provided module.
    // Here `mod` needs to define a target, which is why earlier we made sure to
    // set the releative field.
    const mod_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .link_libc = true,
            // The root source file is the "entry point" of this module. Users of
            // this module will only be able to access public declarations contained
            // in this file, which means that if you have declarations that you
            // intend to expose to consumers that were defined in other files part
            // of this module, you will have to make sure to re-export them from
            // the root file.
            .root_source_file = b.path("src/all_tests.zig"),
            // Later on we'll use this module as the root module of a test executable
            // which requires us to specify a target.
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "build_options", .module = options_mod },
                .{ .name = "frpc_dashboard_assets", .module = frpc_assets_mod },
                .{ .name = "frps_dashboard_assets", .module = frps_assets_mod },
            },
        }),
    });
    if (test_filter) |filter| mod_tests.filters = b.allocator.dupe([]const u8, &.{filter}) catch @panic("Out of memory");

    if (golibs) |libgolibs_build_step| {
        mod_tests.root_module.addIncludePath(libgolibs_build_step.dir);
        const libgolibs_path = libgolibs_build_step.dir.join(b.allocator, libgolibs_build_step.libfilename) catch @panic("Failed to get path for combined Go library");
        mod_tests.root_module.addObjectFile(libgolibs_path);
        mod_tests.step.dependOn(libgolibs_build_step.step);
    }
    if (rathole) |rathole_lib| {
        linkRatholeLibrary(b, target, rathole_lib, mod_tests.root_module, &mod_tests.step);
    }

    addForwarderBackend(b, target, optimize, forward_backend, mod_tests.root_module, true);
    mod_tests.root_module.addIncludePath(b.path("deps/uci"));
    mod_tests.root_module.addIncludePath(b.path("deps/fix"));
    mod_tests.root_module.addIncludePath(b.path("deps/openwrt-tools"));
    mod_tests.root_module.addIncludePath(b.path("deps/ubus"));
    mod_tests.root_module.addIncludePath(b.path("deps/nftables"));

    if (target.result.os.tag == .windows) {
        mod_tests.root_module.linkSystemLibrary("ws2_32", .{});
        mod_tests.root_module.linkSystemLibrary("advapi32", .{});
        mod_tests.root_module.linkSystemLibrary("user32", .{});
        mod_tests.root_module.linkSystemLibrary("shell32", .{});
        mod_tests.root_module.linkSystemLibrary("iphlpapi", .{});
        mod_tests.root_module.linkSystemLibrary("dbghelp", .{});
        mod_tests.root_module.linkSystemLibrary("ole32", .{});
        mod_tests.root_module.linkSystemLibrary("userenv", .{});
        mod_tests.root_module.linkSystemLibrary("psapi", .{});
    }

    if (target.result.os.tag == .macos) {
        mod_tests.root_module.linkFramework("CoreFoundation", .{});
        mod_tests.root_module.linkFramework("Security", .{});
        mod_tests.root_module.linkFramework("IOKit", .{});
    }

    if (target.result.os.tag == .macos or target.result.os.tag == .linux) {
        mod_tests.root_module.linkSystemLibrary("resolv", .{ .search_strategy = .mode_first });
    }

    // A run step that will run the test executable.
    const run_mod_tests = b.addRunArtifact(mod_tests);
    // Allow filtered integration tests to run against the actual target libraries.
    if (uci and target.result.os.tag == .linux) mod_tests.linkage = .dynamic;
    b.step("test-binary", "Install module tests for execution on the target").dependOn(&b.addInstallArtifact(mod_tests, .{ .dest_sub_path = "portweaver-tests" }).step);

    // Creates an executable that will run `test` blocks from the executable's
    // root module. Note that test executables only test one module at a time,
    // hence why we have to create two separate ones.
    const exe_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .link_libc = true,
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "portweaver", .module = mod },
                .{ .name = "build_options", .module = options_mod },
                .{ .name = "frpc_dashboard_assets", .module = frpc_assets_mod },
                .{ .name = "frps_dashboard_assets", .module = frps_assets_mod },
            },
        }),
    });

    if (golibs) |libgolibs_build_step| {
        exe_tests.root_module.addIncludePath(libgolibs_build_step.dir);
        const libgolibs_path = libgolibs_build_step.dir.join(b.allocator, libgolibs_build_step.libfilename) catch @panic("Failed to get path for combined Go library");
        exe_tests.root_module.addObjectFile(libgolibs_path);
        exe_tests.step.dependOn(libgolibs_build_step.step);
    }
    if (rathole) |rathole_lib| {
        linkRatholeLibrary(b, target, rathole_lib, exe_tests.root_module, &exe_tests.step);
    }
    addForwarderBackend(b, target, optimize, forward_backend, exe_tests.root_module, false);
    exe_tests.root_module.addIncludePath(b.path("deps/uci"));
    exe_tests.root_module.addIncludePath(b.path("deps/fix"));
    exe_tests.root_module.addIncludePath(b.path("deps/openwrt-tools"));
    exe_tests.root_module.addIncludePath(b.path("deps/ubus"));
    exe_tests.root_module.addIncludePath(b.path("deps/nftables"));

    if (target.result.os.tag == .windows) {
        exe_tests.root_module.linkSystemLibrary("ws2_32", .{});
        exe_tests.root_module.linkSystemLibrary("advapi32", .{});
        exe_tests.root_module.linkSystemLibrary("user32", .{});
        exe_tests.root_module.linkSystemLibrary("shell32", .{});
        exe_tests.root_module.linkSystemLibrary("iphlpapi", .{});
        exe_tests.root_module.linkSystemLibrary("dbghelp", .{});
        exe_tests.root_module.linkSystemLibrary("ole32", .{});
        exe_tests.root_module.linkSystemLibrary("userenv", .{});
        exe_tests.root_module.linkSystemLibrary("psapi", .{});
    }

    if (target.result.os.tag == .macos) {
        exe_tests.root_module.linkFramework("CoreFoundation", .{});
        exe_tests.root_module.linkFramework("Security", .{});
        exe_tests.root_module.linkFramework("IOKit", .{});
    }

    if (target.result.os.tag == .macos or target.result.os.tag == .linux) {
        exe_tests.root_module.linkSystemLibrary("resolv", .{ .search_strategy = .mode_first });
    }

    // A run step that will run the second test executable.
    const go_step = if (golibs) |lib| lib.step else null;
    addCBindings(b, target, optimize, exe.root_module, go_step, rathole != null, uci, ubus);
    // UCI's pure helper tests also run when runtime UCI support is disabled.
    addCBindings(b, target, optimize, mod_tests.root_module, go_step, rathole != null, true, ubus);
    addCBindings(b, target, optimize, exe_tests.root_module, go_step, rathole != null, uci, ubus);

    if (target.result.os.tag == .macos) {
        // Zig prefixes absolute library/framework paths with --sysroot at make
        // time. Do not embed SDKROOT here or the SDK prefix is applied twice.
        for ([_]*std.Build.Module{ exe.root_module, mod_tests.root_module, exe_tests.root_module }) |module| {
            module.addLibraryPath(.{ .cwd_relative = "/usr/lib" });
            module.addSystemFrameworkPath(.{ .cwd_relative = "/System/Library/Frameworks" });
        }
    }
    const run_exe_tests = b.addRunArtifact(exe_tests);
    b.installArtifact(exe_tests);

    // A top level step for running all tests. dependOn can be called multiple
    // times and since the two run steps do not depend on one another, this will
    // make the two of them run in parallel.
    const test_step = b.step("test", "Run tests");
    test_step.dependOn(&run_mod_tests.step);
    const wrapper_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("src/impl/golibs/tools/zig-cc-wrapper.zig"),
        .target = b.graph.host,
        .optimize = .debug,
    }) });
    test_step.dependOn(&b.addRunArtifact(wrapper_tests).step);
    // The name filter targets module tests; the executable has no matching tests.
    if (test_filter == null) test_step.dependOn(&run_exe_tests.step);

    // Development remote mode: auto-build and upload to remote device
    const dev_remote_step = b.step("dev-remote", "Watch, build, and auto-upload to remote OpenWrt device");
    const dev_remote_cmd = b.addSystemCommand(&.{
        "dotnet",
        "fsi",
        "scripts/dev-remote.fsx",
    });
    dev_remote_step.dependOn(&dev_remote_cmd.step);

    // Just like flags, top level steps are also listed in the `--help` menu.
    //
    // The Zig build system is entirely implemented in userland, which means
    // that it cannot hook into private compiler APIs. All compilation work
    // orchestrated by the build system will result in other Zig compiler
    // subcommands being invoked with the right flags defined. You can observe
    // these invocations when one fails (or you pass a flag to increase
    // Lastly, the Zig build system is relatively simple and self-contained,
    // and reading its source code will allow you to master it.
}
