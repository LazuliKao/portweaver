const std = @import("std");
const posix = std.posix;
const compat = @import("compat.zig");

/// Workaround for Zig 0.17's `std.Io.Threaded.init()` clearing `SA_ONSTACK` on
/// `SIGPIPE` and `SIGIO`, which corrupts Go goroutine stacks when Go `c-archive`
/// libraries (`libfrpc`, `libfrps`, `libddns`) are linked into PortWeaver.
///
/// Root cause:
/// 1. Before `main()`, Go's `c-archive` runtime (`libpreinit` -> `initsig` ->
///    `setsig`) installs `runtime.cgoSigtramp.abi0` on `SIGPIPE` (13) with
///    `SA_SIGINFO | SA_RESTORER | SA_ONSTACK | SA_RESTART` (`0x1c000004`).
/// 2. Zig's `std.Io.Threaded.init()` (`std/Io/Threaded.zig`) then overwrites
///    `SIGPIPE` and `SIGIO` with `doNothingSignalHandler` and `flags = 0`
///    (no `SA_ONSTACK`). This runs in `std/start.zig` before `main(init)` and
///    around every test in `compiler/test_runner.zig` (`init()` / `deinit()`).
/// 3. When a Go goroutine's `Syscall6` `write()` returns `-EPIPE` (-32), Linux
///    ignores the thread's valid 32 KiB `gsignal` `sigaltstack` and pushes the
///    `rt_sigframe` + `ucontext_t` + `xsave` state onto the active goroutine
///    stack. On AVX-512 x86_64 (~2.9 KiB / `0xB40` bytes), that overflows a
///    2-4 KiB goroutine stack into the adjacent goroutine's stack.
///
/// Symptoms (reproduced on Go 1.26.12, Go 1.27.4, zig cc, GCC, and with
/// `GODEBUG=asyncpreemptoff=1`; `GOMAXPROCS=1 GOGC=30` sharply raises rate):
/// - `SIGSEGV` at `0xb8`/`0xc7`/`0xe7`/`0x3f`/`0xf` in `runtime.selectgo`
///   (`gp.activeStackChans = false` with clobbered `gp` pointer).
/// - `traceback did not unwind completely`, `bad ts`, `morestack on gsignal`,
///   `string concatenation too long`, or jumps to `0x0`/garbage addresses.
///
/// Workaround & safety:
/// For `SIGPIPE` and `SIGIO`, if a custom handler (not `SIG.DFL`/`SIG.IGN`)
/// lacks `SA.ONSTACK`, add `SA.ONSTACK` while preserving handler, mask, flags,
/// and restorer. `doNothingSignalHandler` is empty and touches no Go state, so
/// running it on `gsignal` (Go threads), Zig's `sigaltstack`, or the OS stack
/// (threads without an altstack) preserves `Io.Threaded` semantics safely.
///
/// Called from `main.zig` and before Go entry points (`libfrpc`, `libfrps`,
/// `libddns`) because `test_runner.zig` re-initializes `Io.Threaded` per test.
/// Limitation: does not cover the brief window inside `test_runner.zig` before
/// a test invokes a Go wrapper (tests stop Go services in `defer` first).
///
/// Remove once Zig's `std.Io.Threaded.init()` sets `SA_ONSTACK` on its
/// `SIGIO`/`SIGPIPE` handlers or preserves existing `SA_ONSTACK` handlers.
const supports_sigaction = posix.Sigaction != void and
    posix.SIG != void and
    @hasDecl(posix.SA, "ONSTACK");

var signal_lock: std.Io.Mutex = .init;

/// Ensures `SIGPIPE` and `SIGIO` have `SA_ONSTACK` set whenever a custom
/// handler is installed. Safe to call repeatedly and from multiple threads.
/// No-op on platforms without POSIX `sigaction` / `SA_ONSTACK` (e.g., Windows).
pub fn ensureGoSignalHandlersOnStack() void {
    if (comptime !supports_sigaction) return;

    if (comptime @hasField(posix.SIG, "PIPE")) {
        _ = ensureSignalOnStack(.PIPE);
    }
    if (comptime @hasField(posix.SIG, "IO")) {
        _ = ensureSignalOnStack(.IO);
    }
}

fn needsOnStack(act: *const posix.Sigaction) bool {
    if ((act.flags & posix.SA.ONSTACK) != 0) return false;
    const handler = act.handler.handler;
    if (handler == posix.SIG.DFL or handler == posix.SIG.IGN) return false;
    return true;
}

/// Adds `SA_ONSTACK` to `sig` if it currently has a custom handler without it.
/// Returns `true` if the signal action was updated.
fn ensureSignalOnStack(sig: posix.SIG) bool {
    if (comptime !supports_sigaction) return false;

    var act: posix.Sigaction = undefined;
    posix.sigaction(sig, null, &act);
    if (!needsOnStack(&act)) return false;

    signal_lock.lockUncancelable(compat.io());
    defer signal_lock.unlock(compat.io());

    // Re-read under the lock in case another thread updated it concurrently.
    posix.sigaction(sig, null, &act);
    if (!needsOnStack(&act)) return false;

    act.flags |= posix.SA.ONSTACK;
    posix.sigaction(sig, &act, null);
    return true;
}

fn testDummyHandler(_: posix.SIG) callconv(.c) void {}

test "signal compat: adds SA_ONSTACK to custom handler without replacing it" {
    if (comptime !supports_sigaction or !@hasField(posix.SIG, "USR2")) return error.SkipZigTest;

    var original: posix.Sigaction = undefined;
    posix.sigaction(.USR2, null, &original);
    defer posix.sigaction(.USR2, &original, null);

    const custom: posix.Sigaction = .{
        .handler = .{ .handler = testDummyHandler },
        .mask = std.mem.zeroes(posix.sigset_t),
        .flags = 0,
    };
    posix.sigaction(.USR2, &custom, null);

    try std.testing.expect(ensureSignalOnStack(.USR2));

    var updated: posix.Sigaction = undefined;
    posix.sigaction(.USR2, null, &updated);
    try std.testing.expect((updated.flags & posix.SA.ONSTACK) != 0);
    try std.testing.expectEqual(@as(?posix.Sigaction.handler_fn, testDummyHandler), updated.handler.handler);

    // Second call must be a no-op.
    try std.testing.expect(!ensureSignalOnStack(.USR2));
}

test "signal compat: leaves SIG_IGN and SIG_DFL untouched" {
    if (comptime !supports_sigaction or !@hasField(posix.SIG, "USR2")) return error.SkipZigTest;

    var original: posix.Sigaction = undefined;
    posix.sigaction(.USR2, null, &original);
    defer posix.sigaction(.USR2, &original, null);

    const ignored: posix.Sigaction = .{
        .handler = .{ .handler = posix.SIG.IGN },
        .mask = std.mem.zeroes(posix.sigset_t),
        .flags = 0,
    };
    posix.sigaction(.USR2, &ignored, null);
    try std.testing.expect(!ensureSignalOnStack(.USR2));

    var after_ign: posix.Sigaction = undefined;
    posix.sigaction(.USR2, null, &after_ign);
    try std.testing.expectEqual(posix.SIG.IGN, after_ign.handler.handler);
    try std.testing.expect((after_ign.flags & posix.SA.ONSTACK) == 0);

    const default_act: posix.Sigaction = .{
        .handler = .{ .handler = posix.SIG.DFL },
        .mask = std.mem.zeroes(posix.sigset_t),
        .flags = 0,
    };
    posix.sigaction(.USR2, &default_act, null);
    try std.testing.expect(!ensureSignalOnStack(.USR2));

    var after_dfl: posix.Sigaction = undefined;
    posix.sigaction(.USR2, null, &after_dfl);
    try std.testing.expectEqual(posix.SIG.DFL, after_dfl.handler.handler);
    try std.testing.expect((after_dfl.flags & posix.SA.ONSTACK) == 0);
}

test "signal compat: ensureGoSignalHandlersOnStack covers SIGPIPE and SIGIO" {
    if (comptime !supports_sigaction) return error.SkipZigTest;

    ensureGoSignalHandlersOnStack();

    if (comptime @hasField(posix.SIG, "PIPE")) {
        var pipe_act: posix.Sigaction = undefined;
        posix.sigaction(.PIPE, null, &pipe_act);
        try std.testing.expect(!needsOnStack(&pipe_act));
    }
    if (comptime @hasField(posix.SIG, "IO")) {
        var io_act: posix.Sigaction = undefined;
        posix.sigaction(.IO, null, &io_act);
        try std.testing.expect(!needsOnStack(&io_act));
    }
}
