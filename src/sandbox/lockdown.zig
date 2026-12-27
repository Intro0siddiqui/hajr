const std = @import("std");
const builtin = @import("builtin");
const hw = @import("../hw/mod.zig");
const os_abstraction = @import("../hw/os_abstraction.zig");

pub const ProcessType = os_abstraction.ProcessType;

pub const LockdownConfig = struct {
    jit_enabled: bool = true,
    minimal_syscalls: bool = false,
    reduce_integrity: bool = true,
};

pub const LockdownError = os_abstraction.LockdownError || error{
    AlreadyLocked,
};

var locked: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);

/// Map a lockdown error to an explicit negative C FFI return code.
pub fn sealErrorCode(err: anyerror) i32 {
    return switch (err) {
        error.UnsupportedPlatform => -3,
        error.PrctlFailed => -4,
        error.SeccompFailed => -5,
        error.LandlockNotSupported, error.KernelTooOld => -6,
        error.LandlockFailed, error.LandlockRuleFailed, error.PathOpenFailed => -7,
        error.SandboxInitFailed => -8,
        error.MitigationPolicyFailed => -9,
        error.TokenOpenFailed => -10,
        error.OutOfMemory => -11,
        else => -2,
    };
}

const win32_stderr = if (builtin.os.tag == .windows) struct {
    extern "kernel32" fn WriteFile(
        hFile: std.os.windows.HANDLE,
        lpBuffer: [*]const u8,
        nNumberOfBytesToWrite: std.os.windows.DWORD,
        lpNumberOfBytesWritten: ?*std.os.windows.DWORD,
        lpOverlapped: ?*anyopaque,
    ) callconv(.winapi) std.os.windows.BOOL;
} else struct {};

fn writeStderr(msg: []const u8) void {
    // Write to stderr without heap allocation so logging works inside failing seal paths.
    if (comptime builtin.os.tag == .linux) {
        _ = std.os.linux.syscall3(.write, 2, @intFromPtr(msg.ptr), msg.len);
    } else if (comptime builtin.os.tag == .macos) {
        _ = std.posix.system.write(2, msg.ptr, msg.len);
    } else if (comptime builtin.os.tag == .windows) {
        const handle = hw.windows.GetStdHandle(hw.windows.STD_ERROR_HANDLE);
        if (handle == std.os.windows.INVALID_HANDLE_VALUE) return;
        var written: std.os.windows.DWORD = 0;
        _ = win32_stderr.WriteFile(handle, msg.ptr, @intCast(msg.len), &written, null);
    }
}

fn logSealError(process_type: ProcessType, err: anyerror, return_code: i32) void {
    const type_name = switch (process_type) {
        .web => "web",
        .network => "network",
        .gpu => "gpu",
    };
    const err_name = @errorName(err);
    var rc_buf: [24]u8 = undefined;
    const rc_str = std.fmt.bufPrint(&rc_buf, " rc={d}\n", .{return_code}) catch " rc=?\n";

    writeStderr("hajr: [LOCKDOWN FAILED] process_type=");
    writeStderr(type_name);
    writeStderr(" error=");
    writeStderr(err_name);
    writeStderr(rc_str);
}

fn logInvalidProcessType(process_type: u32, return_code: i32) void {
    var msg_buf: [128]u8 = undefined;
    const msg = std.fmt.bufPrint(&msg_buf, "hajr: [LOCKDOWN FAILED] invalid process_type={d} rc={d}\n", .{ process_type, return_code }) catch "hajr: [LOCKDOWN FAILED] invalid process_type\n";
    writeStderr(msg);
}

pub fn seal(process_type: ProcessType) LockdownError!void {
    if (locked.cmpxchgStrong(false, true, .acq_rel, .acquire) != null) return;

    hw.os.sealProcess(process_type, false) catch |err| {
        locked.store(false, .release);
        logSealError(process_type, err, sealErrorCode(err));
        return err;
    };
}

pub fn sealDebug(process_type: ProcessType) LockdownError!void {
    if (locked.cmpxchgStrong(false, true, .acq_rel, .acquire) != null) return;

    hw.os.sealProcess(process_type, true) catch |err| {
        locked.store(false, .release);
        logSealError(process_type, err, sealErrorCode(err));
        return err;
    };
}

export fn hajr_seal_process(process_type: u32) callconv(.c) i32 {
    if (comptime builtin.mode == .debug) {
        if (std.c.getenv("HAJR_SEAL_DISABLE") != null) {
            writeStderr("hajr: [LOCKDOWN WARNING] HAJR_SEAL_DISABLE set in debug build, skipping seal\n");
            return 0;
        }
    }
    const pt: ProcessType = std.enums.fromInt(ProcessType, process_type) orelse {
        logInvalidProcessType(process_type, -1);
        return -1;
    };
    if (std.c.getenv("HAJR_SEAL_DEBUG") != null) {
        sealDebug(pt) catch |err| {
            return sealErrorCode(err);
        };
        return 0;
    }
    seal(pt) catch |err| {
        return sealErrorCode(err);
    };
    return 0;
}

export fn hajr_seal_process_debug(process_type: u32) callconv(.c) void {
    const pt: ProcessType = std.enums.fromInt(ProcessType, process_type) orelse {
        logInvalidProcessType(process_type, -1);
        return;
    };
    sealDebug(pt) catch |err| {
        std.debug.print("[HAJR-LOCKDOWN] ERROR: hajr_seal_process_debug(type={d}) failed: {}\n", .{ process_type, err });
    };
}

export fn hajr_seal_process_legacy() callconv(.c) void {
    seal(.web) catch |err| {
        std.debug.print("[HAJR-LOCKDOWN] ERROR: hajr_seal_process_legacy() failed: {}\n", .{err});
    };
}

pub fn isSealed() bool {
    return locked.load(.acquire);
}

test "lockdown config defaults" {
    const config = LockdownConfig{};
    try std.testing.expect(config.jit_enabled);
    try std.testing.expect(!config.minimal_syscalls);
}

test "process type from int" {
    try std.testing.expectEqual(ProcessType.web, ProcessType.fromInt(0).?);
    try std.testing.expectEqual(ProcessType.network, ProcessType.fromInt(1).?);
    try std.testing.expectEqual(ProcessType.gpu, ProcessType.fromInt(2).?);
    try std.testing.expectEqual(@as(?ProcessType, null), ProcessType.fromInt(99));
}

test "hajr_seal_process rejects invalid process_type with -1" {
    try std.testing.expectEqual(@as(i32, -1), hajr_seal_process(99));
    try std.testing.expectEqual(@as(i32, -1), hajr_seal_process(std.math.maxInt(u32)));
    try std.testing.expect(!isSealed());
}

test "sealErrorCode returns explicit negative codes for all LockdownError variants" {
    const expected = [_]struct { err: LockdownError, code: i32 }{
        .{ .err = error.UnsupportedPlatform, .code = -3 },
        .{ .err = error.PrctlFailed, .code = -4 },
        .{ .err = error.SeccompFailed, .code = -5 },
        .{ .err = error.LandlockNotSupported, .code = -6 },
        .{ .err = error.KernelTooOld, .code = -6 },
        .{ .err = error.LandlockFailed, .code = -7 },
        .{ .err = error.LandlockRuleFailed, .code = -7 },
        .{ .err = error.PathOpenFailed, .code = -7 },
        .{ .err = error.SandboxInitFailed, .code = -8 },
        .{ .err = error.MitigationPolicyFailed, .code = -9 },
        .{ .err = error.TokenOpenFailed, .code = -10 },
        .{ .err = error.OutOfMemory, .code = -11 },
        .{ .err = error.AlreadyLocked, .code = -2 },
    };
    for (expected) |item| {
        const rc = sealErrorCode(item.err);
        try std.testing.expect(rc < 0);
        try std.testing.expectEqual(item.code, rc);
    }
}

test "android seal is unsupported and never marks the process sealed" {
    if (comptime !hw.os.isAndroid()) return error.SkipZigTest;
    try std.testing.expectError(error.UnsupportedPlatform, seal(.web));
    try std.testing.expect(!isSealed());
}
