const std = @import("std");
const builtin = @import("builtin");
const windows = @import("windows.zig");

pub const OsHandle = if (builtin.os.tag == .windows)
    windows.file_io.OsHandle
else
    std.posix.fd_t;

pub const INVALID_HANDLE: OsHandle = if (builtin.os.tag == .windows)
    windows.file_io.INVALID_HANDLE
else
    -1;

const page_size = std.heap.page_size_min;

/// True when the target is Android (Zig models Android as Linux + Android ABI).
pub fn isAndroid() bool {
    return builtin.target.abi.isAndroid();
}

// ARM64 UAPI constants (asm/hwcap.h, linux/prctl.h).
const HWCAP2_MTE: usize = @as(usize, 1) << 18;
const PR_GET_TAGGED_ADDR_CTRL: usize = 56;
const PR_TAGGED_ADDR_ENABLE: usize = @as(usize, 1) << 0;

extern "c" fn sysctlbyname(
    name: [*:0]const u8,
    oldp: ?*anyopaque,
    oldlenp: ?*usize,
    newp: ?*const anyopaque,
    newlen: usize,
) c_int;

// 0 = not probed yet, 1 = supported, 2 = unsupported.
var mte_state: std.atomic.Value(u8) = std.atomic.Value(u8).init(0);

/// Runtime MTE capability probe. Hardware tagging is used when:
/// - Linux: The kernel advertises MTE (AT_HWCAP2) *and* tagged user addresses are enabled (PR_GET_TAGGED_ADDR_CTRL).
/// - Darwin (macOS): Apple Silicon M5+ advertises FEAT_MTE4 (EMTE) or FEAT_MTE via sysctl.
/// Cached; racing probes simply compute the same value.
pub fn detectMte() bool {
    if (comptime builtin.cpu.arch != .aarch64) return false;

    const cached = mte_state.load(.acquire);
    if (cached != 0) return cached == 1;

    var supported = false;

    if (comptime builtin.os.tag == .linux) {
        const hwcap2 = std.os.linux.getauxval(std.elf.AT_HWCAP2);
        const rc = std.os.linux.syscall1(.prctl, PR_GET_TAGGED_ADDR_CTRL);
        supported = (hwcap2 & HWCAP2_MTE) != 0 and
            std.os.linux.errno(rc) == .SUCCESS and
            (rc & PR_TAGGED_ADDR_ENABLE) != 0;
    } else if (comptime builtin.os.tag == .macos) {
        var val: c_int = 0;
        var len: usize = @sizeOf(c_int);
        if (sysctlbyname("hw.optional.arm.FEAT_MTE4", &val, &len, null, 0) == 0 and val == 1) {
            supported = true;
        } else if (sysctlbyname("hw.optional.arm.FEAT_MTE", &val, &len, null, 0) == 0 and val == 1) {
            supported = true;
        }
    }

    mte_state.store(if (supported) 1 else 2, .release);
    return supported;
}

pub fn memAlloc(size: usize) ![]align(page_size) u8 {
    if (comptime builtin.os.tag == .windows) {
        return windows.memory.memAlloc(size);
    }
    const aligned_size = std.mem.alignForward(usize, size, page_size);
    const prot = std.posix.PROT{ .READ = true, .WRITE = true };
    const flags = std.posix.MAP{ .TYPE = .PRIVATE, .ANONYMOUS = true };
    const total = aligned_size + 2 * page_size;
    const mapped = try std.posix.mmap(null, total, prot, flags, -1, 0);
    errdefer std.posix.munmap(mapped);
    const guard_flags = std.posix.MAP{ .TYPE = .PRIVATE, .ANONYMOUS = true, .FIXED = true };
    _ = try std.posix.mmap(mapped.ptr, page_size, std.posix.PROT{}, guard_flags, -1, 0);
    const after: [*]align(page_size) u8 = @alignCast(mapped.ptr + page_size + aligned_size);
    _ = try std.posix.mmap(after, page_size, std.posix.PROT{}, guard_flags, -1, 0);
    const usable: [*]align(page_size) u8 = @alignCast(mapped.ptr + page_size);
    return usable[0..@min(size, aligned_size)];
}

pub fn memFree(region: []align(page_size) u8) void {
    if (comptime builtin.os.tag == .windows) {
        windows.memory.memFree(region);
        return;
    }
    const aligned_size = std.mem.alignForward(usize, region.len, page_size);
    const full_base = @as([*]align(page_size) u8, @ptrFromInt(@intFromPtr(region.ptr) - page_size));
    const total = aligned_size + 2 * page_size;
    std.posix.munmap(full_base[0..total]);
}

pub fn memProtect(ptr: [*]u8, len: usize, read: bool, write: bool) !void {
    if (comptime builtin.os.tag == .windows) {
        return windows.memory.memProtect(ptr, len, read, write);
    }
    var prot = std.posix.system.PROT{};
    if (read) prot.READ = true;
    if (write) prot.WRITE = true;
    const rc = std.posix.system.mprotect(@ptrCast(@alignCast(ptr)), len, prot);
    if (std.posix.errno(rc) != .SUCCESS) return error.ProtectionFailed;
}

pub const PkeyError = error{
    InvalidArgument,
    NoSpace,
    SystemNotSupported,
    Unexpected,
};

pub const PkeyFreeError = error{
    InvalidArgument,
    SystemNotSupported,
    Unexpected,
};

pub fn pkeyAlloc(flags: u32, access_rights: u32) PkeyError!i32 {
    if (comptime builtin.os.tag != .linux) return error.SystemNotSupported;
    const res = std.os.linux.syscall2(.pkey_alloc, flags, access_rights);
    if (std.os.linux.errno(res) != .SUCCESS) {
        const err = std.os.linux.errno(res);
        return switch (err) {
            .INVAL => error.InvalidArgument,
            .NOSPC => error.NoSpace,
            .NOSYS => error.SystemNotSupported,
            else => error.Unexpected,
        };
    }
    return @intCast(res);
}

pub fn pkeyFree(pkey: i32) PkeyFreeError!void {
    if (comptime builtin.os.tag != .linux) return error.SystemNotSupported;
    const res = std.os.linux.syscall1(.pkey_free, @as(u64, @intCast(pkey)));
    if (std.os.linux.errno(res) != .SUCCESS) {
        const err = std.os.linux.errno(res);
        return switch (err) {
            .INVAL => error.InvalidArgument,
            .NOSYS => error.SystemNotSupported,
            else => error.Unexpected,
        };
    }
}

pub fn pkeyMprotect(ptr: [*]u8, len: usize, prot: std.posix.PROT, key: u32) !void {
    if (comptime builtin.os.tag != .linux) return error.SystemNotSupported;
    const prot_val: u32 = @bitCast(prot);
    const res = std.os.linux.syscall6(
        .pkey_mprotect,
        @intFromPtr(ptr),
        len,
        prot_val,
        key,
        0,
        0,
    );
    if (std.os.linux.errno(res) != .SUCCESS) return error.ProtectionFailed;
}

/// Create an eventfd used for ring wakeups.
/// Uses `eventfd2` on all Linux architectures so `EFD_CLOEXEC` / `EFD_NONBLOCK`
/// flags are honored and match the `SYS_EVENTFD2` seccomp allowlist.
pub fn eventfdCreate(flags: u32) !OsHandle {
    if (comptime builtin.os.tag != .linux) return error.UnsupportedPlatform;
    const res = std.os.linux.syscall2(.eventfd2, 0, flags);
    if (std.os.linux.errno(res) != .SUCCESS) return error.EventFdFailed;
    return @intCast(res);
}

pub fn fileOpen(path: []const u8) !OsHandle {
    if (builtin.os.tag == .windows) {
        return windows.file_io.fileOpen(path);
    } else {
        return try std.posix.openat(
            std.posix.AT.FDCWD,
            path,
            .{ .ACCMODE = .RDWR, .CREAT = true },
            0o644,
        );
    }
}

pub fn fileClose(handle: OsHandle) void {
    if (builtin.os.tag == .windows) {
        windows.file_io.fileClose(handle);
        return;
    }
    _ = std.posix.system.close(handle);
}

pub fn fileTruncate(handle: OsHandle, size: u64) !void {
    if (builtin.os.tag == .windows) {
        return windows.file_io.fileTruncate(handle, size);
    }
    const res = std.posix.system.ftruncate(handle, @as(i64, @intCast(size)));
    if (std.posix.errno(res) != .SUCCESS) return error.TruncateFailed;
}

pub fn fileWrite(handle: OsHandle, data: []const u8, offset: u64) !u64 {
    if (builtin.os.tag == .windows) {
        return windows.file_io.fileWrite(handle, data, offset);
    }
    const bytes = std.posix.system.pwrite(handle, data.ptr, data.len, @as(i64, @intCast(offset)));
    if (bytes < 0) return switch (std.posix.errno(bytes)) {
        .BADF => error.InvalidFileDescriptor,
        .INVAL => error.InvalidArgument,
        .IO => error.InputOutput,
        .NOSPC => error.NoSpaceLeft,
        else => error.WriteFailed,
    };
    return @as(u64, @intCast(bytes));
}

pub fn fileRead(handle: OsHandle, buffer: []u8, offset: u64) !u64 {
    if (builtin.os.tag == .windows) {
        return windows.file_io.fileRead(handle, buffer, offset);
    }
    const bytes = std.posix.system.pread(handle, buffer.ptr, buffer.len, @as(i64, @intCast(offset)));
    if (bytes < 0) return switch (std.posix.errno(bytes)) {
        .BADF => error.InvalidFileDescriptor,
        .INVAL => error.InvalidArgument,
        .IO => error.InputOutput,
        else => error.ReadFailed,
    };
    return @as(u64, @intCast(bytes));
}

pub fn fileSeek(handle: OsHandle, offset: i64, origin: SeekOrigin) !u64 {
    if (comptime builtin.os.tag == .windows) {
        return windows.file_io.fileSeek(handle, offset, @backingInt(origin));
    } else {
        const whence: c_int = switch (origin) {
            .start => @as(c_int, @intCast(std.posix.SEEK.SET)),
            .current => @as(c_int, @intCast(std.posix.SEEK.CUR)),
            .end => @as(c_int, @intCast(std.posix.SEEK.END)),
        };
        const rc = if (comptime std.posix.lfs64_abi)
            std.posix.system.lseek64(handle, offset, whence)
        else
            std.posix.system.lseek(handle, offset, whence);
        const err = std.posix.errno(rc);
        if (err != .SUCCESS) return switch (err) {
            .BADF => error.InvalidFileDescriptor,
            .INVAL => error.InvalidArgument,
            .SPIPE => error.Unseekable,
            .NXIO => error.NoDevice,
            else => error.SeekFailed,
        };
        return @as(u64, @intCast(rc));
    }
}

pub fn fileStat(path: []const u8) !FileInfo {
    var threaded_io = std.Io.Threaded.init(std.heap.page_allocator, .{});
    defer threaded_io.deinit();
    const io = threaded_io.io();

    const dir = std.Io.Dir.cwd();
    const stat = try dir.statFile(io, path, .{});

    const mtime_sec = @as(i64, @intCast(@divTrunc(stat.mtime.nanoseconds, std.time.ns_per_s)));
    const atime_sec = if (stat.atime) |at|
        @as(i64, @intCast(@divTrunc(at.nanoseconds, std.time.ns_per_s)))
    else
        0;
    const ctime_sec = @as(i64, @intCast(@divTrunc(stat.ctime.nanoseconds, std.time.ns_per_s)));

    return FileInfo{
        .size = stat.size,
        .mtime = mtime_sec,
        .atime = atime_sec,
        .ctime = ctime_sec,
        .is_dir = stat.kind == .directory,
    };
}

pub fn fileAccess(path: []const u8, mode: AccessMode) !bool {
    var threaded_io = std.Io.Threaded.init(std.heap.page_allocator, .{});
    defer threaded_io.deinit();
    const io = threaded_io.io();

    const dir = std.Io.Dir.cwd();
    const opts = switch (mode) {
        .exists => std.Io.Dir.AccessOptions{},
        .read => std.Io.Dir.AccessOptions{ .read = true },
        .write => std.Io.Dir.AccessOptions{ .write = true },
        .execute => std.Io.Dir.AccessOptions{ .execute = true },
    };
    dir.access(io, path, opts) catch return false;
    return true;
}

pub fn fileUnlink(path: []const u8) !void {
    var threaded_io = std.Io.Threaded.init(std.heap.page_allocator, .{});
    defer threaded_io.deinit();
    const io = threaded_io.io();

    const dir = std.Io.Dir.cwd();
    try dir.deleteFile(io, path);
}

pub fn fileMkdir(path: []const u8) !void {
    var threaded_io = std.Io.Threaded.init(std.heap.page_allocator, .{});
    defer threaded_io.deinit();
    const io = threaded_io.io();

    const dir = std.Io.Dir.cwd();
    try dir.createDir(io, path, std.Io.Dir.Permissions.default_dir);
}

pub fn monotonicTimestamp() u64 {
    if (builtin.os.tag == .windows) {
        return windows.time.monotonicTimestamp();
    }
    var ts: std.posix.system.timespec = undefined;
    _ = std.posix.system.clock_gettime(std.posix.system.CLOCK.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

pub fn getMonotonicTime() f64 {
    return @as(f64, @floatFromInt(monotonicTimestamp())) / 1e9;
}

pub fn getpid() i32 {
    if (comptime builtin.os.tag == .windows) {
        return 0;
    }
    return @intCast(std.posix.system.getpid());
}

pub const SeekOrigin = enum(i32) {
    start = 0,
    current = 1,
    end = 2,
};

pub const FileInfo = extern struct {
    size: u64,
    mtime: i64,
    atime: i64,
    ctime: i64,
    is_dir: bool,
};

pub const AccessMode = enum(u32) {
    exists = 0,
    read = 1,
    write = 2,
    execute = 4,
};

pub const FaultInfo = extern struct {
    address: usize,
    is_write: bool,
    is_exec: bool,
};

pub const FaultHandlerFn = *const fn (info: FaultInfo) callconv(.c) void;

pub fn registerFaultHandler(handler: FaultHandlerFn) void {
    if (builtin.os.tag == .windows) {
        windows.exception.registerFaultHandler(handler);
    } else {
        const exception = @import("exception.zig");
        exception.registerCallback(handler);
        exception.init();
    }
}

pub fn exitProcess(code: u8) noreturn {
    if (builtin.os.tag == .windows) {
        windows.time.exitProcess(code);
    } else {
        std.process.exit(code);
    }
}

// ============================================================================
// OS-Level Process Lockdown
// ============================================================================

/// Process types for per-process sandboxing.
pub const ProcessType = enum(u32) {
    web = 0,
    network = 1,
    gpu = 2,

    pub fn fromInt(value: u32) ?ProcessType {
        return std.enums.fromInt(ProcessType, value);
    }
};

/// Errors that can occur during process lockdown.
pub const LockdownError = error{
    UnsupportedPlatform,
    PrctlFailed,
    SeccompFailed,
    LandlockNotSupported,
    LandlockFailed,
    LandlockRuleFailed,
    PathOpenFailed,
    KernelTooOld,
    SandboxInitFailed,
    MitigationPolicyFailed,
    TokenOpenFailed,
    OutOfMemory,
};

/// Static per-process Landlock path rules for Linux (system paths independent of user/env).
const web_static_landlock_rules = if (builtin.os.tag == .linux) &[_]@import("landlock.zig").PathRule{
    // Shared libraries & dlopen (Mesa, injected bundle, codecs)
    .{ .path = "/usr/lib", .read = true },
    .{ .path = "/usr/lib64", .read = true, .optional = true },
    .{ .path = "/lib", .read = true },
    // Fonts and desktop assets
    .{ .path = "/usr/share", .read = true },
    .{ .path = "/usr/local/share", .read = true, .optional = true },
    .{ .path = "/etc/fonts", .read = true },
    // DNS resolution
    .{ .path = "/etc/resolv.conf", .read = true },
    .{ .path = "/etc/hosts", .read = true },
    // Standard devices & shared memory
    .{ .path = "/dev/null", .read = true, .write = true },
    .{ .path = "/dev/urandom", .read = true },
    .{ .path = "/dev/shm", .read = true, .write = true },
    // GPU device access & Mesa/DRM/Vulkan device nodes
    .{ .path = "/dev/dri", .read = true, .write = true },
    .{ .path = "/etc/vulkan", .read = true, .optional = true },
    .{ .path = "/sys/class", .read = true },
    .{ .path = "/sys/bus", .read = true },
    .{ .path = "/sys/dev/char", .read = true },
    .{ .path = "/sys/devices", .read = true },
    .{ .path = "/run/udev/data", .read = true, .optional = true },
    // Profile + caches
    .{ .path = "/tmp/zawra-profile", .read = true, .write = true, .optional = true },
    .{ .path = "/tmp", .read = true, .write = true },
} else undefined;

const network_static_landlock_rules = if (builtin.os.tag == .linux) &[_]@import("landlock.zig").PathRule{
    // Profile + caches
    .{ .path = "/tmp/zawra-profile", .read = true, .write = true, .optional = true },
    .{ .path = "/tmp", .read = true, .write = true },
    // Standard devices
    .{ .path = "/dev/null", .read = true, .write = true },
    .{ .path = "/dev/urandom", .read = true },
    .{ .path = "/dev/random", .read = true },
    // Assets & system certs
    .{ .path = "/usr/share", .read = true },
    // DNS resolution
    .{ .path = "/etc/resolv.conf", .read = true },
    .{ .path = "/etc/hosts", .read = true },
    // TLS certificates
    .{ .path = "/etc/ssl", .read = true },
    .{ .path = "/etc/ssl/certs", .read = true },
    .{ .path = "/etc/pki", .read = true, .optional = true },
} else undefined;

const gpu_static_landlock_rules = if (builtin.os.tag == .linux) &[_]@import("landlock.zig").PathRule{
    // GPU device access & shared memory
    .{ .path = "/dev/dri", .read = true, .write = true },
    .{ .path = "/dev/shm", .read = true, .write = true },
    .{ .path = "/dev/null", .read = true, .write = true },
    .{ .path = "/usr/share", .read = true },
    .{ .path = "/etc/vulkan", .read = true, .optional = true },
    // Profile
    .{ .path = "/tmp/zawra-profile", .read = true, .write = true, .optional = true },
    .{ .path = "/tmp", .read = true, .write = true },
} else undefined;

fn getEnvSlice(name: [*:0]const u8) ?[]const u8 {
    const raw = std.c.getenv(name) orelse return null;
    const slice = std.mem.span(raw);
    if (slice.len == 0) return null;
    return slice;
}

extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;

/// Leaf name of the renderer-private cache root created under the profile.
pub const webprocess_cache_leaf = ".zawra-webprocess-cache";
const webprocess_xdg_cache_leaf = "zawra-webprocess";

fn currentUid() u32 {
    if (comptime builtin.os.tag == .linux) {
        return std.os.linux.getuid();
    } else if (comptime builtin.os.tag == .macos) {
        return std.c.getuid();
    } else {
        return 0;
    }
}

fn isAbsolutePath(path: []const u8) bool {
    return path.len > 0 and path[0] == '/';
}

fn appendCacheLeaf(out: []u8, base: []const u8, leaf: []const u8) ?[]u8 {
    const trimmed = std.mem.trimEnd(u8, base, "/");
    return std.fmt.bufPrint(out, "{s}/{s}", .{ trimmed, leaf }) catch null;
}

/// Deterministic WebProcess-private cache root (pure; no env/syscall access).
///
/// Precedence, mirroring the browser profile resolution:
/// 1. `$ZAWRA_PROFILE_DIR`/`$ZAWRA_PROFILE` (passed as `profile_dir`) ->
///    `<profile>/.zawra-webprocess-cache`
/// 2. `$HOME` -> `$HOME/.zawra/profile/.zawra-webprocess-cache`
/// 3. `$XDG_CACHE_HOME` -> `$XDG_CACHE_HOME/zawra-webprocess` (standalone
///    hajr use without a browser profile; idempotent if inherited already
///    suffixed, e.g. re-resolved inside the sealed WebProcess)
/// 4. Fallback `/tmp/zawra-profile-<uid>/.zawra-webprocess-cache`
///
/// Relative base values are ignored (a cwd-relative cache root would make
/// the Landlock rule below meaningless). Fontconfig places its cache under
/// `$XDG_CACHE_HOME/fontconfig`, so pointing the WebProcess at this root
/// keeps it out of the shared `~/.cache/fontconfig` directory.
pub fn formatWebProcessCacheDir(
    out: []u8,
    profile_dir: ?[]const u8,
    home_dir: ?[]const u8,
    xdg_cache_home: ?[]const u8,
    uid: u32,
) ?[]u8 {
    if (profile_dir) |profile| {
        if (isAbsolutePath(profile)) {
            if (appendCacheLeaf(out, profile, webprocess_cache_leaf)) |result| return result;
        }
    }
    if (home_dir) |home| {
        if (isAbsolutePath(home)) {
            var profile_buf: [4096]u8 = undefined;
            const trimmed = std.mem.trimEnd(u8, home, "/");
            if (std.fmt.bufPrint(&profile_buf, "{s}/.zawra/profile", .{trimmed})) |profile| {
                if (appendCacheLeaf(out, profile, webprocess_cache_leaf)) |result| return result;
            } else |_| {}
        }
    }
    if (xdg_cache_home) |xdg| {
        if (isAbsolutePath(xdg)) {
            const trimmed = std.mem.trimEnd(u8, xdg, "/");
            if (std.mem.endsWith(u8, trimmed, "/" ++ webprocess_xdg_cache_leaf)) {
                return std.fmt.bufPrint(out, "{s}", .{trimmed}) catch null;
            }
            if (appendCacheLeaf(out, xdg, webprocess_xdg_cache_leaf)) |result| return result;
        }
    }
    return std.fmt.bufPrint(out, "/tmp/zawra-profile-{d}/{s}", .{ uid, webprocess_cache_leaf }) catch null;
}

/// Resolve the WebProcess-private cache root from the current environment.
pub fn resolveWebProcessCacheDir(out: []u8) ?[]u8 {
    return formatWebProcessCacheDir(
        out,
        getEnvSlice("ZAWRA_PROFILE_DIR") orelse getEnvSlice("ZAWRA_PROFILE"),
        getEnvSlice("HOME"),
        getEnvSlice("XDG_CACHE_HOME"),
        currentUid(),
    );
}

fn verifyAndTightenDirFd(fd: OsHandle, expected_uid: u32) !void {
    if (comptime builtin.os.tag == .linux) {
        var st: std.os.linux.Statx = undefined;
        const rc_stat = std.os.linux.statx(
            fd,
            "",
            std.os.linux.AT.EMPTY_PATH,
            .{ .TYPE = true, .MODE = true, .UID = true },
            &st,
        );
        if (std.os.linux.errno(rc_stat) != .SUCCESS) return error.AccessDenied;
        if ((st.mode & std.posix.S.IFMT) != std.posix.S.IFDIR) return error.BadPathName;
        if (st.uid != expected_uid) return error.AccessDenied;
        const rc_chmod = std.os.linux.fchmod(fd, 0o700);
        if (std.os.linux.errno(rc_chmod) != .SUCCESS) return error.AccessDenied;
    } else if (comptime builtin.os.tag == .macos) {
        var st: std.c.Stat = undefined;
        if (std.c.fstat(fd, &st) != 0) return error.AccessDenied;
        if ((st.mode & std.posix.S.IFMT) != std.posix.S.IFDIR) return error.BadPathName;
        if (st.uid != expected_uid) return error.AccessDenied;
        if (std.c.fchmod(fd, 0o700) != 0) return error.AccessDenied;
    } else {
        return error.UnsupportedPlatform;
    }
}

fn mkdirAt0700(dir_fd: OsHandle, name_z: [*:0]const u8) !void {
    if (comptime builtin.os.tag == .linux) {
        const rc = std.os.linux.mkdirat(dir_fd, name_z, 0o700);
        const err = std.os.linux.errno(rc);
        if (err != .SUCCESS and err != .EXIST) {
            return switch (err) {
                .ACCES, .PERM => error.AccessDenied,
                .NOTDIR => error.NotDir,
                .LOOP => error.SymLinkLoop,
                .NAMETOOLONG => error.NameTooLong,
                .NOENT => error.FileNotFound,
                else => error.AccessDenied,
            };
        }
    } else if (comptime builtin.os.tag == .macos) {
        if (std.c.mkdirat(dir_fd, name_z, 0o700) != 0) {
            const err = std.posix.errno(-1);
            if (err != .EXIST) {
                return switch (err) {
                    .ACCES, .PERM => error.AccessDenied,
                    .NOTDIR => error.NotDir,
                    .LOOP => error.SymLinkLoop,
                    .NAMETOOLONG => error.NameTooLong,
                    .NOENT => error.FileNotFound,
                    else => error.AccessDenied,
                };
            }
        }
    } else {
        return error.UnsupportedPlatform;
    }
}

fn createAndOpenChildDirNoFollow(parent_fd: OsHandle, name: []const u8, expected_uid: u32) !OsHandle {
    if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..") or std.mem.indexOfScalar(u8, name, '/') != null) {
        return error.BadPathName;
    }
    var name_buf: [std.posix.NAME_MAX + 1]u8 = undefined;
    const name_z = bufPrintZ(&name_buf, "{s}", .{name}) catch return error.NameTooLong;

    try mkdirAt0700(parent_fd, name_z);

    const child_fd = try std.posix.openatZ(
        parent_fd,
        name_z,
        .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true },
        0,
    );
    errdefer fileClose(child_fd);

    try verifyAndTightenDirFd(child_fd, expected_uid);
    return child_fd;
}

/// Create/verify `cache_dir` and its profile parent directory without following
/// symlinks, returning the verified `O_CLOEXEC` directory fd for `cache_dir`.
///
/// - For paths under `/tmp/`, walks every component beneath `/tmp` via
///   `mkdirat` + `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`,
///   verifying `S_ISDIR` and `st.uid == getuid()` and enforcing `fchmod(0o700)`
///   at each step so a pre-created symlink or attacker-owned `0777` parent in
///   world-writable `/tmp` is rejected or tightened before traversing into the
///   leaf.
/// - For non-`/tmp` paths, ensures ancestors up to the grandparent exist, then
///   opens/verifies the immediate parent directory with `O_NOFOLLOW` +
///   `S_ISDIR` + `st.uid == getuid()` + `fchmod(0o700)`.
/// - Creates and opens the final leaf component relative to the verified
///   `parent_fd` via `mkdirat` + `openat(..., O_NOFOLLOW)`, verifying `S_ISDIR`,
///   `st.uid == getuid()`, and `fchmod(0o700)` on the leaf fd as well.
///
/// Callers that need to bind a Landlock rule (e.g. `sealProcess`) can pass the
/// returned fd directly via `landlock.PathRule.fd`, eliminating any reopen
/// TOCTOU window.
pub fn openVerifiedWebProcessCacheDir(cache_dir: []const u8) !OsHandle {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedPlatform;
    if (!isAbsolutePath(cache_dir)) return error.BadPathName;

    const trimmed = std.mem.trimEnd(u8, cache_dir, "/");
    const last_slash = std.mem.lastIndexOfScalar(u8, trimmed, '/') orelse return error.BadPathName;
    const parent_path = trimmed[0..last_slash];
    const leaf = trimmed[last_slash + 1 ..];
    if (parent_path.len == 0 or leaf.len == 0) return error.BadPathName;

    const uid = currentUid();

    const parent_fd: OsHandle = if (std.mem.startsWith(u8, trimmed, "/tmp/")) blk: {
        // Under world-writable /tmp, step through every component beneath /tmp
        // with O_NOFOLLOW, verifying ownership and tightening mode to 0700.
        var cur_fd = try std.posix.openatZ(
            std.posix.AT.FDCWD,
            "/tmp",
            .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true },
            0,
        );
        errdefer fileClose(cur_fd);

        const after_tmp = parent_path["/tmp".len..];
        var it = std.mem.tokenizeScalar(u8, after_tmp, '/');
        var stepped = false;
        while (it.next()) |comp| {
            const next_fd = try createAndOpenChildDirNoFollow(cur_fd, comp, uid);
            fileClose(cur_fd);
            cur_fd = next_fd;
            stepped = true;
        }
        // Refuse to use /tmp itself directly as the private profile parent dir.
        if (!stepped) return error.AccessDenied;
        break :blk cur_fd;
    } else blk: {
        const parent_slash = std.mem.lastIndexOfScalar(u8, parent_path, '/') orelse return error.BadPathName;
        const grandparent_path = if (parent_slash == 0) "/" else parent_path[0..parent_slash];
        const parent_name = parent_path[parent_slash + 1 ..];
        if (parent_name.len == 0) return error.BadPathName;

        if (!std.mem.eql(u8, grandparent_path, "/")) {
            var threaded_io = std.Io.Threaded.init(std.heap.page_allocator, .{});
            defer threaded_io.deinit();
            const io = threaded_io.io();
            _ = try std.Io.Dir.cwd().createDirPathStatus(io, grandparent_path, .fromMode(0o700));
        }

        var gp_buf: [std.posix.PATH_MAX]u8 = undefined;
        const gp_z = bufPrintZ(&gp_buf, "{s}", .{grandparent_path}) catch return error.NameTooLong;
        const gp_fd = try std.posix.openatZ(
            std.posix.AT.FDCWD,
            gp_z,
            .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true },
            0,
        );
        defer fileClose(gp_fd);

        break :blk try createAndOpenChildDirNoFollow(gp_fd, parent_name, uid);
    };
    defer fileClose(parent_fd);

    return try createAndOpenChildDirNoFollow(parent_fd, leaf, uid);
}

/// Create `cache_dir` (including its profile parent) with owner-only `0700`
/// permissions, verifying both parent and leaf via `O_NOFOLLOW` + `statx`/`fstat`
/// ownership checks and closing the verified fd.
pub fn ensureWebProcessCacheDir(cache_dir: []const u8) !void {
    const fd = try openVerifiedWebProcessCacheDir(cache_dir);
    fileClose(fd);
}

/// Point `XDG_CACHE_HOME` at the renderer-private cache root so Fontconfig
/// (and Mesa's shader cache) use `<cache_dir>/fontconfig` instead of the
/// shared `~/.cache/fontconfig`. Returns false on unsupported platforms or
/// if the value does not fit / `setenv` fails.
pub fn setWebProcessCacheEnv(cache_dir: []const u8) bool {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return false;

    var buf: [4096]u8 = undefined;
    const z = bufPrintZ(&buf, "{s}", .{cache_dir}) catch return false;
    return setenv("XDG_CACHE_HOME", z, 1) == 0;
}

/// Stack-backed Landlock rule builder that combines static system rules with
/// runtime-resolved `$HOME`, `$XDG_RUNTIME_DIR` (falling back to `/run/user/<uid>`),
/// and `$ZAWRA_WEBKIT_BUILD_DIR` paths without heap allocation.
///
/// Must be populated in place via `populate` or `populateWithEnv` so dynamic
/// `PathRule.path` pointers remain valid for the lifetime of the struct.
const LandlockRuleSet = if (builtin.os.tag == .linux) struct {
    const landlock = @import("landlock.zig");
    const max_rules = 48;
    const max_path_bytes = 8192;

    rules: [max_rules]landlock.PathRule = undefined,
    rule_count: usize = 0,
    path_buf: [max_path_bytes]u8 = undefined,
    path_len: usize = 0,

    fn appendStatic(self: *@This(), static_rules: []const landlock.PathRule) void {
        for (static_rules) |rule| {
            if (self.rule_count >= max_rules) {
                std.debug.print("[HAJR] Landlock rule table full ({d}); dropping static rule '{s}'\n", .{ max_rules, rule.path });
                return;
            }
            self.rules[self.rule_count] = rule;
            self.rule_count += 1;
        }
    }

    fn appendJoinedOptional(self: *@This(), base: []const u8, suffix: []const u8, read: bool, write: bool, optional: bool) void {
        if (self.rule_count >= max_rules) {
            std.debug.print("[HAJR] Landlock rule table full ({d}); dropping rule '{s}/{s}'\n", .{ max_rules, base, suffix });
            return;
        }
        const trimmed = std.mem.trimEnd(u8, base, "/");
        const needed = trimmed.len + 1 + suffix.len + 1;
        if (needed > self.path_buf.len - self.path_len) {
            std.debug.print("[HAJR] Landlock path buffer full ({d} bytes); dropping rule '{s}/{s}'\n", .{ self.path_buf.len, base, suffix });
            return;
        }

        const start = self.path_len;
        @memcpy(self.path_buf[start .. start + trimmed.len], trimmed);
        self.path_buf[start + trimmed.len] = '/';
        @memcpy(self.path_buf[start + trimmed.len + 1 .. start + trimmed.len + 1 + suffix.len], suffix);
        self.path_buf[start + trimmed.len + 1 + suffix.len] = 0;
        self.path_len += needed;

        self.rules[self.rule_count] = .{
            .path = @ptrCast(&self.path_buf[start]),
            .read = read,
            .write = write,
            .optional = optional,
        };
        self.rule_count += 1;
    }

    fn appendJoined(self: *@This(), base: []const u8, suffix: []const u8, read: bool, write: bool) void {
        self.appendJoinedOptional(base, suffix, read, write, false);
    }

    fn appendAbsoluteWithFd(self: *@This(), path: []const u8, read: bool, write: bool, no_follow: bool, fd: ?i32) void {
        if (self.rule_count >= max_rules) return;
        const needed = path.len + 1;
        if (needed > self.path_buf.len - self.path_len) return;

        const start = self.path_len;
        @memcpy(self.path_buf[start .. start + path.len], path);
        self.path_buf[start + path.len] = 0;
        self.path_len += needed;

        self.rules[self.rule_count] = .{
            .path = @ptrCast(&self.path_buf[start]),
            .read = read,
            .write = write,
            .no_follow = no_follow,
            .fd = fd,
        };
        self.rule_count += 1;
    }

    fn appendAbsolute(self: *@This(), path: []const u8, read: bool, write: bool, no_follow: bool) void {
        self.appendAbsoluteWithFd(path, read, write, no_follow, null);
    }

    pub fn populateWithEnv(
        self: *@This(),
        process_type: ProcessType,
        home: ?[]const u8,
        xdg_runtime_dir: ?[]const u8,
        uid: u32,
        webkit_build_dir: ?[]const u8,
        webprocess_cache_dir: ?[]const u8,
    ) []const landlock.PathRule {
        return self.populateWithEnvAndCacheFd(
            process_type,
            home,
            xdg_runtime_dir,
            uid,
            webkit_build_dir,
            webprocess_cache_dir,
            null,
        );
    }

    pub fn populateWithEnvAndCacheFd(
        self: *@This(),
        process_type: ProcessType,
        home: ?[]const u8,
        xdg_runtime_dir: ?[]const u8,
        uid: u32,
        webkit_build_dir: ?[]const u8,
        webprocess_cache_dir: ?[]const u8,
        webprocess_cache_fd: ?i32,
    ) []const landlock.PathRule {
        self.rule_count = 0;
        self.path_len = 0;

        var uid_runtime_buf: [32]u8 = undefined;
        const runtime_dir: []const u8 = if (xdg_runtime_dir) |dir|
            if (dir.len > 0) dir else std.fmt.bufPrint(&uid_runtime_buf, "/run/user/{d}", .{uid}) catch unreachable
        else
            std.fmt.bufPrint(&uid_runtime_buf, "/run/user/{d}", .{uid}) catch unreachable;

        switch (process_type) {
            .web => {
                self.appendStatic(web_static_landlock_rules);
                if (webkit_build_dir) |build_dir| {
                    if (build_dir.len > 0) {
                        self.appendJoined(build_dir, "lib", true, false);
                        self.appendJoined(build_dir, "bin", true, false);
                    }
                }
                // Audio (PipeWire / PulseAudio Unix domain sockets) & XDG Document Portal
                self.appendJoinedOptional(runtime_dir, "pipewire-0", true, true, true);
                self.appendJoinedOptional(runtime_dir, "pulse", true, true, true);
                self.appendJoinedOptional(runtime_dir, "doc", true, false, true);
                if (home) |h| {
                    if (h.len > 0) {
                        // User media/downloads (read-only for file picker) & profile
                        self.appendJoinedOptional(h, "Pictures", true, false, true);
                        self.appendJoinedOptional(h, "Downloads", true, false, true);
                        self.appendJoinedOptional(h, "Desktop", true, false, true);
                        self.appendJoinedOptional(h, "Documents", true, false, true);
                        self.appendJoinedOptional(h, ".zawra", true, true, true);
                    }
                }
                // Renderer-private cache (Fontconfig/Mesa): RW here only.
                // Deliberately no RW grant for the shared $HOME/.cache (in
                // particular ~/.cache/fontconfig): a compromised WebProcess
                // may create symlinks (link/symlink are allowlisted for it)
                // and must not be able to plant them in a directory read by
                // less-restricted same-user processes.
                if (webprocess_cache_dir) |cache| {
                    if (cache.len > 0) self.appendAbsoluteWithFd(cache, true, true, true, webprocess_cache_fd);
                }
            },
            .network => {
                self.appendStatic(network_static_landlock_rules);
                // XDG Document Portal (read-only for file upload bodies)
                self.appendJoinedOptional(runtime_dir, "doc", true, false, true);
                if (home) |h| {
                    if (h.len > 0) {
                        // User media/downloads (read-only for file upload bodies) & profile
                        self.appendJoinedOptional(h, "Pictures", true, false, true);
                        self.appendJoinedOptional(h, "Downloads", true, false, true);
                        self.appendJoinedOptional(h, "Desktop", true, false, true);
                        self.appendJoinedOptional(h, "Documents", true, false, true);
                        self.appendJoinedOptional(h, ".zawra", true, true, true);
                    }
                }
            },
            .gpu => {
                self.appendStatic(gpu_static_landlock_rules);
            },
        }

        return self.rules[0..self.rule_count];
    }

    pub fn populate(
        self: *@This(),
        process_type: ProcessType,
        verified_webprocess_cache_dir: ?[]const u8,
        verified_webprocess_cache_fd: ?i32,
    ) []const landlock.PathRule {
        return self.populateWithEnvAndCacheFd(
            process_type,
            getEnvSlice("HOME"),
            getEnvSlice("XDG_RUNTIME_DIR"),
            std.os.linux.getuid(),
            getEnvSlice("ZAWRA_WEBKIT_BUILD_DIR"),
            if (process_type == .web) verified_webprocess_cache_dir else null,
            if (process_type == .web) verified_webprocess_cache_fd else null,
        );
    }
} else struct {};

/// Seal the current process for all future operations.
///
/// After this call:
/// - Linux: seccomp-BPF whitelist allows only essential syscalls;
///          Landlock rules deny unauthorized filesystem access.
/// - macOS: Seatbelt profile denies all default operations.
/// - Windows: Mitigation policies disable win32k, enforce strict handles, etc.
///
/// Must be called after all initialization is complete and before
/// processing any untrusted data.
pub fn sealProcess(process_type: ProcessType, debug: bool) LockdownError!void {
    // Android apps already run under SELinux / isolatedProcess restrictions.
    // Hajr installs no policy of its own: no Landlock, no desktop Seccomp filter
    // over Bionic/Binder. Report unsupported so the C FFI logs it and isSealed()
    // stays false.
    if (isAndroid()) return error.UnsupportedPlatform;

    // WebProcess: isolate the Fontconfig/Mesa cache into a renderer-private
    // directory. This covers processes not spawned via spawnCompartment
    // (which sets the same env pre-exec); best-effort only -- on failure the
    // inherited env is kept and Landlock below still denies the shared
    // ~/.cache. Must run before Landlock/Seccomp and before Fontconfig init.
    var webprocess_cache_buf: [4096]u8 = undefined;
    var verified_webprocess_cache_dir: ?[]const u8 = null;
    var verified_webprocess_cache_fd: ?OsHandle = null;
    defer if (comptime (builtin.os.tag == .linux or builtin.os.tag == .macos)) {
        if (verified_webprocess_cache_fd) |fd| fileClose(fd);
    };
    if (comptime builtin.os.tag != .linux) {
        _ = &webprocess_cache_buf;
        _ = &verified_webprocess_cache_dir;
        _ = &verified_webprocess_cache_fd;
    }
    if (process_type == .web) {
        if (comptime (builtin.os.tag == .linux or builtin.os.tag == .macos)) {
            if (resolveWebProcessCacheDir(&webprocess_cache_buf)) |cache_dir| {
                if (openVerifiedWebProcessCacheDir(cache_dir)) |fd| {
                    verified_webprocess_cache_fd = fd;
                    verified_webprocess_cache_dir = cache_dir;
                    if (!setWebProcessCacheEnv(cache_dir)) {
                        std.debug.print("[HAJR-OS] WARNING: failed to set XDG_CACHE_HOME for WebProcess private cache '{s}'\n", .{cache_dir});
                    }
                } else |err| {
                    std.debug.print("[HAJR-OS] WARNING: failed to create WebProcess private cache '{s}': {}\n", .{ cache_dir, err });
                }
            }
        }
    }

    switch (builtin.os.tag) {
        .linux => {
            const seccomp = @import("seccomp.zig");
            const landlock = @import("landlock.zig");

            var rule_set: LandlockRuleSet = .{};
            const rules = rule_set.populate(process_type, verified_webprocess_cache_dir, verified_webprocess_cache_fd);

            // Apply Landlock first so its ruleset creation and restrictions occur before Seccomp BPF filters engage.
            // A kernel without Landlock support must not abort sealing: log and fall through to Seccomp.
            landlock.denyWithExceptions(rules) catch |err| switch (err) {
                error.LandlockNotSupported, error.KernelTooOld => {
                    std.debug.print("[HAJR-OS] WARNING: landlock unavailable ({s}) for process_type={s}, continuing with seccomp\n", .{ @errorName(err), @tagName(process_type) });
                },
                else => {
                    std.debug.print("[HAJR-OS] ERROR: landlock.denyWithExceptions failed for process_type={s}: {s}\n", .{ @tagName(process_type), @errorName(err) });
                    return err;
                },
            };

            // Close the verified cache fd now that Landlock has consumed it so
            // no extra descriptor remains open after seccomp engages.
            if (verified_webprocess_cache_fd) |fd| {
                fileClose(fd);
                verified_webprocess_cache_fd = null;
            }

            const filter_kind: seccomp.FilterKind = if (debug) switch (process_type) {
                .web => .web_process_debug,
                .network => .network_process_debug,
                .gpu => .gpu_process_debug,
            } else switch (process_type) {
                .web => .web_process,
                .network => .network_process,
                .gpu => .gpu_process,
            };
            seccomp.install(filter_kind) catch |err| {
                std.debug.print("[HAJR-OS] ERROR: seccomp.install failed for process_type={s}: {s}\n", .{ @tagName(process_type), @errorName(err) });
                return err;
            };
        },
        .macos => {
            const seatbelt = @import("seatbelt.zig");
            const profile: seatbelt.Profile = switch (process_type) {
                .web => .web_process,
                .network => .network_process,
                .gpu => .gpu_process,
            };
            seatbelt.apply(profile) catch |err| {
                std.debug.print("[HAJR-OS] ERROR: seatbelt.apply failed for process_type={s}: {s}\n", .{ @tagName(process_type), @errorName(err) });
                return err;
            };
        },
        .windows => {
            const mitigations = @import("windows/mitigations.zig");
            const profile: mitigations.ProcessMitigationProfile = switch (process_type) {
                .web => .web_process,
                .network => .network_process,
                .gpu => .gpu_process,
            };
            mitigations.apply(profile.flags()) catch |err| {
                std.debug.print("[HAJR-OS] ERROR: mitigations.apply failed for process_type={s}: {s}\n", .{ @tagName(process_type), @errorName(err) });
                return err;
            };
            mitigations.applyLowIntegrity() catch |err| {
                std.debug.print("[HAJR-OS] ERROR: mitigations.applyLowIntegrity failed for process_type={s}: {s}\n", .{ @tagName(process_type), @errorName(err) });
                return err;
            };
        },
        else => return error.UnsupportedPlatform,
    }
}

pub fn sleepNs(ns: u64) void {
    if (comptime builtin.os.tag == .windows) {
        windows.time.sleepNs(ns);
    } else {
        const sec: i64 = @intCast(ns / std.time.ns_per_s);
        const nsec: i64 = @intCast(ns % std.time.ns_per_s);
        var ts = std.posix.system.timespec{ .sec = sec, .nsec = nsec };
        _ = std.posix.system.nanosleep(&ts, null);
    }
}

pub const FUTEX_WAIT: u32 = 0; // Shared cross-process futex wait (no FUTEX_PRIVATE_FLAG)
pub const FUTEX_WAKE: u32 = 1; // Shared cross-process futex wake (no FUTEX_PRIVATE_FLAG)

const win32_synch = if (builtin.os.tag == .windows) struct {
    pub const INFINITE: std.os.windows.DWORD = 0xFFFFFFFF;

    extern "api-ms-win-core-synch-l1-2-0" fn WaitOnAddress(
        Address: *const anyopaque,
        CompareAddress: *const anyopaque,
        AddressSize: std.os.windows.SIZE_T,
        dwMilliseconds: std.os.windows.DWORD,
    ) callconv(.winapi) std.os.windows.BOOL;

    extern "api-ms-win-core-synch-l1-2-0" fn WakeByAddressSingle(
        Address: *const anyopaque,
    ) callconv(.winapi) void;

    extern "api-ms-win-core-synch-l1-2-0" fn WakeByAddressAll(
        Address: *const anyopaque,
    ) callconv(.winapi) void;
} else struct {};

const darwin_synch = if (builtin.os.tag == .macos) struct {
    pub const UL_COMPARE_AND_WAIT: u32 = 1;
    pub const UL_COMPARE_AND_WAIT_SHARED: u32 = 3;
    pub const ULF_WAKE_ALL: u32 = 0x00000100;

    extern "c" fn __ulock_wait(operation: u32, addr: ?*const anyopaque, value: u64, timeout: u32) callconv(.c) c_int;
    extern "c" fn __ulock_wake(operation: u32, addr: ?*const anyopaque, wake_value: u64) callconv(.c) c_int;
} else struct {};

pub fn futexWait(addr: *volatile u32, expected: u32) void {
    if (comptime builtin.os.tag == .linux) {
        while (true) {
            const rc = std.os.linux.syscall4(
                .futex,
                @intFromPtr(addr),
                FUTEX_WAIT,
                expected,
                0,
            );
            if (std.os.linux.errno(rc) != .INTR) break;
        }
    } else if (comptime builtin.os.tag == .macos) {
        const ptr: ?*const anyopaque = @ptrCast(@volatileCast(addr));
        const res = darwin_synch.__ulock_wait(darwin_synch.UL_COMPARE_AND_WAIT_SHARED, ptr, @as(u64, expected), 0);
        if (res < 0) {
            _ = darwin_synch.__ulock_wait(darwin_synch.UL_COMPARE_AND_WAIT, ptr, @as(u64, expected), 0);
        }
    } else if (comptime builtin.os.tag == .windows) {
        var comp = expected;
        _ = win32_synch.WaitOnAddress(@ptrCast(@volatileCast(addr)), &comp, @sizeOf(u32), win32_synch.INFINITE);
    }
}

pub fn futexWake(addr: *volatile u32, count: u32) void {
    if (comptime builtin.os.tag == .linux) {
        _ = std.os.linux.syscall3(
            .futex,
            @intFromPtr(addr),
            FUTEX_WAKE,
            count,
        );
    } else if (comptime builtin.os.tag == .macos) {
        const ptr: ?*const anyopaque = @ptrCast(@volatileCast(addr));
        const op: u32 = if (count > 1) (darwin_synch.UL_COMPARE_AND_WAIT_SHARED | darwin_synch.ULF_WAKE_ALL) else darwin_synch.UL_COMPARE_AND_WAIT_SHARED;
        const res = darwin_synch.__ulock_wake(op, ptr, 0);
        if (res < 0) {
            const priv_op: u32 = if (count > 1) (darwin_synch.UL_COMPARE_AND_WAIT | darwin_synch.ULF_WAKE_ALL) else darwin_synch.UL_COMPARE_AND_WAIT;
            _ = darwin_synch.__ulock_wake(priv_op, ptr, 0);
        }
    } else if (comptime builtin.os.tag == .windows) {
        const ptr: *const anyopaque = @ptrCast(@volatileCast(addr));
        if (count == 1) {
            win32_synch.WakeByAddressSingle(ptr);
        } else {
            win32_synch.WakeByAddressAll(ptr);
        }
    }
}

test "eventfdCreate honors EFD_CLOEXEC and EFD_NONBLOCK on linux" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;

    const fd = try eventfdCreate(std.os.linux.EFD.CLOEXEC | std.os.linux.EFD.NONBLOCK);
    defer fileClose(fd);

    const fd_flags = std.os.linux.syscall2(.fcntl, @as(usize, @intCast(fd)), std.os.linux.F.GETFD);
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(fd_flags));
    try std.testing.expect((fd_flags & std.os.linux.FD_CLOEXEC) != 0);

    const fl_flags = std.os.linux.syscall2(.fcntl, @as(usize, @intCast(fd)), std.os.linux.F.GETFL);
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(fl_flags));
    const status_flags: std.os.linux.O = @bitCast(@as(u32, @truncate(fl_flags)));
    try std.testing.expect(status_flags.NONBLOCK);

    var val: u64 = 0;
    const read_rc = std.os.linux.syscall3(.read, @as(usize, @intCast(fd)), @intFromPtr(&val), @sizeOf(u64));
    try std.testing.expectEqual(std.os.linux.E.AGAIN, std.os.linux.errno(read_rc));
}

test "shared futexWake returns cleanly and uses shared opcodes" {
    try std.testing.expectEqual(@as(u32, 0), FUTEX_WAIT);
    try std.testing.expectEqual(@as(u32, 1), FUTEX_WAKE);

    var word: u32 = 0;
    futexWake(&word, 1);
    // Mismatched expected value returns immediately without blocking.
    futexWait(&word, 1);
}

test "dynamic landlock rule builder resolves HOME, XDG_RUNTIME_DIR, uid fallback, and ZAWRA_WEBKIT_BUILD_DIR" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;

    const landlock = @import("landlock.zig");
    const hasRule = struct {
        fn find(rules: []const landlock.PathRule, path: []const u8, read: bool, write: bool) bool {
            for (rules) |r| {
                if (std.mem.eql(u8, std.mem.span(r.path), path) and r.read == read and r.write == write) {
                    return true;
                }
            }
            return false;
        }
    }.find;

    var web_set: LandlockRuleSet = .{};
    const web_rules = web_set.populateWithEnv(
        .web,
        "/home/alice/",
        "/run/user/2042/",
        2042,
        "/opt/webkit/build/",
        "/home/alice/.zawra/profile/.zawra-webprocess-cache",
    );
    try std.testing.expect(hasRule(web_rules, "/usr/lib", true, false));
    try std.testing.expect(hasRule(web_rules, "/tmp/zawra-profile", true, true));
    try std.testing.expect(hasRule(web_rules, "/opt/webkit/build/lib", true, false));
    try std.testing.expect(hasRule(web_rules, "/opt/webkit/build/bin", true, false));
    try std.testing.expect(hasRule(web_rules, "/run/user/2042/pipewire-0", true, true));
    try std.testing.expect(hasRule(web_rules, "/run/user/2042/pulse", true, true));
    try std.testing.expect(hasRule(web_rules, "/run/user/2042/doc", true, false));
    try std.testing.expect(hasRule(web_rules, "/home/alice/Pictures", true, false));
    try std.testing.expect(hasRule(web_rules, "/home/alice/Downloads", true, false));
    try std.testing.expect(hasRule(web_rules, "/home/alice/Desktop", true, false));
    try std.testing.expect(hasRule(web_rules, "/home/alice/Documents", true, false));
    try std.testing.expect(hasRule(web_rules, "/home/alice/.zawra", true, true));
    // WebProcess gets RW on its private cache dir only -- never RW on the
    // shared $HOME/.cache (e.g. ~/.cache/fontconfig), and with no_follow=true.
    try std.testing.expect(hasRule(web_rules, "/home/alice/.zawra/profile/.zawra-webprocess-cache", true, true));
    var found_cache_no_follow = false;
    for (web_rules) |r| {
        if (std.mem.eql(u8, std.mem.span(r.path), "/home/alice/.zawra/profile/.zawra-webprocess-cache")) {
            found_cache_no_follow = r.no_follow;
        }
    }
    try std.testing.expect(found_cache_no_follow);

    // When cache verification fails (null), no WebProcess cache rule is added.
    var web_unverified_set: LandlockRuleSet = .{};
    const web_unverified_rules = web_unverified_set.populateWithEnv(
        .web,
        "/home/alice/",
        "/run/user/2042/",
        2042,
        null,
        null,
    );
    try std.testing.expect(!hasRule(web_unverified_rules, "/home/alice/.zawra/profile/.zawra-webprocess-cache", true, true));
    for (web_rules) |r| {
        const p = std.mem.span(r.path);
        try std.testing.expect(std.mem.indexOf(u8, p, "/home/intro") == null);
        try std.testing.expect(std.mem.indexOf(u8, p, "/run/user/1000") == null);
        if (r.write) {
            try std.testing.expect(!std.mem.eql(u8, p, "/home/alice/.cache"));
            try std.testing.expect(std.mem.indexOf(u8, p, ".cache/fontconfig") == null);
        }
    }

    var net_set: LandlockRuleSet = .{};
    const net_rules = net_set.populateWithEnv(.network, "/home/bob", null, 1234, null, null);
    try std.testing.expect(hasRule(net_rules, "/run/user/1234/doc", true, false));
    try std.testing.expect(hasRule(net_rules, "/home/bob/.zawra", true, true));
    try std.testing.expect(hasRule(net_rules, "/etc/ssl/certs", true, false));

    var gpu_set: LandlockRuleSet = .{};
    const gpu_rules = gpu_set.populateWithEnv(.gpu, "/home/bob", null, 1234, null, "/should/not/be/granted");
    try std.testing.expect(hasRule(gpu_rules, "/dev/dri", true, true));
    try std.testing.expect(hasRule(gpu_rules, "/dev/shm", true, true));
    try std.testing.expect(hasRule(gpu_rules, "/tmp/zawra-profile", true, true));
    // The WebProcess-private cache grant is web-only.
    try std.testing.expect(!hasRule(gpu_rules, "/should/not/be/granted", true, true));
}

test "formatWebProcessCacheDir precedence, absolute-only, and XDG idempotence" {
    var buf: [4096]u8 = undefined;

    // Profile wins over HOME and XDG.
    try std.testing.expectEqualStrings(
        "/profiles/main/.zawra-webprocess-cache",
        formatWebProcessCacheDir(&buf, "/profiles/main/", "/home/alice", "/xdg/cache", 1000) orelse return error.TestUnexpectedResult,
    );
    // Default profile under HOME (parent browser default).
    try std.testing.expectEqualStrings(
        "/home/alice/.zawra/profile/.zawra-webprocess-cache",
        formatWebProcessCacheDir(&buf, null, "/home/alice/", "/xdg/cache", 1000) orelse return error.TestUnexpectedResult,
    );
    // Standalone hajr: XDG fallback gets the zawra-webprocess leaf.
    try std.testing.expectEqualStrings(
        "/xdg/cache/zawra-webprocess",
        formatWebProcessCacheDir(&buf, null, null, "/xdg/cache/", 1000) orelse return error.TestUnexpectedResult,
    );
    // Idempotent when re-resolved inside a WebProcess whose inherited
    // XDG_CACHE_HOME was already redirected by spawnCompartment.
    try std.testing.expectEqualStrings(
        "/xdg/cache/zawra-webprocess",
        formatWebProcessCacheDir(&buf, null, null, "/xdg/cache/zawra-webprocess", 1000) orelse return error.TestUnexpectedResult,
    );
    // Relative bases are ignored; last-resort UID-scoped fallback applies.
    try std.testing.expectEqualStrings(
        "/tmp/zawra-profile-2042/.zawra-webprocess-cache",
        formatWebProcessCacheDir(&buf, "relative/profile", "relative/home", "relative/xdg", 2042) orelse return error.TestUnexpectedResult,
    );
    try std.testing.expectEqualStrings(
        "/tmp/zawra-profile-1000/.zawra-webprocess-cache",
        formatWebProcessCacheDir(&buf, null, null, null, 1000) orelse return error.TestUnexpectedResult,
    );
}

test "ensureWebProcessCacheDir creates a 0700 real directory" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;

    var threaded_io = std.Io.Threaded.init(std.heap.page_allocator, .{});
    defer threaded_io.deinit();
    const io = threaded_io.io();

    var path_buf: [256]u8 = undefined;
    const cache_dir = try std.fmt.bufPrint(&path_buf, "/tmp/hajr-webcache-test-{d}/.zawra-webprocess-cache", .{getpid()});
    const base_buf = cache_dir[0 .. cache_dir.len - "/.zawra-webprocess-cache".len];
    defer std.Io.Dir.cwd().deleteTree(io, base_buf) catch {};

    try ensureWebProcessCacheDir(cache_dir);
    // Idempotent on a second call (pre-existing directory).
    try ensureWebProcessCacheDir(cache_dir);

    const stat = try std.Io.Dir.cwd().statFile(io, cache_dir, .{ .follow_symlinks = false });
    try std.testing.expectEqual(std.Io.File.Kind.directory, stat.kind);
    try std.testing.expectEqual(@as(std.posix.mode_t, 0o700), stat.permissions.toMode() & 0o777);
}

test "ensureWebProcessCacheDir rejects planted symlink" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;

    var threaded_io = std.Io.Threaded.init(std.heap.page_allocator, .{});
    defer threaded_io.deinit();
    const io = threaded_io.io();

    var base_buf: [128]u8 = undefined;
    const base_dir = try std.fmt.bufPrint(&base_buf, "/tmp/hajr-webcache-sym-test-{d}", .{getpid()});
    var target_buf: [160]u8 = undefined;
    const target_dir = try bufPrintZ(&target_buf, "{s}/real-target", .{base_dir});
    var link_buf: [160]u8 = undefined;
    const link_path = try bufPrintZ(&link_buf, "{s}/.zawra-webprocess-cache", .{base_dir});

    const cwd = std.Io.Dir.cwd();
    _ = try cwd.createDirPathStatus(io, target_dir, .fromMode(0o755));
    defer cwd.deleteTree(io, base_dir) catch {};

    const sym_rc = std.os.linux.syscall3(
        .symlinkat,
        @intFromPtr(target_dir.ptr),
        @as(u64, @bitCast(@as(i64, std.posix.AT.FDCWD))),
        @intFromPtr(link_path.ptr),
    );
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(sym_rc));

    if (ensureWebProcessCacheDir(link_path)) |_| {
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expect(err == error.NotDir or err == error.SymLinkLoop);
    }
    const target_stat = try cwd.statFile(io, target_dir, .{ .follow_symlinks = false });
    try std.testing.expectEqual(@as(std.posix.mode_t, 0o755), target_stat.permissions.toMode() & 0o777);
}

test "ensureWebProcessCacheDir rejects planted parent symlink under /tmp" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;

    var threaded_io = std.Io.Threaded.init(std.heap.page_allocator, .{});
    defer threaded_io.deinit();
    const io = threaded_io.io();

    const pid = getpid();
    var target_buf: [160]u8 = undefined;
    const target_dir = try bufPrintZ(&target_buf, "/tmp/hajr-webcache-parent-target-{d}", .{pid});
    var link_buf: [160]u8 = undefined;
    const link_parent = try bufPrintZ(&link_buf, "/tmp/hajr-webcache-parent-link-{d}", .{pid});
    var cache_buf: [200]u8 = undefined;
    const cache_path = try std.fmt.bufPrint(&cache_buf, "{s}/.zawra-webprocess-cache", .{link_parent});
    var escaped_leaf_buf: [200]u8 = undefined;
    const escaped_leaf = try std.fmt.bufPrint(&escaped_leaf_buf, "{s}/.zawra-webprocess-cache", .{target_dir});

    const cwd = std.Io.Dir.cwd();
    _ = try cwd.createDirPathStatus(io, target_dir, .fromMode(0o755));
    defer cwd.deleteTree(io, target_dir) catch {};
    defer cwd.deleteFile(io, link_parent) catch {};

    const sym_rc = std.os.linux.syscall3(
        .symlinkat,
        @intFromPtr(target_dir.ptr),
        @as(u64, @bitCast(@as(i64, std.posix.AT.FDCWD))),
        @intFromPtr(link_parent.ptr),
    );
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(sym_rc));

    if (ensureWebProcessCacheDir(cache_path)) |_| {
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expect(err == error.NotDir or err == error.SymLinkLoop);
    }

    // Target directory must remain untouched (permissions preserved, no leaf created inside).
    const target_stat = try cwd.statFile(io, target_dir, .{ .follow_symlinks = false });
    try std.testing.expectEqual(@as(std.posix.mode_t, 0o755), target_stat.permissions.toMode() & 0o777);
    try std.testing.expectError(error.FileNotFound, cwd.statFile(io, escaped_leaf, .{ .follow_symlinks = false }));
}

test "openVerifiedWebProcessCacheDir tightens permissive parent dir under /tmp to 0700" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;

    var threaded_io = std.Io.Threaded.init(std.heap.page_allocator, .{});
    defer threaded_io.deinit();
    const io = threaded_io.io();

    const pid = getpid();
    var parent_buf: [160]u8 = undefined;
    const parent_dir = try bufPrintZ(&parent_buf, "/tmp/hajr-webcache-perm-{d}", .{pid});
    var cache_buf: [200]u8 = undefined;
    const cache_path = try std.fmt.bufPrint(&cache_buf, "{s}/.zawra-webprocess-cache", .{parent_dir});

    const cwd = std.Io.Dir.cwd();
    _ = try cwd.createDirPathStatus(io, parent_dir, .fromMode(0o755));
    defer cwd.deleteTree(io, parent_dir) catch {};

    // Deliberately widen parent_dir to 0777 (bypassing umask).
    const pfd = try std.posix.openatZ(
        std.posix.AT.FDCWD,
        parent_dir,
        .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true },
        0,
    );
    const rc_wide = std.os.linux.fchmod(pfd, 0o777);
    fileClose(pfd);
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(rc_wide));

    const verified_fd = try openVerifiedWebProcessCacheDir(cache_path);
    defer fileClose(verified_fd);
    try std.testing.expect(verified_fd >= 0);

    const parent_stat = try cwd.statFile(io, parent_dir, .{ .follow_symlinks = false });
    try std.testing.expectEqual(@as(std.posix.mode_t, 0o700), parent_stat.permissions.toMode() & 0o777);
    const leaf_stat = try cwd.statFile(io, cache_path, .{ .follow_symlinks = false });
    try std.testing.expectEqual(@as(std.posix.mode_t, 0o700), leaf_stat.permissions.toMode() & 0o777);
}

test "LandlockRuleSet binds verified cache fd to WebProcess cache rule" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;

    var web_set: LandlockRuleSet = .{};
    const web_rules = web_set.populateWithEnvAndCacheFd(
        .web,
        "/home/alice",
        "/run/user/2042",
        2042,
        null,
        "/tmp/zawra-profile-2042/.zawra-webprocess-cache",
        42,
    );

    var matched = false;
    for (web_rules) |r| {
        if (std.mem.eql(u8, std.mem.span(r.path), "/tmp/zawra-profile-2042/.zawra-webprocess-cache")) {
            try std.testing.expect(r.read and r.write and r.no_follow);
            try std.testing.expectEqual(@as(?i32, 42), r.fd);
            matched = true;
        }
    }
    try std.testing.expect(matched);
}

/// Zig 0.17 removed `std.fmt.bufPrintZ`; format with a trailing NUL.
fn bufPrintZ(buf: []u8, comptime fmt: []const u8, args: anytype) ![:0]u8 {
    const s = try std.fmt.bufPrint(buf, fmt, args);
    if (s.len >= buf.len) return error.NoSpaceLeft;
    buf[s.len] = 0;
    return buf[0..s.len :0];
}
