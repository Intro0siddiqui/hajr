const std = @import("std");
const builtin = @import("builtin");

comptime {
    if (builtin.os.tag != .linux) @compileError("landlock is Linux-specific");
}

const landlock_ruleset_attr = extern struct {
    handled_access_fs: u64,
};

const landlock_path_beneath_attr = extern struct {
    allowed_access: u64,
    parent_fd: i32,
};

const LANDLOCK_CREATE_RULESET_VERSION: u64 = 1 << 0;
const LANDLOCK_ADD_RULE_PATH_BENEATH: u64 = 1;

// Filesystem access rights matching <linux/landlock.h>
pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
pub const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
pub const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
pub const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
pub const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
pub const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;
pub const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;

const fs_access_v1: u64 = (1 << 13) - 1; // Bits 0..12

const read_access = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
const write_access_v1 =
    LANDLOCK_ACCESS_FS_WRITE_FILE |
    LANDLOCK_ACCESS_FS_REMOVE_DIR |
    LANDLOCK_ACCESS_FS_REMOVE_FILE |
    LANDLOCK_ACCESS_FS_MAKE_CHAR |
    LANDLOCK_ACCESS_FS_MAKE_DIR |
    LANDLOCK_ACCESS_FS_MAKE_REG |
    LANDLOCK_ACCESS_FS_MAKE_SOCK |
    LANDLOCK_ACCESS_FS_MAKE_FIFO |
    LANDLOCK_ACCESS_FS_MAKE_BLOCK |
    LANDLOCK_ACCESS_FS_MAKE_SYM;

const PR_SET_NO_NEW_PRIVS: u64 = 38;

const OpenHow = extern struct {
    flags: u64,
    mode: u64,
    resolve: u64,
};

const RESOLVE_NO_SYMLINKS: u64 = 0x04;

/// A single path exception for Landlock filtering.
pub const PathRule = struct {
    path: [*:0]const u8 = "",
    read: bool = false,
    write: bool = false,
    no_follow: bool = false,
    /// Optional pre-opened, verified file descriptor. When non-null,
    /// `denyWithExceptions` binds the Landlock rule directly to `fd` without
    /// reopening `path` (eliminating path-reopen TOCTOU). Ownership remains
    /// with the caller (not closed by `denyWithExceptions`).
    fd: ?i32 = null,
    /// When true, ENOENT while opening this distro/user-optional path is skipped
    /// quietly instead of emitting a WARNING. Non-ENOENT errors still warn.
    optional: bool = false,
};

/// Query highest supported Landlock ABI version from kernel.
pub fn getAbiVersion() !u32 {
    const compat_res = std.os.linux.syscall3(.landlock_create_ruleset, 0, 0, LANDLOCK_CREATE_RULESET_VERSION);
    const err = std.os.linux.errno(compat_res);
    if (err != .SUCCESS) {
        if (err == .NOSYS) return error.KernelTooOld;
        return error.LandlockNotSupported;
    }
    return @as(u32, @truncate(compat_res));
}

fn openComponentNoFollow(dir_fd: i32, comp_z: [*:0]const u8, out_err: *std.os.linux.E) ?i32 {
    const o_path = @as(u32, @bitCast(std.posix.O{ .PATH = true, .CLOEXEC = true, .NOFOLLOW = true }));
    const fd = std.os.linux.syscall4(
        .openat,
        @as(u64, @bitCast(@as(i64, dir_fd))),
        @intFromPtr(comp_z),
        @as(u64, o_path),
        @as(u64, 0),
    );
    const err = std.os.linux.errno(fd);
    if (err == .SUCCESS) {
        out_err.* = .SUCCESS;
        return @as(i32, @intCast(fd));
    }

    if (err == .LOOP or err == .NOENT or err == .NOTDIR or err == .ACCES or err == .NAMETOOLONG) {
        out_err.* = err;
        return null;
    }

    // Fallback: read-only without O_PATH
    const o_rdonly = @as(u32, @bitCast(std.posix.O{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true }));
    const fd_ro = std.os.linux.syscall4(
        .openat,
        @as(u64, @bitCast(@as(i64, dir_fd))),
        @intFromPtr(comp_z),
        @as(u64, o_rdonly),
        @as(u64, 0),
    );
    const err_ro = std.os.linux.errno(fd_ro);
    if (err_ro == .SUCCESS) {
        out_err.* = .SUCCESS;
        return @as(i32, @intCast(fd_ro));
    }
    out_err.* = err_ro;
    return null;
}

/// Traverse `path_slice` one component at a time with `O_NOFOLLOW`, rejecting
/// any intermediate or final symlink with `ELOOP`. Used as fallback when
/// `openat2(RESOLVE_NO_SYMLINKS)` is unavailable (e.g., kernel < 5.6 or
/// restricted syscall environments).
fn openPathNoFollowWalk(path_slice: []const u8, out_err: *std.os.linux.E) ?i32 {
    if (path_slice.len == 0) {
        out_err.* = .NOENT;
        return null;
    }

    var cur_fd: i32 = std.posix.AT.FDCWD;
    var owns_cur_fd = false;
    var rest = path_slice;

    if (path_slice[0] == '/') {
        const o_root = @as(u32, @bitCast(std.posix.O{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }));
        var root_res = std.os.linux.syscall4(
            .openat,
            @as(u64, @bitCast(@as(i64, std.posix.AT.FDCWD))),
            @intFromPtr("/"),
            @as(u64, o_root),
            @as(u64, 0),
        );
        if (std.os.linux.errno(root_res) != .SUCCESS) {
            const o_root_ro = @as(u32, @bitCast(std.posix.O{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }));
            root_res = std.os.linux.syscall4(
                .openat,
                @as(u64, @bitCast(@as(i64, std.posix.AT.FDCWD))),
                @intFromPtr("/"),
                @as(u64, o_root_ro),
                @as(u64, 0),
            );
            const root_err = std.os.linux.errno(root_res);
            if (root_err != .SUCCESS) {
                out_err.* = root_err;
                return null;
            }
        }
        cur_fd = @as(i32, @intCast(root_res));
        owns_cur_fd = true;
        rest = std.mem.trimStart(u8, path_slice, "/");
        if (rest.len == 0) {
            out_err.* = .SUCCESS;
            return cur_fd;
        }
    }

    var it = std.mem.tokenizeScalar(u8, rest, '/');
    var comp_buf: [std.posix.NAME_MAX + 1]u8 = undefined;
    var current_comp = it.next();
    while (current_comp) |comp| {
        const next_comp = it.next();
        const is_last = (next_comp == null);

        if (std.mem.eql(u8, comp, ".")) {
            current_comp = next_comp;
            continue;
        }
        if (comp.len > std.posix.NAME_MAX) {
            if (owns_cur_fd) _ = std.os.linux.syscall1(.close, @as(u64, @intCast(cur_fd)));
            out_err.* = .NAMETOOLONG;
            return null;
        }

        @memcpy(comp_buf[0..comp.len], comp);
        comp_buf[comp.len] = 0;
        const comp_z: [*:0]const u8 = @ptrCast(&comp_buf[0]);

        var comp_err: std.os.linux.E = .SUCCESS;
        const next_fd_opt = openComponentNoFollow(cur_fd, comp_z, &comp_err);
        if (next_fd_opt == null) {
            if (owns_cur_fd) _ = std.os.linux.syscall1(.close, @as(u64, @intCast(cur_fd)));
            out_err.* = comp_err;
            return null;
        }
        const next_fd = next_fd_opt.?;

        // O_PATH | O_NOFOLLOW opens a symlink itself rather than failing with ELOOP;
        // verify via statx on the opened fd that neither intermediate nor leaf components are symlinks.
        var st: std.os.linux.Statx = undefined;
        const rc_stat = std.os.linux.statx(
            next_fd,
            "",
            std.os.linux.AT.EMPTY_PATH,
            .{ .TYPE = true, .MODE = true },
            &st,
        );
        const stat_err = std.os.linux.errno(rc_stat);
        if (stat_err != .SUCCESS) {
            _ = std.os.linux.syscall1(.close, @as(u64, @intCast(next_fd)));
            if (owns_cur_fd) _ = std.os.linux.syscall1(.close, @as(u64, @intCast(cur_fd)));
            out_err.* = stat_err;
            return null;
        }

        const ftype = st.mode & std.posix.S.IFMT;
        if (ftype == std.posix.S.IFLNK) {
            _ = std.os.linux.syscall1(.close, @as(u64, @intCast(next_fd)));
            if (owns_cur_fd) _ = std.os.linux.syscall1(.close, @as(u64, @intCast(cur_fd)));
            out_err.* = .LOOP;
            return null;
        }
        if (!is_last and ftype != std.posix.S.IFDIR) {
            _ = std.os.linux.syscall1(.close, @as(u64, @intCast(next_fd)));
            if (owns_cur_fd) _ = std.os.linux.syscall1(.close, @as(u64, @intCast(cur_fd)));
            out_err.* = .NOTDIR;
            return null;
        }

        if (owns_cur_fd) _ = std.os.linux.syscall1(.close, @as(u64, @intCast(cur_fd)));
        cur_fd = next_fd;
        owns_cur_fd = true;
        current_comp = next_comp;
    }

    if (!owns_cur_fd) {
        // Path was e.g. "." -> open "." without following symlinks.
        var dot_err: std.os.linux.E = .SUCCESS;
        const dot_fd = openComponentNoFollow(std.posix.AT.FDCWD, ".", &dot_err);
        out_err.* = dot_err;
        return dot_fd;
    }

    out_err.* = .SUCCESS;
    return cur_fd;
}

fn openPathNoFollowWithErrno(path: [*:0]const u8, out_err: *std.os.linux.E) ?i32 {
    const o_path = @as(u32, @bitCast(std.posix.O{ .PATH = true, .CLOEXEC = true, .NOFOLLOW = true }));
    var how = OpenHow{
        .flags = @as(u64, o_path),
        .mode = 0,
        .resolve = RESOLVE_NO_SYMLINKS,
    };
    const fd = std.os.linux.syscall4(
        .openat2,
        @as(u64, @bitCast(@as(i64, std.posix.AT.FDCWD))),
        @intFromPtr(path),
        @intFromPtr(&how),
        @sizeOf(OpenHow),
    );
    const err = std.os.linux.errno(fd);
    if (err == .SUCCESS) {
        const opened_fd: i32 = @intCast(fd);
        var st: std.os.linux.Statx = undefined;
        const rc_stat = std.os.linux.statx(
            opened_fd,
            "",
            std.os.linux.AT.EMPTY_PATH,
            .{ .TYPE = true, .MODE = true },
            &st,
        );
        const stat_err = std.os.linux.errno(rc_stat);
        if (stat_err != .SUCCESS) {
            _ = std.os.linux.syscall1(.close, @as(u64, @intCast(opened_fd)));
            out_err.* = stat_err;
            return null;
        }
        if ((st.mode & std.posix.S.IFMT) == std.posix.S.IFLNK) {
            _ = std.os.linux.syscall1(.close, @as(u64, @intCast(opened_fd)));
            out_err.* = .LOOP;
            return null;
        }
        out_err.* = .SUCCESS;
        return opened_fd;
    }

    // Kernel < 5.6, gVisor, or seccomp-restricted environment without openat2:
    // fall back to component-by-component O_NOFOLLOW traversal.
    if (err == .NOSYS or err == .PERM or err == .INVAL or err == .OPNOTSUPP) {
        return openPathNoFollowWalk(std.mem.span(path), out_err);
    }

    out_err.* = err;
    return null;
}

fn openPathWithErrno(path: [*:0]const u8, no_follow: bool, out_err: *std.os.linux.E) ?i32 {
    if (no_follow) {
        return openPathNoFollowWithErrno(path, out_err);
    }

    const o_path = @as(u32, @bitCast(std.posix.O{ .PATH = true, .CLOEXEC = true }));
    const fd = std.os.linux.syscall4(
        .openat,
        @as(u64, @bitCast(@as(i64, std.posix.AT.FDCWD))),
        @intFromPtr(path),
        @as(u64, o_path),
        @as(u64, 0),
    );
    const err = std.os.linux.errno(fd);
    if (err == .SUCCESS) {
        out_err.* = .SUCCESS;
        return @as(i32, @intCast(fd));
    }

    // Fallback: read-only without O_PATH
    const o_rdonly = @as(u32, @bitCast(std.posix.O{ .ACCMODE = .RDONLY, .CLOEXEC = true }));
    const fd_ro = std.os.linux.syscall4(
        .openat,
        @as(u64, @bitCast(@as(i64, std.posix.AT.FDCWD))),
        @intFromPtr(path),
        @as(u64, o_rdonly),
        @as(u64, 0),
    );
    const err_ro = std.os.linux.errno(fd_ro);
    if (err_ro == .SUCCESS) {
        out_err.* = .SUCCESS;
        return @as(i32, @intCast(fd_ro));
    }
    out_err.* = err_ro;
    return null;
}

fn openPath(path: [*:0]const u8) ?i32 {
    var err: std.os.linux.E = .SUCCESS;
    return openPathWithErrno(path, false, &err);
}

fn createRuleset(handled_access: u64) !i32 {
    const attr = landlock_ruleset_attr{ .handled_access_fs = handled_access };
    const fd = std.os.linux.syscall3(
        .landlock_create_ruleset,
        @intFromPtr(&attr),
        @sizeOf(@TypeOf(attr)),
        @as(u64, 0),
    );
    const err = std.os.linux.errno(fd);
    if (err != .SUCCESS) {
        return switch (err) {
            .OPNOTSUPP => error.LandlockNotSupported,
            .NOSYS => error.KernelTooOld,
            else => error.LandlockFailed,
        };
    }
    return @as(i32, @intCast(fd));
}

/// Attach a `LANDLOCK_RULE_PATH_BENEATH` rule directly to an already-open
/// file descriptor (avoiding path-reopen TOCTOU). Does not close `path_fd`.
pub fn addFdRule(ruleset_fd: i32, path_fd: i32, allowed_access: u64) !void {
    const path_attr = landlock_path_beneath_attr{
        .allowed_access = allowed_access,
        .parent_fd = path_fd,
    };

    const add_res = std.os.linux.syscall4(
        .landlock_add_rule,
        @as(u64, @intCast(ruleset_fd)),
        LANDLOCK_ADD_RULE_PATH_BENEATH,
        @intFromPtr(&path_attr),
        @as(u64, 0),
    );

    if (std.os.linux.errno(add_res) != .SUCCESS) {
        return error.LandlockRuleFailed;
    }
}

fn addPathRule(ruleset_fd: i32, path_fd: i32, allowed_access: u64) !void {
    return addFdRule(ruleset_fd, path_fd, allowed_access);
}

fn applyRuleset(ruleset_fd: i32) !void {
    // Landlock requires PR_SET_NO_NEW_PRIVS for unprivileged processes (without CAP_SYS_ADMIN).
    // Ensure it is set before landlock_restrict_self.
    const prctl_res = std.os.linux.syscall5(.prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if (std.os.linux.errno(prctl_res) != .SUCCESS) {
        _ = std.os.linux.syscall1(.close, @as(u64, @intCast(ruleset_fd)));
        return error.PrctlFailed;
    }

    const restrict_res = std.os.linux.syscall2(
        .landlock_restrict_self,
        @as(u64, @intCast(ruleset_fd)),
        0,
    );
    _ = std.os.linux.syscall1(.close, @as(u64, @intCast(ruleset_fd)));

    if (std.os.linux.errno(restrict_res) != .SUCCESS) {
        return switch (std.os.linux.errno(restrict_res)) {
            .NOSYS => error.KernelTooOld,
            .OPNOTSUPP => error.LandlockNotSupported,
            else => error.LandlockFailed,
        };
    }
}

/// Deny all filesystem access with specific path exceptions.
///
/// This creates a Landlock ruleset that denies everything, then adds
/// exceptions for the specified paths. Paths that cannot be opened are
/// logged with path and errno and skipped.
pub fn denyWithExceptions(rules: []const PathRule) !void {
    if (builtin.os.tag != .linux) return error.UnsupportedPlatform;

    const abi = try getAbiVersion();
    if (abi < 1) return error.LandlockNotSupported;

    var handled_fs: u64 = fs_access_v1;
    if (abi >= 2) handled_fs |= LANDLOCK_ACCESS_FS_REFER;
    if (abi >= 3) handled_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
    if (abi >= 5) handled_fs |= LANDLOCK_ACCESS_FS_IOCTL_DEV;

    const ruleset_fd = try createRuleset(handled_fs);

    // Directory access flags
    const effective_dir_read = (read_access | LANDLOCK_ACCESS_FS_EXECUTE) & handled_fs;
    var effective_dir_rw = (read_access | LANDLOCK_ACCESS_FS_EXECUTE | write_access_v1) & handled_fs;
    if (abi >= 2) effective_dir_rw |= LANDLOCK_ACCESS_FS_REFER;
    if (abi >= 3) effective_dir_rw |= LANDLOCK_ACCESS_FS_TRUNCATE;
    if (abi >= 5) effective_dir_rw |= LANDLOCK_ACCESS_FS_IOCTL_DEV;

    // File / device access flags (never includes directory-only flags like READ_DIR, MAKE_*, REMOVE_*, REFER)
    var file_access_mask = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE;
    if (abi >= 3) file_access_mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
    if (abi >= 5) file_access_mask |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    file_access_mask &= handled_fs;

    const effective_file_read = effective_dir_read & file_access_mask;
    const effective_file_rw = effective_dir_rw & file_access_mask;

    for (rules) |rule| {
        var owned_fd: ?i32 = null;
        defer if (owned_fd) |fd| {
            _ = std.os.linux.syscall1(.close, @as(u64, @intCast(fd)));
        };

        const path_fd: i32 = if (rule.fd) |provided_fd|
            provided_fd
        else blk: {
            var open_err: std.os.linux.E = .SUCCESS;
            const maybe_fd = openPathWithErrno(rule.path, rule.no_follow, &open_err);
            if (maybe_fd == null) {
                if (!(rule.optional and open_err == .NOENT)) {
                    std.debug.print(
                        "[HAJR-LANDLOCK] WARNING: failed to open path '{s}', errno={d} ({s})\n",
                        .{ rule.path, @backingInt(open_err), @tagName(open_err) },
                    );
                }
                continue;
            }
            owned_fd = maybe_fd.?;
            break :blk maybe_fd.?;
        };

        var st: std.os.linux.Statx = undefined;
        const rc_stat = std.os.linux.statx(
            path_fd,
            "",
            std.os.linux.AT.EMPTY_PATH,
            .{ .TYPE = true, .MODE = true },
            &st,
        );
        const stat_err = std.os.linux.errno(rc_stat);
        const is_dir = if (stat_err == .SUCCESS)
            (st.mode & std.posix.S.IFMT) == std.posix.S.IFDIR
        else blk_stat: {
            std.debug.print(
                "[HAJR-LANDLOCK] WARNING: statx failed for '{s}' (fd={d}), errno={d} ({s}); treating as file\n",
                .{ rule.path, path_fd, @backingInt(stat_err), @tagName(stat_err) },
            );
            break :blk_stat false;
        };

        var access: u64 = 0;
        if (rule.write) {
            access = if (is_dir) effective_dir_rw else effective_file_rw;
        } else if (rule.read) {
            access = if (is_dir) effective_dir_read else effective_file_read;
        }

        if (access != 0) {
            addFdRule(ruleset_fd, path_fd, access) catch {
                std.debug.print(
                    "[HAJR-LANDLOCK] ERROR: addFdRule failed for '{s}' (fd={d}, is_dir={}, access=0x{x})\n",
                    .{ rule.path, path_fd, is_dir, access },
                );
                _ = std.os.linux.syscall1(.close, @as(u64, @intCast(ruleset_fd)));
                return error.LandlockRuleFailed;
            };
        }
    }

    try applyRuleset(ruleset_fd);
}

/// Deny all filesystem access (no exceptions).
pub fn denyAllAccess() !void {
    if (builtin.os.tag != .linux) return error.UnsupportedPlatform;

    const abi = try getAbiVersion();
    if (abi < 1) return error.LandlockNotSupported;

    var handled_fs: u64 = fs_access_v1;
    if (abi >= 2) handled_fs |= LANDLOCK_ACCESS_FS_REFER;
    if (abi >= 3) handled_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
    if (abi >= 5) handled_fs |= LANDLOCK_ACCESS_FS_IOCTL_DEV;

    const ruleset_fd = try createRuleset(handled_fs);
    try applyRuleset(ruleset_fd);
}

/// Allow access to a specific path (used for building exception lists).
pub fn allowPathAccess(path: [:0]const u8, allowed_access: u64) !void {
    if (builtin.os.tag != .linux) return error.UnsupportedPlatform;

    const abi = try getAbiVersion();
    if (abi < 1) return error.LandlockNotSupported;

    var handled_fs: u64 = fs_access_v1;
    if (abi >= 2) handled_fs |= LANDLOCK_ACCESS_FS_REFER;
    if (abi >= 3) handled_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
    if (abi >= 5) handled_fs |= LANDLOCK_ACCESS_FS_IOCTL_DEV;

    const ruleset_fd = try createRuleset(handled_fs);

    var open_err: std.os.linux.E = .SUCCESS;
    const path_fd_opt = openPathWithErrno(path.ptr, false, &open_err);
    if (path_fd_opt == null) {
        std.debug.print(
            "[HAJR-LANDLOCK] ERROR: allowPathAccess failed to open path '{s}', errno={d} ({s})\n",
            .{ path, @backingInt(open_err), @tagName(open_err) },
        );
        _ = std.os.linux.syscall1(.close, @as(u64, @intCast(ruleset_fd)));
        return error.PathOpenFailed;
    }
    const path_fd = path_fd_opt.?;
    defer _ = std.os.linux.syscall1(.close, @as(u64, @intCast(path_fd)));

    var st: std.os.linux.Statx = undefined;
    const rc_stat = std.os.linux.statx(
        path_fd,
        "",
        std.os.linux.AT.EMPTY_PATH,
        .{ .TYPE = true, .MODE = true },
        &st,
    );
    const stat_err = std.os.linux.errno(rc_stat);
    const is_dir = if (stat_err == .SUCCESS)
        (st.mode & std.posix.S.IFMT) == std.posix.S.IFDIR
    else blk_stat2: {
        std.debug.print(
            "[HAJR-LANDLOCK] WARNING: statx failed for '{s}' (fd={d}), errno={d} ({s}); treating as file\n",
            .{ path, path_fd, @backingInt(stat_err), @tagName(stat_err) },
        );
        break :blk_stat2 false;
    };

    var access = allowed_access & handled_fs;
    if (!is_dir) {
        var file_mask = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE;
        if (abi >= 3) file_mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
        if (abi >= 5) file_mask |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
        access &= (file_mask & handled_fs);
    }

    const path_attr = landlock_path_beneath_attr{
        .allowed_access = access,
        .parent_fd = path_fd,
    };

    const add_res = std.os.linux.syscall4(
        .landlock_add_rule,
        @as(u64, @intCast(ruleset_fd)),
        LANDLOCK_ADD_RULE_PATH_BENEATH,
        @intFromPtr(&path_attr),
        @as(u64, 0),
    );
    const add_err = std.os.linux.errno(add_res);
    if (add_err != .SUCCESS) {
        std.debug.print(
            "[HAJR-LANDLOCK] ERROR: addPathRule failed for '{s}' (is_dir={}, access=0x{x}), errno={d} ({s})\n",
            .{ path, is_dir, access, @backingInt(add_err), @tagName(add_err) },
        );
        _ = std.os.linux.syscall1(.close, @as(u64, @intCast(ruleset_fd)));
        return error.LandlockRuleFailed;
    }

    try applyRuleset(ruleset_fd);
}

test "landlock abi version query on linux" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const abi = try getAbiVersion();
    try std.testing.expect(abi >= 1);
}

test "landlock denies disallowed paths in child process" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    const res_fork = std.os.linux.syscall0(.fork);
    if (res_fork == 0) {
        // In child process: test lockdown with /tmp exception
        const rules = [_]PathRule{
            .{ .path = "/tmp", .read = true, .write = true },
        };
        denyWithExceptions(&rules) catch |err| {
            std.debug.print("[HAJR-TEST] denyWithExceptions failed: {}\n", .{err});
            _ = std.os.linux.syscall1(.exit_group, 10);
        };

        // Allowed path check: /tmp should be openable
        const o_rdonly = @as(u32, @bitCast(std.posix.O{ .ACCMODE = .RDONLY, .CLOEXEC = true }));
        const check_tmp = std.os.linux.syscall4(
            .openat,
            @as(u64, @bitCast(@as(i64, std.posix.AT.FDCWD))),
            @intFromPtr("/tmp"),
            @as(u64, o_rdonly),
            0,
        );
        if (std.os.linux.errno(check_tmp) != .SUCCESS) _ = std.os.linux.syscall1(.exit_group, 11);
        _ = std.os.linux.syscall1(.close, check_tmp);

        // Denied path check: /etc/shadow should return EACCES
        const check_denied = std.os.linux.syscall4(
            .openat,
            @as(u64, @bitCast(@as(i64, std.posix.AT.FDCWD))),
            @intFromPtr("/etc/shadow"),
            @as(u64, o_rdonly),
            0,
        );
        if (std.os.linux.errno(check_denied) != .ACCES) _ = std.os.linux.syscall1(.exit_group, 12);

        _ = std.os.linux.syscall1(.exit_group, 0);
    }

    var status: i32 = 0;
    _ = std.os.linux.syscall4(.wait4, res_fork, @intFromPtr(&status), 0, 0);
    const exit_code = (status >> 8) & 0xff;
    try std.testing.expectEqual(@as(i32, 0), exit_code);
}

test "openPathWithErrno rejects symlinks with ELOOP when no_follow is true" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    var threaded_io = std.Io.Threaded.init(std.heap.page_allocator, .{});
    defer threaded_io.deinit();
    const io = threaded_io.io();

    const pid = std.os.linux.getpid();
    var base_buf: [128]u8 = undefined;
    const base_dir = try std.fmt.bufPrint(&base_buf, "/tmp/hajr-landlock-nofollow-{d}", .{pid});
    var target_buf: [160]u8 = undefined;
    const target_dir = try bufPrintZ(&target_buf, "{s}/target", .{base_dir});
    var link_buf: [160]u8 = undefined;
    const link_path = try bufPrintZ(&link_buf, "{s}/link", .{base_dir});

    const cwd = std.Io.Dir.cwd();
    _ = try cwd.createDirPathStatus(io, target_dir, .fromMode(0o700));
    defer cwd.deleteTree(io, base_dir) catch {};

    const sym_rc = std.os.linux.syscall3(
        .symlinkat,
        @intFromPtr(target_dir.ptr),
        @as(u64, @bitCast(@as(i64, std.posix.AT.FDCWD))),
        @intFromPtr(link_path.ptr),
    );
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(sym_rc));

    // Real directory succeeds with no_follow = true
    var err_dir: std.os.linux.E = .SUCCESS;
    const dir_fd = openPathWithErrno(target_dir.ptr, true, &err_dir);
    try std.testing.expect(dir_fd != null);
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, err_dir);
    _ = std.os.linux.syscall1(.close, @as(u64, @intCast(dir_fd.?)));

    // Symlink is rejected with ELOOP when no_follow = true
    var err_link: std.os.linux.E = .SUCCESS;
    const link_fd = openPathWithErrno(link_path.ptr, true, &err_link);
    try std.testing.expect(link_fd == null);
    try std.testing.expectEqual(std.os.linux.E.LOOP, err_link);

    // Symlink is still allowed when no_follow = false
    var err_follow: std.os.linux.E = .SUCCESS;
    const follow_fd = openPathWithErrno(link_path.ptr, false, &err_follow);
    try std.testing.expect(follow_fd != null);
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, err_follow);
    _ = std.os.linux.syscall1(.close, @as(u64, @intCast(follow_fd.?)));
}

test "openPathWithErrno rejects intermediate parent symlink with ELOOP when no_follow is true" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    var threaded_io = std.Io.Threaded.init(std.heap.page_allocator, .{});
    defer threaded_io.deinit();
    const io = threaded_io.io();

    const pid = std.os.linux.getpid();
    var base_buf: [128]u8 = undefined;
    const base_dir = try std.fmt.bufPrint(&base_buf, "/tmp/hajr-landlock-parent-sym-{d}", .{pid});
    var real_parent_buf: [160]u8 = undefined;
    const real_parent = try bufPrintZ(&real_parent_buf, "{s}/real-parent", .{base_dir});
    var real_leaf_buf: [192]u8 = undefined;
    const real_leaf = try bufPrintZ(&real_leaf_buf, "{s}/real-parent/.zawra-webprocess-cache", .{base_dir});
    var sym_parent_buf: [160]u8 = undefined;
    const sym_parent = try bufPrintZ(&sym_parent_buf, "{s}/sym-parent", .{base_dir});
    var sym_leaf_buf: [192]u8 = undefined;
    const sym_leaf = try bufPrintZ(&sym_leaf_buf, "{s}/sym-parent/.zawra-webprocess-cache", .{base_dir});

    const cwd = std.Io.Dir.cwd();
    _ = try cwd.createDirPathStatus(io, real_leaf, .fromMode(0o700));
    defer cwd.deleteTree(io, base_dir) catch {};

    const sym_rc = std.os.linux.syscall3(
        .symlinkat,
        @intFromPtr(real_parent.ptr),
        @as(u64, @bitCast(@as(i64, std.posix.AT.FDCWD))),
        @intFromPtr(sym_parent.ptr),
    );
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(sym_rc));

    // Real path with no symlinks succeeds with no_follow = true
    var err_real: std.os.linux.E = .SUCCESS;
    const real_fd = openPathWithErrno(real_leaf.ptr, true, &err_real);
    try std.testing.expect(real_fd != null);
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, err_real);
    _ = std.os.linux.syscall1(.close, @as(u64, @intCast(real_fd.?)));

    // Intermediate parent symlink is rejected with ELOOP via openPathWithErrno
    var err_sym: std.os.linux.E = .SUCCESS;
    const sym_fd = openPathWithErrno(sym_leaf.ptr, true, &err_sym);
    try std.testing.expect(sym_fd == null);
    try std.testing.expectEqual(std.os.linux.E.LOOP, err_sym);

    // Fallback component-by-component walk also rejects intermediate parent symlink with ELOOP
    var err_walk: std.os.linux.E = .SUCCESS;
    const walk_fd = openPathNoFollowWalk(sym_leaf, &err_walk);
    try std.testing.expect(walk_fd == null);
    try std.testing.expectEqual(std.os.linux.E.LOOP, err_walk);

    // Fallback walk succeeds on real non-symlink path
    var err_walk_ok: std.os.linux.E = .SUCCESS;
    const walk_ok_fd = openPathNoFollowWalk(real_leaf, &err_walk_ok);
    try std.testing.expect(walk_ok_fd != null);
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, err_walk_ok);
    _ = std.os.linux.syscall1(.close, @as(u64, @intCast(walk_ok_fd.?)));

    // Following intermediate symlink remains allowed when no_follow = false
    var err_follow: std.os.linux.E = .SUCCESS;
    const follow_fd = openPathWithErrno(sym_leaf.ptr, false, &err_follow);
    try std.testing.expect(follow_fd != null);
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, err_follow);
    _ = std.os.linux.syscall1(.close, @as(u64, @intCast(follow_fd.?)));
}

/// Zig 0.17 removed `std.fmt.bufPrintZ`; format with a trailing NUL.
fn bufPrintZ(buf: []u8, comptime fmt: []const u8, args: anytype) ![:0]u8 {
    const s = try std.fmt.bufPrint(buf, fmt, args);
    if (s.len >= buf.len) return error.NoSpaceLeft;
    buf[s.len] = 0;
    return buf[0..s.len :0];
}
