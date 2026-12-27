const std = @import("std");
const builtin = @import("builtin");
const hw = @import("../hw/mod.zig");

pub const SpawnError = error{
    SpawnFailed,
    MemoryAllocationFailed,
    NamespaceFailed,
    PkeyFailed,
    UnsupportedPlatform,
};

pub const ExitPacket = extern struct {
    pid: u32,
    status: u32,
};

pub var g_supervisor_status_fds: [8]i32 = @splat(-1);
pub var g_last_supervisor_status_fd: i32 = -1;

pub fn getSupervisorStatusFd(process_type: u32) i32 {
    if (process_type < g_supervisor_status_fds.len and g_supervisor_status_fds[process_type] != -1) {
        return g_supervisor_status_fds[process_type];
    }
    return g_last_supervisor_status_fd;
}

pub fn spawnCompartment(
    allocator: std.mem.Allocator,
    path: []const u8,
    argv: []const []const u8,
    out_socket: *i32,
) !u32 {
    // Android has no fork/unshare/execve compartment model in Hajr. Auxiliary
    // processes are isolatedProcess Services; their rings are attached via FD
    // passing and hajr_ring_map_with_signal. Do not attempt any Linux fallback.
    if (comptime hw.os.isAndroid()) return error.UnsupportedPlatform;

    if (comptime builtin.os.tag == .linux) {
        // 1. Prepare all data BEFORE fork (async-signal-safe)
        const path_z = try dupeZ(allocator, path);
        defer allocator.free(path_z);

        var c_argv = try allocator.alloc(?[*:0]const u8, argv.len + 1);
        @memset(c_argv, null);
        defer {
            for (c_argv[0..argv.len]) |arg| {
                if (arg) |ptr| allocator.free(std.mem.span(ptr));
            }
            allocator.free(c_argv);
        }
        for (argv, 0..) |arg, i| {
            c_argv[i] = (try dupeZ(allocator, arg)).ptr;
        }
        c_argv[argv.len] = null;

        // Inherit parent's environment so child gets ZAWRA_HAJR_* vars for IPC bootstrap
        const envp: [*:null]?[*:0]const u8 = @ptrCast(std.c.environ);

        // WebProcess: redirect XDG_CACHE_HOME to a renderer-private cache
        // root so Fontconfig/Mesa never use the shared ~/.cache/fontconfig
        // (see hw.os.formatWebProcessCacheDir). Created 0700 pre-fork; only
        // the child's execve envp is replaced -- the parent's environment is
        // untouched, so other process kinds keep the shared cache. All
        // allocations are pre-fork, hence visible in the child after fork
        // (same pattern as path_z/c_argv above); best-effort: on failure the
        // child simply inherits the parent env unchanged.
        var child_env_entry_z: ?[:0]u8 = null;
        defer if (child_env_entry_z) |entry| allocator.free(entry);
        var child_envp: ?[]?[*:0]const u8 = null;
        defer if (child_envp) |e| allocator.free(e);
        if (std.mem.indexOf(u8, path, "WebProcess") != null) {
            var cache_buf: [4096]u8 = undefined;
            if (hw.os.resolveWebProcessCacheDir(&cache_buf)) |cache_dir| {
                const cache_ok = blk: {
                    hw.os.ensureWebProcessCacheDir(cache_dir) catch |err| {
                        std.debug.print("[HAJR-SPAWN] WARNING: failed to create WebProcess private cache '{s}': {}\n", .{ cache_dir, err });
                        break :blk false;
                    };
                    break :blk true;
                };
                if (cache_ok) {
                    var entry_buf: [4128]u8 = undefined;
                    if (bufPrintZ(&entry_buf, "XDG_CACHE_HOME={s}", .{cache_dir})) |entry_slice| {
                        if (dupeZ(allocator, entry_slice)) |entry_z| {
                            child_env_entry_z = entry_z;
                            var env_count: usize = 0;
                            while (envp[env_count] != null) env_count += 1;
                            if (allocator.alloc(?[*:0]const u8, env_count + 2)) |new_envp| {
                                var out_idx: usize = 0;
                                var in_idx: usize = 0;
                                while (in_idx < env_count) : (in_idx += 1) {
                                    const env_ptr = envp[in_idx].?;
                                    const entry = std.mem.span(env_ptr);
                                    if (std.mem.startsWith(u8, entry, "XDG_CACHE_HOME=")) continue;
                                    new_envp[out_idx] = env_ptr;
                                    out_idx += 1;
                                }
                                new_envp[out_idx] = entry_z.ptr;
                                new_envp[out_idx + 1] = null;
                                child_envp = new_envp;
                            } else |_| {}
                        } else |_| {}
                    } else |_| {}
                }
            }
        }
        var exec_envp: [*:null]?[*:0]const u8 = envp;
        if (child_envp) |e| exec_envp = @ptrCast(e.ptr);

        // Create status pipe for PID 1 supervisor to report child exit status to UI process
        var status_pipe: [2]i32 = [_]i32{ -1, -1 };
        const res_pipe = std.os.linux.pipe2(&status_pipe, .{ .CLOEXEC = true });
        const pipe_ok = (std.os.linux.errno(res_pipe) == .SUCCESS);

        const parent_pid = std.os.linux.syscall0(.getpid);
        const is_network_process = (std.mem.indexOf(u8, path, "NetworkProcess") != null);

        // On Linux, we use namespaces and MPK
        const res_fork = std.os.linux.syscall0(.fork);
        if (std.os.linux.errno(res_fork) != .SUCCESS) {
            if (pipe_ok) {
                _ = std.os.linux.syscall1(.close, @as(usize, @bitCast(@as(isize, status_pipe[0]))));
                _ = std.os.linux.syscall1(.close, @as(usize, @bitCast(@as(isize, status_pipe[1]))));
            }
            return error.SpawnFailed;
        }
        const pid = res_fork;

        if (pid == 0) {
            // Child process - ONLY ASYNC-SIGNAL-SAFE CODE HERE
            if (pipe_ok) {
                _ = std.os.linux.syscall1(.close, @as(usize, @bitCast(@as(isize, status_pipe[0]))));
            }

            // Kill this intermediate child if the UIProcess dies.
            // PR_SET_PDEATHSIG = 1, SIGKILL = 9
            if (std.os.linux.errno(std.os.linux.syscall2(.prctl, 1, 9)) != .SUCCESS) {
                const msg = "[HAJR-PROC] WARNING: prctl(PR_SET_PDEATHSIG) failed in intermediate child\n";
                _ = std.os.linux.syscall3(.write, 2, @intFromPtr(msg.ptr), msg.len);
            }
            if (std.os.linux.syscall0(.getppid) != parent_pid) {
                hw.os.exitProcess(1);
            }

            // Capture UID/GID BEFORE entering user namespace (inside new ns, getuid returns 65534)
            const parent_uid = std.os.linux.syscall0(.getuid);
            const parent_gid = std.os.linux.syscall0(.getgid);

            // 1. Create user namespace (always succeeds for unprivileged users)
            const user_ns_flags: u32 = std.os.linux.CLONE.NEWUSER;
            const res_userns = std.os.linux.syscall1(.unshare, user_ns_flags);
            if (std.os.linux.errno(res_userns) != .SUCCESS) {
                const err_msg = "[HAJR-CHILD] WARNING: CLONE_NEWUSER failed, trying fallback without user namespace...\n";
                _ = std.os.linux.syscall3(.write, 2, @intFromPtr(err_msg.ptr), err_msg.len);
                // Fallback: try without user namespace (requires root)
                var fallback_flags: u32 = std.os.linux.CLONE.NEWNS | std.os.linux.CLONE.NEWPID | std.os.linux.CLONE.NEWIPC | std.os.linux.CLONE.NEWUTS;
                if (!is_network_process) fallback_flags |= std.os.linux.CLONE.NEWNET;
                var res_fallback = std.os.linux.syscall1(.unshare, fallback_flags);
                if (std.os.linux.errno(res_fallback) != .SUCCESS) {
                    const err_msg_fb = "[HAJR-CHILD] WARNING: extended namespace unshare failed, falling back to NEWNS|NEWPID\n";
                    _ = std.os.linux.syscall3(.write, 2, @intFromPtr(err_msg_fb.ptr), err_msg_fb.len);
                    res_fallback = std.os.linux.syscall1(.unshare, std.os.linux.CLONE.NEWNS | std.os.linux.CLONE.NEWPID);
                }
                if (std.os.linux.errno(res_fallback) != .SUCCESS) {
                    const err_msg2 = "[HAJR-CHILD] FATAL: unshare failed (need root or user namespaces)\n";
                    _ = std.os.linux.syscall3(.write, 2, @intFromPtr(err_msg2.ptr), err_msg2.len);
                    hw.os.exitProcess(1);
                }
                isolateMountNamespace();
            } else {
                // Write /proc/self/setgroups "deny" (required before gid_map)
                const fd_sg = std.os.linux.syscall4(.openat, @as(usize, @bitCast(@as(isize, -100))), @intFromPtr("/proc/self/setgroups"), @as(usize, 1), 0); // AT_FDCWD, O_WRONLY
                if (@as(isize, @bitCast(fd_sg)) >= 0) {
                    const deny = "deny\n";
                    const written = std.os.linux.syscall3(.write, fd_sg, @intFromPtr(deny.ptr), deny.len);
                    if (@as(isize, @bitCast(written)) != deny.len) {
                        const err_msg = "[HAJR-CHILD] WARNING: failed to write setgroups, continuing...\n";
                        _ = std.os.linux.syscall3(.write, 2, @intFromPtr(err_msg.ptr), err_msg.len);
                    }
                    _ = std.os.linux.syscall1(.close, fd_sg);
                } else {
                    // ENOENT is OK for kernels < 3.19, other errors are non-fatal
                    // (setgroups denial is best-effort; gid_map write will catch failures)
                    const err_no = std.os.linux.errno(fd_sg);
                    if (err_no != .NOENT) {
                        const err_msg = "[HAJR-CHILD] WARNING: failed to open setgroups, continuing...\n";
                        _ = std.os.linux.syscall3(.write, 2, @intFromPtr(err_msg.ptr), err_msg.len);
                    }
                }

                // Restore dumpable state so /proc/self/ files are owned by us, not root.
                // Non-dumpable processes have their /proc/self/ files root-owned, causing EPERM on uid_map writes.
                const res_prctl = std.os.linux.syscall2(.prctl, 4, 1); // PR_SET_DUMPABLE = 4, 1 = true
                const prctl_err = std.os.linux.errno(res_prctl);
                if (prctl_err != .SUCCESS) {
                    var buf: [64]u8 = undefined;
                    const msg = std.fmt.bufPrint(&buf, "[HAJR-CHILD] DIAG: prctl(PR_SET_DUMPABLE) failed, errno={d}\n", .{@backingInt(prctl_err)}) catch "prctl failed\n";
                    _ = std.os.linux.syscall3(.write, 2, @intFromPtr(msg.ptr), msg.len);
                }

                // Log UID info for debugging
                const ns_uid = std.os.linux.syscall0(.getuid);
                const ns_euid = std.os.linux.syscall0(.geteuid);
                {
                    var buf: [128]u8 = undefined;
                    const msg = std.fmt.bufPrint(&buf, "[HAJR-CHILD] DIAG: parent_uid={d} ns_uid={d} ns_euid={d}\n", .{ parent_uid, ns_uid, ns_euid }) catch "uid info\n";
                    _ = std.os.linux.syscall3(.write, 2, @intFromPtr(msg.ptr), msg.len);
                }

                // Map namespace root -> host UID (so child appears as host user, not nobody)
                const fd_uid = std.os.linux.syscall4(.openat, @as(usize, @bitCast(@as(isize, -100))), @intFromPtr("/proc/self/uid_map"), @as(usize, 1), 0); // AT_FDCWD, O_WRONLY
                if (@as(isize, @bitCast(fd_uid)) < 0) {
                    const err_no = std.os.linux.errno(fd_uid);
                    var buf: [96]u8 = undefined;
                    const msg = std.fmt.bufPrint(&buf, "[HAJR-CHILD] WARNING: failed to open uid_map, errno={d}, continuing...\n", .{@backingInt(err_no)}) catch "uid_map open failed\n";
                    _ = std.os.linux.syscall3(.write, 2, @intFromPtr(msg.ptr), msg.len);
                } else {
                    var uid_buf: [32]u8 = undefined;
                    const uid_str = std.fmt.bufPrint(&uid_buf, "0 {d} 1\n", .{parent_uid}) catch unreachable;
                    const uid_written = std.os.linux.syscall3(.write, fd_uid, @intFromPtr(uid_str.ptr), uid_str.len);
                    _ = std.os.linux.syscall1(.close, fd_uid);
                    if (@as(isize, @bitCast(uid_written)) != uid_str.len) {
                        const err_no = std.os.linux.errno(uid_written);
                        var buf: [96]u8 = undefined;
                        const msg = std.fmt.bufPrint(&buf, "[HAJR-CHILD] WARNING: failed to write uid_map, errno={d}, continuing...\n", .{@backingInt(err_no)}) catch "uid_map write failed\n";
                        _ = std.os.linux.syscall3(.write, 2, @intFromPtr(msg.ptr), msg.len);
                    } else {
                        const ok_msg = "[HAJR-CHILD] DIAG: uid_map write succeeded\n";
                        _ = std.os.linux.syscall3(.write, 2, @intFromPtr(ok_msg.ptr), ok_msg.len);
                    }
                }

                // Map namespace root -> host GID
                const ns_gid = std.os.linux.syscall0(.getgid);
                const ns_egid = std.os.linux.syscall0(.getegid);
                {
                    var buf: [128]u8 = undefined;
                    const msg = std.fmt.bufPrint(&buf, "[HAJR-CHILD] DIAG: parent_gid={d} ns_gid={d} ns_egid={d}\n", .{ parent_gid, ns_gid, ns_egid }) catch "gid info\n";
                    _ = std.os.linux.syscall3(.write, 2, @intFromPtr(msg.ptr), msg.len);
                }
                const fd_gid = std.os.linux.syscall4(.openat, @as(usize, @bitCast(@as(isize, -100))), @intFromPtr("/proc/self/gid_map"), @as(usize, 1), 0); // AT_FDCWD, O_WRONLY
                if (@as(isize, @bitCast(fd_gid)) < 0) {
                    const err_no = std.os.linux.errno(fd_gid);
                    var buf: [96]u8 = undefined;
                    const msg = std.fmt.bufPrint(&buf, "[HAJR-CHILD] WARNING: failed to open gid_map, errno={d}, continuing...\n", .{@backingInt(err_no)}) catch "gid_map open failed\n";
                    _ = std.os.linux.syscall3(.write, 2, @intFromPtr(msg.ptr), msg.len);
                } else {
                    var gid_buf: [32]u8 = undefined;
                    const gid_str = std.fmt.bufPrint(&gid_buf, "0 {d} 1\n", .{parent_gid}) catch unreachable;
                    const gid_written = std.os.linux.syscall3(.write, fd_gid, @intFromPtr(gid_str.ptr), gid_str.len);
                    _ = std.os.linux.syscall1(.close, fd_gid);
                    if (@as(isize, @bitCast(gid_written)) != gid_str.len) {
                        const err_no = std.os.linux.errno(gid_written);
                        var buf: [96]u8 = undefined;
                        const msg = std.fmt.bufPrint(&buf, "[HAJR-CHILD] WARNING: failed to write gid_map, errno={d}, continuing...\n", .{@backingInt(err_no)}) catch "gid_map write failed\n";
                        _ = std.os.linux.syscall3(.write, 2, @intFromPtr(msg.ptr), msg.len);
                    } else {
                        const ok_msg2 = "[HAJR-CHILD] DIAG: gid_map write succeeded\n";
                        _ = std.os.linux.syscall3(.write, 2, @intFromPtr(ok_msg2.ptr), ok_msg2.len);
                    }
                }

                // Now create mount, PID, IPC, UTS (and NET for non-network) namespaces
                var ns_flags: u32 = std.os.linux.CLONE.NEWNS | std.os.linux.CLONE.NEWPID | std.os.linux.CLONE.NEWIPC | std.os.linux.CLONE.NEWUTS;
                if (!is_network_process) ns_flags |= std.os.linux.CLONE.NEWNET;
                var res_ns = std.os.linux.syscall1(.unshare, ns_flags);
                if (std.os.linux.errno(res_ns) != .SUCCESS) {
                    const err_msg_fb = "[HAJR-CHILD] WARNING: extended namespace unshare failed, falling back to NEWNS|NEWPID\n";
                    _ = std.os.linux.syscall3(.write, 2, @intFromPtr(err_msg_fb.ptr), err_msg_fb.len);
                    res_ns = std.os.linux.syscall1(.unshare, std.os.linux.CLONE.NEWNS | std.os.linux.CLONE.NEWPID);
                }
                if (std.os.linux.errno(res_ns) != .SUCCESS) {
                    const err_msg = "[HAJR-CHILD] FATAL: unshare(NEWNS|NEWPID) failed\n";
                    _ = std.os.linux.syscall3(.write, 2, @intFromPtr(err_msg.ptr), err_msg.len);
                    hw.os.exitProcess(1);
                }
                isolateMountNamespace();
            }

            // Fork again so the grandchild becomes PID 1 in the new PID namespace.
            // CLONE_NEWPID only takes effect on the next fork/clone, not execve.
            const res_fork2 = std.os.linux.syscall0(.fork);
            if (std.os.linux.errno(res_fork2) != .SUCCESS) {
                const err_msg = "[HAJR-CHILD] FATAL: second fork for PID namespace failed\n";
                _ = std.os.linux.syscall3(.write, 2, @intFromPtr(err_msg.ptr), err_msg.len);
                hw.os.exitProcess(1);
            }
            if (res_fork2 != 0) {
                // Intermediate child: close write end of status pipe so supervisor is sole writer
                if (pipe_ok) {
                    _ = std.os.linux.syscall1(.close, @as(usize, @bitCast(@as(isize, status_pipe[1]))));
                }
                // Intermediate child: wait for grandchild (PID 1 supervisor) and forward exit status
                var status_mid: u32 = 0;
                _ = std.os.linux.syscall4(.wait4, res_fork2, @intFromPtr(&status_mid), 0, 0);
                if (std.posix.W.IFEXITED(status_mid)) {
                    hw.os.exitProcess(std.posix.W.EXITSTATUS(status_mid));
                } else if (std.posix.W.IFSIGNALED(status_mid)) {
                    const sig_mid = @backingInt(std.posix.W.TERMSIG(status_mid));
                    hw.os.exitProcess(128 + @as(u8, @truncate(sig_mid)));
                } else {
                    hw.os.exitProcess(1);
                }
            }
            // Grandchild continues here as PID 1 in new PID namespace

            // Kill this supervisor if the intermediate child dies.
            if (std.os.linux.errno(std.os.linux.syscall2(.prctl, 1, 9)) != .SUCCESS) {
                const msg = "[HAJR-SUPERVISOR] WARNING: prctl(PR_SET_PDEATHSIG) failed\n";
                _ = std.os.linux.syscall3(.write, 2, @intFromPtr(msg.ptr), msg.len);
            }

            // Do NOT execve untrusted WebKit binary as PID 1 (prevents Linux PID 1 signal immunity).
            // Instead, PID 1 acts as a minimal Supervisor: forks PID 2, wait4, forwards exit status.
            const res_fork3 = std.os.linux.syscall0(.fork);
            if (std.os.linux.errno(res_fork3) != .SUCCESS) {
                const err_msg = "[HAJR-SUPERVISOR] FATAL: third fork for PID 2 failed\n";
                _ = std.os.linux.syscall3(.write, 2, @intFromPtr(err_msg.ptr), err_msg.len);
                hw.os.exitProcess(1);
            }
            if (res_fork3 != 0) {
                // === PID 1 Supervisor ===
                const pid2 = res_fork3;
                var status_child: u32 = 0;
                _ = std.os.linux.syscall4(.wait4, pid2, @intFromPtr(&status_child), 0, 0);

                if (pipe_ok) {
                    const packet = ExitPacket{
                        .pid = @as(u32, @intCast(pid2)),
                        .status = status_child,
                    };
                    const w_rc = std.os.linux.syscall3(
                        .write,
                        @as(usize, @bitCast(@as(isize, status_pipe[1]))),
                        @intFromPtr(&packet),
                        @sizeOf(ExitPacket),
                    );
                    if (std.os.linux.errno(w_rc) != .SUCCESS or w_rc != @sizeOf(ExitPacket)) {
                        const w_msg = "[HAJR-SUPERVISOR] WARNING: failed to write ExitPacket to status_pipe\n";
                        _ = std.os.linux.syscall3(.write, 2, @intFromPtr(w_msg.ptr), w_msg.len);
                    }
                    _ = std.os.linux.syscall1(.close, @as(usize, @bitCast(@as(isize, status_pipe[1]))));
                }

                if (std.posix.W.IFSIGNALED(status_child)) {
                    const sig = @backingInt(std.posix.W.TERMSIG(status_child));
                    var diag_buf: [256]u8 = undefined;
                    const diag_msg = std.fmt.bufPrint(
                        &diag_buf,
                        "[HAJR-SUPERVISOR] Process {s} (PID 2) terminated by signal {d}\n",
                        .{ path, sig },
                    ) catch "[HAJR-SUPERVISOR] Process (PID 2) terminated by signal\n";
                    _ = std.os.linux.syscall3(.write, 2, @intFromPtr(diag_msg.ptr), diag_msg.len);
                    hw.os.exitProcess(128 + @as(u8, @truncate(sig)));
                } else if (std.posix.W.IFEXITED(status_child)) {
                    const exit_code = std.posix.W.EXITSTATUS(status_child);
                    hw.os.exitProcess(exit_code);
                } else {
                    hw.os.exitProcess(1);
                }
            }

            // === PID 2 Child ===
            // Kill PID 2 if PID 1 supervisor dies.
            if (std.os.linux.errno(std.os.linux.syscall2(.prctl, 1, 9)) != .SUCCESS) {
                const msg = "[HAJR-SUPERVISOR] WARNING: prctl(PR_SET_PDEATHSIG) failed\n";
                _ = std.os.linux.syscall3(.write, 2, @intFromPtr(msg.ptr), msg.len);
            }
            if (std.os.linux.syscall0(.getppid) != 1) {
                hw.os.exitProcess(1);
            }

            // Explicitly close write end of status pipe in PID 2 before execve
            if (pipe_ok) {
                _ = std.os.linux.syscall1(.close, @as(usize, @bitCast(@as(isize, status_pipe[1]))));
            }

            // 2. Preserve the socket FD (signal1_fd)
            if (out_socket.* != -1) {
                const fd = out_socket.*;
                const res_fcntl = std.os.linux.syscall3(.fcntl, @as(usize, @intCast(fd)), 1, 0); // F_GETFD
                if (std.os.linux.errno(res_fcntl) == .SUCCESS) {
                    const flags_fd: usize = res_fcntl;
                    _ = std.os.linux.syscall3(.fcntl, @as(usize, @intCast(fd)), 2, flags_fd & ~@as(usize, 1)); // F_SETFD, ~FD_CLOEXEC
                }
            }

            // 3. Preserve all Hajr FDs (read from env, remove CLOEXEC so they survive execve)
            //    Ring buffer memfd FDs are created with MFD_CLOEXEC; without removing it,
            //    execve closes them and the child cannot mmap the shared rings.
            //    The parent pidfd also needs CLOEXEC cleared for hajr_ipc_set_other_pidfd.
            const hajr_fd_prefixes = [_][]const u8{
                "ZAWRA_HAJR_SIGNAL1=",
                "ZAWRA_HAJR_SIGNAL2=",
                "ZAWRA_HAJR_RING1=",
                "ZAWRA_HAJR_RING2=",
                "ZAWRA_HAJR_PARENT_PIDFD=",
                "ZAWRA_HAJR_FDTRANSFER=",
            };
            var i_env: usize = 0;
            while (envp[i_env]) |env_ptr| : (i_env += 1) {
                const entry = std.mem.span(env_ptr);
                for (hajr_fd_prefixes) |prefix| {
                    if (std.mem.startsWith(u8, entry, prefix)) {
                        const fd_val = std.fmt.parseInt(i32, entry[prefix.len..], 10) catch break;
                        if (fd_val != -1) {
                            const res_fcntl2 = std.os.linux.syscall3(.fcntl, @as(usize, @intCast(fd_val)), 1, 0); // F_GETFD
                            if (std.os.linux.errno(res_fcntl2) == .SUCCESS) {
                                const flags_fd2: usize = res_fcntl2;
                                _ = std.os.linux.syscall3(.fcntl, @as(usize, @intCast(fd_val)), 2, flags_fd2 & ~@as(usize, 1)); // F_SETFD, ~FD_CLOEXEC
                            }
                        }
                        break;
                    }
                }
            }

            // 4. Exec the process (with inherited environment, except the
            //    WebProcess-only XDG_CACHE_HOME override built pre-fork)
            const res_exec = std.os.linux.syscall3(.execve, @intFromPtr(path_z.ptr), @intFromPtr(c_argv.ptr), @intFromPtr(exec_envp));
            const exec_err = std.os.linux.errno(res_exec);
            var err_buf: [128]u8 = undefined;
            const err_str = std.fmt.bufPrint(&err_buf, "[HAJR-CHILD] FATAL: execve '{s}' failed, errno={s}\n", .{ path, @tagName(exec_err) }) catch "execve failed\n";
            _ = std.os.linux.syscall3(.write, 2, @intFromPtr(err_str.ptr), err_str.len);
            hw.os.exitProcess(1);
        } else {
            // Parent process
            if (pipe_ok) {
                _ = std.os.linux.syscall1(.close, @as(usize, @bitCast(@as(isize, status_pipe[1]))));

                var proc_idx: ?usize = null;
                if (std.mem.indexOf(u8, path, "WebProcess") != null) {
                    proc_idx = 0;
                } else if (std.mem.indexOf(u8, path, "NetworkProcess") != null) {
                    proc_idx = 1;
                } else if (std.mem.indexOf(u8, path, "GPUProcess") != null) {
                    proc_idx = 2;
                }
                if (proc_idx) |idx| {
                    g_supervisor_status_fds[idx] = status_pipe[0];
                }
                g_last_supervisor_status_fd = status_pipe[0];
            }
            return @intCast(pid);
        }
    } else if (comptime builtin.os.tag == .macos) {
        // Darwin/macOS process spawning with Hajr IPC FD inheritance
        const path_z = try dupeZ(allocator, path);
        defer allocator.free(path_z);

        var c_argv = try allocator.alloc(?[*:0]const u8, argv.len + 1);
        @memset(c_argv, null);
        defer {
            for (c_argv[0..argv.len]) |arg| {
                if (arg) |ptr| allocator.free(std.mem.span(ptr));
            }
            allocator.free(c_argv);
        }
        for (argv, 0..) |arg, i| {
            c_argv[i] = (try dupeZ(allocator, arg)).ptr;
        }
        c_argv[argv.len] = null;

        const envp: [*:null]?[*:0]const u8 = @ptrCast(std.c.environ);

        const pid = std.c.fork();
        if (pid < 0) return error.SpawnFailed;
        if (pid == 0) {
            // Child process on macOS
            // Clear FD_CLOEXEC for all Hajr IPC descriptors so they survive execve
            const fds_to_keep = [_]?[*:0]const u8{
                std.c.getenv("ZAWRA_HAJR_INBOUND_FD"),
                std.c.getenv("ZAWRA_HAJR_OUTBOUND_FD"),
                std.c.getenv("ZAWRA_HAJR_INBOUND_SIG"),
                std.c.getenv("ZAWRA_HAJR_OUTBOUND_SIG"),
                std.c.getenv("ZAWRA_HAJR_TRACE_RING_FD"),
                std.c.getenv("ZAWRA_HAJR_TRACE_SIGNAL_FD"),
                std.c.getenv("ZAWRA_HAJR_FD_TRANSFER_FD"),
            };
            for (fds_to_keep) |maybe_str| {
                if (maybe_str) |s| {
                    const s_span = std.mem.span(s);
                    if (std.fmt.parseInt(i32, s_span, 10)) |target_fd| {
                        if (target_fd >= 0) {
                            // F_SETFD = 2, 0 = clear FD_CLOEXEC
                            _ = std.c.fcntl(target_fd, std.c.F.SETFD, @as(c_int, 0));
                        }
                    } else |_| {}
                }
            }

            // Execute the child binary with inherited environment
            _ = std.c.execve(path_z.ptr, @ptrCast(c_argv.ptr), @ptrCast(envp));
            std.c.exit(1);
        } else {
            return @intCast(pid);
        }
    } else {
        // Fallback for other OSs (like Windows)
        var threaded_io = std.Io.Threaded.init(allocator, .{});
        defer threaded_io.deinit();
        const io = threaded_io.io();

        const child = try std.process.spawn(io, .{
            .argv = argv,
        });

        if (comptime builtin.os.tag == .windows) {
            out_socket.* = -1;
            if (child.id) |h| {
                const pid = hw.windows.GetProcessId(h);
                return @intCast(pid);
            }
            return 0;
        } else {
            // On POSIX, child.id is a PID (optional)
            return @intCast(child.id orelse 0);
        }
    }
}

/// Async-signal-safe mount namespace isolation (Linux only):
/// 1. Remount `/` recursively private so mounts do not propagate to/from host.
/// 2. Mount a private tmpfs (`nosuid,nodev,noexec,mode=0700`) over `/tmp`.
/// Best-effort: logs a warning and continues if restricted by kernel/user-ns policy.
fn isolateMountNamespace() void {
    const MS_NOSUID: usize = 2;
    const MS_NODEV: usize = 4;
    const MS_NOEXEC: usize = 8;
    const MS_REC: usize = 16384;
    const MS_PRIVATE: usize = 1 << 18;

    const rc_priv = std.os.linux.syscall5(
        .mount,
        0,
        @intFromPtr("/"),
        0,
        MS_REC | MS_PRIVATE,
        0,
    );
    if (std.os.linux.errno(rc_priv) != .SUCCESS) {
        const msg = "[HAJR-CHILD] WARNING: mount(/, MS_REC|MS_PRIVATE) failed, continuing...\n";
        _ = std.os.linux.syscall3(.write, 2, @intFromPtr(msg.ptr), msg.len);
    }

    const rc_tmp = std.os.linux.syscall5(
        .mount,
        @intFromPtr("tmpfs"),
        @intFromPtr("/tmp"),
        @intFromPtr("tmpfs"),
        MS_NOSUID | MS_NODEV | MS_NOEXEC,
        @intFromPtr("mode=0700"),
    );
    if (std.os.linux.errno(rc_tmp) != .SUCCESS) {
        const msg = "[HAJR-CHILD] WARNING: private /tmp tmpfs mount failed, continuing...\n";
        _ = std.os.linux.syscall3(.write, 2, @intFromPtr(msg.ptr), msg.len);
    }
}

/// Zig 0.17 removed `Allocator.dupeZ`; duplicate `s` with a trailing NUL.
fn dupeZ(allocator: std.mem.Allocator, s: []const u8) ![:0]u8 {
    const dup = try allocator.dupe(u8, s);
    defer allocator.free(dup);
    const z = try allocator.alloc(u8, dup.len + 1);
    @memcpy(z[0..dup.len], dup);
    z[dup.len] = 0;
    return z[0..dup.len :0];
}

/// Zig 0.17 removed `std.fmt.bufPrintZ`; format with a trailing NUL.
fn bufPrintZ(buf: []u8, comptime fmt: []const u8, args: anytype) ![:0]u8 {
    const s = try std.fmt.bufPrint(buf, fmt, args);
    if (s.len >= buf.len) return error.NoSpaceLeft;
    buf[s.len] = 0;
    return buf[0..s.len :0];
}
