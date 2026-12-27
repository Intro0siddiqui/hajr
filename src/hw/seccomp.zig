const std = @import("std");
const builtin = @import("builtin");
const comptime_safety = @import("../comptime_safety.zig");

comptime {
    if (builtin.os.tag != .linux) @compileError("seccomp is Linux-specific");
}

const sock_filter = extern struct { code: u16, jt: u8, jf: u8, k: u32 };
comptime {
    comptime_safety.assertPod(sock_filter);
}
const sock_fprog = extern struct { len: u16, filter: [*]const sock_filter };

const BPF_LD: u16 = 0x00;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;

const SECCOMP_RET_ALLOW: u32 = 0x7fff0000;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x80000000;
const SECCOMP_RET_ERRNO: u32 = 0x00050000;
const SECCOMP_RET_LOG: u32 = 0x7ffc0000; // Allow + log to audit (for debugging)
const SECCOMP_SET_MODE_FILTER: u64 = 1;
const SECCOMP_FILTER_FLAG_TSYNC: u64 = 1;
const SECCOMP_FILTER_FLAG_LOG: u64 = 2;
const PR_SET_NO_NEW_PRIVS: u64 = 38;

const native_arch: u32 = switch (builtin.cpu.arch) {
    .x86_64 => 0xC000003E,
    .aarch64 => 0xC00000B7,
    else => @compileError("unsupported architecture"),
};

fn sys(comptime name: []const u8) u32 {
    return @intFromEnum(@field(std.os.linux.SYS, name));
}

fn sysOrFallback(comptime primary: []const u8, comptime fallback: []const u8) u32 {
    if (@hasField(std.os.linux.SYS, primary)) {
        return @intFromEnum(@field(std.os.linux.SYS, primary));
    }
    return @intFromEnum(@field(std.os.linux.SYS, fallback));
}

// ============================================================================
// Syscall number constants — derived from std.os.linux.SYS per architecture
// ============================================================================

// --- Basic I/O ---
const SYS_READ: u32 = sys("read");
const SYS_WRITE: u32 = sys("write");
const SYS_CLOSE: u32 = sys("close");
const SYS_FSTAT: u32 = sys("fstat");
const SYS_LSEEK: u32 = sys("lseek");
const SYS_MMAP: u32 = sys("mmap");
const SYS_MPROTECT: u32 = sys("mprotect");
const SYS_MUNMAP: u32 = sys("munmap");
const SYS_BRK: u32 = sys("brk");
const SYS_IOCTL: u32 = sys("ioctl");
const SYS_ACCESS: u32 = sysOrFallback("access", "faccessat");
const SYS_PIPE: u32 = sysOrFallback("pipe", "pipe2");
const SYS_DUP2: u32 = sysOrFallback("dup2", "dup3");
const SYS_GETPID: u32 = sys("getpid");
const SYS_SOCKET: u32 = sys("socket");
const SYS_CONNECT: u32 = sys("connect");
const SYS_ACCEPT: u32 = sys("accept");
const SYS_SENDTO: u32 = sys("sendto");
const SYS_RECVFROM: u32 = sys("recvfrom");
const SYS_SENDMSG: u32 = sys("sendmsg");
const SYS_RECVMSG: u32 = sys("recvmsg");
const SYS_SENDMMSG: u32 = sys("sendmmsg");
const SYS_RECVMMSG: u32 = sys("recvmmsg");
const SYS_SHUTDOWN: u32 = sys("shutdown");
const SYS_BIND: u32 = sys("bind");
const SYS_LISTEN: u32 = sys("listen");
const SYS_GETSOCKNAME: u32 = sys("getsockname");
const SYS_GETPEERNAME: u32 = sys("getpeername");
const SYS_SOCKETPAIR: u32 = sys("socketpair");
const SYS_SETSOCKOPT: u32 = sys("setsockopt");
const SYS_GETSOCKOPT: u32 = sys("getsockopt");
const SYS_CLONE: u32 = sys("clone");
const SYS_CLONE3: u32 = sys("clone3");
const SYS_EXIT: u32 = sys("exit");
const SYS_UNAME: u32 = sys("uname");
const SYS_FCNTL: u32 = sys("fcntl");
const SYS_FLOCK: u32 = sys("flock");
const SYS_FSYNC: u32 = sys("fsync");
const SYS_FDATASYNC: u32 = sys("fdatasync");
const SYS_FTRUNCATE: u32 = sys("ftruncate");
const SYS_GETCWD: u32 = sys("getcwd");
const SYS_CHDIR: u32 = sys("chdir");
const SYS_RENAME: u32 = sysOrFallback("rename", "renameat");
const SYS_MKDIR: u32 = sysOrFallback("mkdir", "mkdirat");
const SYS_RMDIR: u32 = sysOrFallback("rmdir", "unlinkat");
const SYS_UNLINK: u32 = sysOrFallback("unlink", "unlinkat");
const SYS_LINK: u32 = sysOrFallback("link", "linkat");
const SYS_READLINK: u32 = sysOrFallback("readlink", "readlinkat");
const SYS_CHMOD: u32 = sysOrFallback("chmod", "fchmodat");
const SYS_FCHMOD: u32 = sys("fchmod");
const SYS_FCHOWN: u32 = sys("fchown");
const SYS_UMASK: u32 = sys("umask");
const SYS_GETTIMEOFDAY: u32 = sys("gettimeofday");
const SYS_GETUID: u32 = sys("getuid");
const SYS_GETGID: u32 = sys("getgid");
const SYS_GETEUID: u32 = sys("geteuid");
const SYS_GETEGID: u32 = sys("getegid");
const SYS_GETRESUID: u32 = sys("getresuid");
const SYS_GETRESGID: u32 = sys("getresgid");
const SYS_GETPPID: u32 = sys("getppid");
const SYS_GETTID: u32 = sys("gettid");
const SYS_TGKILL: u32 = sys("tgkill");
const SYS_TKILL: u32 = sys("tkill");
const SYS_FUTEX: u32 = sys("futex");
const SYS_SET_TID_ADDRESS: u32 = sys("set_tid_address");
const SYS_SET_ROBUST_LIST: u32 = sys("set_robust_list");
const SYS_GET_ROBUST_LIST: u32 = sys("get_robust_list");
const SYS_CLOCK_GETTIME: u32 = sys("clock_gettime");
const SYS_UTIMENSAT: u32 = sys("utimensat");
const SYS_PRLIMIT64: u32 = sys("prlimit64");
const SYS_RT_SIGSUSPEND: u32 = sys("rt_sigsuspend");
const SYS_CLOCK_NANOSLEEP: u32 = sys("clock_nanosleep");
const SYS_EXIT_GROUP: u32 = sys("exit_group");
const SYS_EPOLL_WAIT: u32 = sysOrFallback("epoll_wait", "epoll_pwait");
const SYS_EPOLL_PWAIT: u32 = sys("epoll_pwait");
const SYS_EPOLL_CTL: u32 = sys("epoll_ctl");
const SYS_OPENAT: u32 = sys("openat");
const SYS_MKDIRAT: u32 = sys("mkdirat");
const SYS_NEWFSTATAT: u32 = sys("newfstatat");
const SYS_UNLINKAT: u32 = sys("unlinkat");
const SYS_LINKAT: u32 = sys("linkat");
const SYS_SYMLINK: u32 = sysOrFallback("symlink", "symlinkat");
const SYS_SYMLINKAT: u32 = sys("symlinkat");
const SYS_FADVISE64: u32 = sys("fadvise64");
const SYS_GETXATTR: u32 = sys("getxattr");
const SYS_LGETXATTR: u32 = sys("lgetxattr");
const SYS_FGETXATTR: u32 = sys("fgetxattr");
const SYS_RENAMEAT: u32 = sys("renameat");
const SYS_READLINKAT: u32 = sys("readlinkat");
const SYS_FCHMODAT: u32 = sys("fchmodat");
const SYS_FCHOWNAT: u32 = sys("fchownat");
const SYS_FACCESSAT: u32 = sys("faccessat");
const SYS_FACCESSAT2: u32 = sys("faccessat2");
const SYS_CLOSE_RANGE: u32 = sys("close_range");
const SYS_PIDFD_GETFD: u32 = sys("pidfd_getfd");
const SYS_IO_URING_SETUP: u32 = sys("io_uring_setup");
const SYS_IO_URING_ENTER: u32 = sys("io_uring_enter");
const SYS_IO_URING_REGISTER: u32 = sys("io_uring_register");
const SYS_PROCESS_VM_READV: u32 = sys("process_vm_readv");
const SYS_PROCESS_VM_WRITEV: u32 = sys("process_vm_writev");
const SYS_PIPE2: u32 = sys("pipe2");
const SYS_DUP3: u32 = sys("dup3");
const SYS_EPOLL_CREATE1: u32 = sys("epoll_create1");
const SYS_ACCEPT4: u32 = sys("accept4");
const SYS_EVENTFD2: u32 = sys("eventfd2");
const SYS_GETDENTS64: u32 = sys("getdents64");
const SYS_PREAD64: u32 = sys("pread64");
const SYS_PWRITE64: u32 = sys("pwrite64");
const SYS_READV: u32 = sys("readv");
const SYS_WRITEV: u32 = sys("writev");
const SYS_PREADV: u32 = sys("preadv");
const SYS_PWRITEV: u32 = sys("pwritev");
const SYS_DUP: u32 = sys("dup");
const SYS_MADVISE: u32 = sys("madvise");
const SYS_MREMAP: u32 = sys("mremap");
const SYS_MSYNC: u32 = sys("msync");
const SYS_MLOCK: u32 = sys("mlock");
const SYS_MUNLOCK: u32 = sys("munlock");

// --- Signals ---
const SYS_RT_SIGRETURN: u32 = sys("rt_sigreturn");
const SYS_RT_SIGACTION: u32 = sys("rt_sigaction");
const SYS_RT_SIGPROCMASK: u32 = sys("rt_sigprocmask");
const SYS_SIGALTSTACK: u32 = sys("sigaltstack");

// --- Process ---
const SYS_GETRUSAGE: u32 = sys("getrusage");
const SYS_PRCTL: u32 = sys("prctl");
const SYS_ARCH_PRCTL: u32 = sysOrFallback("arch_prctl", "prctl");

// --- Misc ---
const SYS_GETRANDOM: u32 = sys("getrandom");
const SYS_SCHED_YIELD: u32 = sys("sched_yield");
const SYS_SCHED_SETATTR: u32 = sys("sched_setattr");
const SYS_SCHED_GETATTR: u32 = sys("sched_getattr");
const SYS_SCHED_SETAFFINITY: u32 = sys("sched_setaffinity");
const SYS_SCHED_GETAFFINITY: u32 = sys("sched_getaffinity");
const SYS_SCHED_SETPARAM: u32 = sys("sched_setparam");
const SYS_SCHED_GETPARAM: u32 = sys("sched_getparam");
const SYS_SCHED_SETSCHEDULER: u32 = sys("sched_setscheduler");
const SYS_SCHED_GETSCHEDULER: u32 = sys("sched_getscheduler");
const SYS_SCHED_GET_PRIORITY_MAX: u32 = sys("sched_get_priority_max");
const SYS_SCHED_GET_PRIORITY_MIN: u32 = sys("sched_get_priority_min");
const SYS_SETPRIORITY: u32 = sys("setpriority");
const SYS_GETPRIORITY: u32 = sys("getpriority");
const SYS_SYSINFO: u32 = sys("sysinfo");
const SYS_RESTART_SYSCALL: u32 = sys("restart_syscall");
const SYS_RSEQ: u32 = sys("rseq");

// --- MPK (Memory Protection Keys) ---
const SYS_PKEY_ALLOC: u32 = sys("pkey_alloc");
const SYS_PKEY_FREE: u32 = sys("pkey_free");
const SYS_PKEY_MPROTECT: u32 = sys("pkey_mprotect");

// --- Stat variants ---
const SYS_STAT: u32 = sysOrFallback("stat", "fstatat64");
const SYS_LSTAT: u32 = sysOrFallback("lstat", "fstatat64");
const SYS_STATFS: u32 = sys("statfs");
const SYS_FSTATFS: u32 = sys("fstatfs");

// --- Event loop & Extended I/O ---
// aarch64 has no poll(2); SYS_POLL aliases ppoll(2) via sysOrFallback.
// buildFilterWithAction() de-duplicates the final list so aliased fallbacks
// never emit redundant BPF rules on aarch64.
const SYS_POLL: u32 = sysOrFallback("poll", "ppoll");
const SYS_PPOLL: u32 = sys("ppoll");
const SYS_MEMFD_CREATE: u32 = sys("memfd_create");
const SYS_STATX: u32 = sys("statx");
const SYS_FALLOCATE: u32 = sys("fallocate");
const SYS_RENAMEAT2: u32 = sys("renameat2");
const SYS_LANDLOCK_CREATE_RULESET: u32 = sys("landlock_create_ruleset");
const SYS_LANDLOCK_ADD_RULE: u32 = sys("landlock_add_rule");
const SYS_LANDLOCK_RESTRICT_SELF: u32 = sys("landlock_restrict_self");
const SYS_INOTIFY_INIT1: u32 = sys("inotify_init1");
const SYS_INOTIFY_ADD_WATCH: u32 = sys("inotify_add_watch");
const SYS_INOTIFY_RM_WATCH: u32 = sys("inotify_rm_watch");
const SYS_TIMERFD_CREATE: u32 = sys("timerfd_create");
const SYS_TIMERFD_SETTIME: u32 = sys("timerfd_settime");
const SYS_TIMERFD_GETTIME: u32 = sys("timerfd_gettime");
const SYS_SIGNALFD4: u32 = sys("signalfd4");

// ============================================================================
// BPF instruction helpers
// ============================================================================

fn load(offset: u32) sock_filter {
    return .{ .code = BPF_LD | BPF_W | BPF_ABS, .jt = 0, .jf = 0, .k = offset };
}

fn check(val: u32, jt: u8, jf: u8) sock_filter {
    return .{ .code = BPF_JMP | BPF_JEQ | BPF_K, .jt = jt, .jf = jf, .k = val };
}

fn ret(code: u32) sock_filter {
    return .{ .code = BPF_RET | BPF_K, .jt = 0, .jf = 0, .k = code };
}

fn dedupeSyscalls(comptime nrs: []const u32) []const u32 {
    @setEvalBranchQuota(4 * nrs.len * nrs.len + 1024);
    var unique: []const u32 = &.{};
    outer: for (nrs) |nr| {
        for (unique) |existing| {
            if (existing == nr) continue :outer;
        }
        unique = unique ++ [_]u32{nr};
    }
    return unique;
}

fn buildFilter(comptime nrs: []const u32) [5 + dedupeSyscalls(nrs).len]sock_filter {
    return buildFilterWithAction(nrs, SECCOMP_RET_KILL_PROCESS);
}

fn buildFilterWithAction(comptime nrs: []const u32, deny_action: u32) [5 + dedupeSyscalls(nrs).len]sock_filter {
    const syscalls = dedupeSyscalls(nrs);
    const N = syscalls.len;
    var prog: [5 + N]sock_filter = undefined;
    prog[0] = load(4);
    prog[1] = check(native_arch, 0, @as(u8, @intCast(N + 1)));
    prog[2] = load(0);
    for (syscalls, 0..) |nr, i| {
        prog[3 + i] = check(nr, @as(u8, @intCast(N - i)), 0);
    }
    prog[3 + N] = ret(deny_action);
    prog[4 + N] = ret(SECCOMP_RET_ALLOW);
    return prog;
}

fn buildWebProcessFilter(deny_action: u32) [9 + dedupeSyscalls(&web_process_syscalls).len]sock_filter {
    const syscalls = dedupeSyscalls(&web_process_syscalls);
    const N = syscalls.len;
    var prog: [9 + N]sock_filter = undefined;

    // Filter layout:
    // prog[0] = load arch (offset 4)
    // prog[1] = check arch == native_arch; jf -> idx_deny
    // prog[2] = load nr (offset 0)
    // prog[3] = check SYS_SOCKET; jt -> 0 (fall through), jf -> 2 (skip socket_inspect)
    // prog[4] = load args[0] (domain at offset 16 in struct seccomp_data)
    // prog[5] = check domain == 1 (AF_UNIX); jt -> idx_allow, jf -> idx_eperm
    // prog[6 .. 6 + N - 1] = check each syscall in web_process_syscalls; jt -> idx_allow, jf -> 0
    // prog[6 + N] = ret(deny_action) [idx_deny]
    // prog[7 + N] = ret(SECCOMP_RET_ERRNO | 1) [idx_eperm]
    // prog[8 + N] = ret(SECCOMP_RET_ALLOW) [idx_allow]

    const idx_deny: usize = 6 + N;
    const idx_eperm: usize = 7 + N;
    const idx_allow: usize = 8 + N;

    prog[0] = load(4);
    prog[1] = check(native_arch, 0, @as(u8, @intCast(idx_deny - 2)));
    prog[2] = load(0);
    prog[3] = check(SYS_SOCKET, 0, 2);
    prog[4] = load(16);
    prog[5] = check(1, @as(u8, @intCast(idx_allow - 6)), @as(u8, @intCast(idx_eperm - 6)));

    for (syscalls, 0..) |nr, i| {
        prog[6 + i] = check(nr, @as(u8, @intCast(idx_allow - (7 + i))), 0);
    }

    prog[idx_deny] = ret(deny_action);
    // Intentional silent EPERM for non-AF_UNIX socket() so GLib/nsswitch/getaddrinfo fail cleanly instead of SIGSYS.
    prog[idx_eperm] = ret(SECCOMP_RET_ERRNO | 1);
    prog[idx_allow] = ret(SECCOMP_RET_ALLOW);

    return prog;
}

// ============================================================================
// Per-process syscall allowlists
// ============================================================================

const web_process_syscalls = [_]u32{
    // Memory management
    SYS_MMAP,                   SYS_MUNMAP,                 SYS_MPROTECT,               SYS_BRK,                     SYS_MADVISE,
    SYS_MREMAP,                 SYS_MSYNC,                  SYS_MLOCK,                  SYS_MUNLOCK,                 SYS_MEMFD_CREATE,

    // Basic I/O
    SYS_READ,                   SYS_WRITE,                  SYS_CLOSE,                  SYS_OPENAT,                  SYS_FSTAT,
    SYS_NEWFSTATAT,             SYS_READLINK,               SYS_READLINKAT,             SYS_GETDENTS64,              SYS_LSEEK,
    SYS_PREAD64,                SYS_PWRITE64,               SYS_READV,                  SYS_WRITEV,                  SYS_PREADV,
    SYS_PWRITEV,                SYS_DUP,                    SYS_DUP2,                   SYS_DUP3,                    SYS_FSYNC,
    SYS_FDATASYNC,              SYS_STATX,                  SYS_FALLOCATE,              SYS_FTRUNCATE,               SYS_STAT,
    SYS_LSTAT,                  SYS_STATFS,                 SYS_FSTATFS,                SYS_UNLINK,                  SYS_UNLINKAT,
    SYS_RMDIR,                  SYS_RENAME,                 SYS_RENAMEAT,               SYS_RENAMEAT2,               SYS_MKDIR,
    SYS_MKDIRAT,                SYS_CHMOD,                  SYS_FCHMOD,                 SYS_FCHMODAT,                SYS_LINK,                   SYS_LINKAT,                 SYS_SYMLINK,                SYS_SYMLINKAT,            SYS_FADVISE64,
    SYS_UTIMENSAT,              SYS_FLOCK,                  SYS_FACCESSAT,              SYS_FACCESSAT2,             SYS_CLOSE_RANGE,

    // IPC / event loop
                SYS_EPOLL_CREATE1,
    SYS_EPOLL_CTL,              SYS_EPOLL_WAIT,             SYS_EPOLL_PWAIT,            SYS_PIPE,                   SYS_PIPE2,                   SYS_FCNTL,
    SYS_IOCTL,                  SYS_EVENTFD2,               SYS_SOCKETPAIR,             SYS_POLL,                    SYS_PPOLL,
    SYS_INOTIFY_INIT1,          SYS_INOTIFY_ADD_WATCH,      SYS_INOTIFY_RM_WATCH,       SYS_TIMERFD_CREATE,          SYS_TIMERFD_SETTIME,
    SYS_TIMERFD_GETTIME,        SYS_SIGNALFD4,

    // Safe descriptor queries, connect(), & send()/recv() on open Unix domain sockets
                 SYS_CONNECT,                SYS_GETPEERNAME,             SYS_GETSOCKNAME,
    SYS_GETSOCKOPT,             SYS_SETSOCKOPT,             SYS_SHUTDOWN,               SYS_SENDTO,                  SYS_RECVFROM,
    SYS_SENDMSG,                SYS_RECVMSG,

    // Thread management
                   SYS_CLONE,                  SYS_CLONE3,                  SYS_SET_TID_ADDRESS,
    SYS_SET_ROBUST_LIST,        SYS_GET_ROBUST_LIST,        SYS_FUTEX,                  SYS_GETTID,                  SYS_TGKILL,
    SYS_TKILL,

    // Signals
                     SYS_RT_SIGRETURN,           SYS_RT_SIGACTION,           SYS_RT_SIGPROCMASK,          SYS_RT_SIGSUSPEND,
    SYS_SIGALTSTACK,

    // Time
               SYS_CLOCK_GETTIME,          SYS_GETTIMEOFDAY,           SYS_CLOCK_NANOSLEEP,

    // Process
            SYS_GETPID,
    SYS_GETPPID,                SYS_GETUID,                 SYS_GETGID,                 SYS_GETEUID,                 SYS_GETEGID,
    SYS_GETRESUID,              SYS_GETRESGID,              SYS_EXIT_GROUP,             SYS_EXIT,                    SYS_PRCTL,
    SYS_ARCH_PRCTL,

    // Misc
                SYS_GETRANDOM,              SYS_SCHED_YIELD,            SYS_SCHED_SETATTR,           SYS_SCHED_GETATTR,
    SYS_SCHED_SETAFFINITY,      SYS_SCHED_GETAFFINITY,      SYS_SCHED_SETPARAM,         SYS_SCHED_GETPARAM,          SYS_SCHED_SETSCHEDULER,
    SYS_SCHED_GETSCHEDULER,     SYS_SCHED_GET_PRIORITY_MAX, SYS_SCHED_GET_PRIORITY_MIN, SYS_SETPRIORITY,             SYS_GETPRIORITY,
    SYS_SYSINFO,                SYS_UNAME,                  SYS_RSEQ,                   SYS_RESTART_SYSCALL,         SYS_ACCESS,
    SYS_UMASK,                  SYS_GETCWD,                 SYS_CHDIR,                  SYS_GETRUSAGE,               SYS_PRLIMIT64,

    // MPK (JIT support — conditional on jit_enabled)
    SYS_PKEY_ALLOC,             SYS_PKEY_FREE,              SYS_PKEY_MPROTECT,

    // Landlock
             SYS_LANDLOCK_CREATE_RULESET, SYS_LANDLOCK_ADD_RULE,
    SYS_LANDLOCK_RESTRICT_SELF,
};

/// WebProcess (renderer): memory + IPC + filesystem + threads
const web_process_filter = buildWebProcessFilter(SECCOMP_RET_KILL_PROCESS);

/// NetworkProcess: all of web + full networking stack
const network_process_filter = buildFilter(&[_]u32{
    // === All of web process syscalls ===
    // Memory management
    SYS_MMAP,                   SYS_MUNMAP,                 SYS_MPROTECT,               SYS_BRK,                     SYS_MADVISE,
    SYS_MREMAP,                 SYS_MSYNC,                  SYS_MLOCK,                  SYS_MUNLOCK,                 SYS_MEMFD_CREATE,

    // Basic I/O
    SYS_READ,                   SYS_WRITE,                  SYS_CLOSE,                  SYS_OPENAT,                  SYS_FSTAT,
    SYS_NEWFSTATAT,             SYS_READLINK,               SYS_READLINKAT,             SYS_GETDENTS64,              SYS_LSEEK,
    SYS_PREAD64,                SYS_PWRITE64,               SYS_READV,                  SYS_WRITEV,                  SYS_PREADV,
    SYS_PWRITEV,                SYS_DUP,                    SYS_DUP2,                   SYS_DUP3,                    SYS_FSYNC,
    SYS_FDATASYNC,              SYS_STATX,                  SYS_FALLOCATE,              SYS_FTRUNCATE,               SYS_STAT,
    SYS_LSTAT,                  SYS_STATFS,                 SYS_FSTATFS,                SYS_UNLINK,                  SYS_UNLINKAT,
    SYS_RMDIR,                  SYS_RENAME,                 SYS_RENAMEAT,               SYS_RENAMEAT2,               SYS_MKDIR,
    SYS_MKDIRAT,                SYS_CHMOD,                  SYS_FCHMOD,                 SYS_FCHMODAT,                SYS_FCHOWN,
    SYS_FCHOWNAT,               SYS_LINK,                   SYS_LINKAT,                 SYS_GETXATTR,               SYS_LGETXATTR,              SYS_FGETXATTR,              SYS_UTIMENSAT,              SYS_FLOCK,                  SYS_FACCESSAT,               SYS_FACCESSAT2,
    SYS_CLOSE_RANGE,

    // IPC / event loop
               SYS_EPOLL_CREATE1,          SYS_EPOLL_CTL,              SYS_EPOLL_WAIT,              SYS_EPOLL_PWAIT,             SYS_PIPE,
    SYS_PIPE2,                  SYS_FCNTL,                  SYS_IOCTL,                  SYS_EVENTFD2,                SYS_SOCKETPAIR,
    SYS_POLL,                   SYS_PPOLL,                  SYS_INOTIFY_INIT1,          SYS_INOTIFY_ADD_WATCH,       SYS_INOTIFY_RM_WATCH,
    SYS_TIMERFD_CREATE,         SYS_TIMERFD_SETTIME,        SYS_TIMERFD_GETTIME,        SYS_SIGNALFD4,               SYS_SOCKET,
    SYS_CONNECT,                SYS_GETPEERNAME,            SYS_GETSOCKNAME,            SYS_SENDTO,                  SYS_RECVFROM,
    SYS_SENDMSG,                SYS_RECVMSG,                SYS_SENDMMSG,               SYS_RECVMMSG,                SYS_SHUTDOWN,
    SYS_GETSOCKOPT,             SYS_SETSOCKOPT,

    // Thread management
                SYS_CLONE,                  SYS_CLONE3,                  SYS_SET_TID_ADDRESS,
    SYS_SET_ROBUST_LIST,        SYS_GET_ROBUST_LIST,        SYS_FUTEX,                  SYS_GETTID,                  SYS_TGKILL,
    SYS_TKILL,

    // Signals
                     SYS_RT_SIGRETURN,           SYS_RT_SIGACTION,           SYS_RT_SIGPROCMASK,          SYS_RT_SIGSUSPEND,
    SYS_SIGALTSTACK,

    // Time
               SYS_CLOCK_GETTIME,          SYS_GETTIMEOFDAY,           SYS_CLOCK_NANOSLEEP,

    // Process
            SYS_GETPID,
    SYS_GETPPID,                SYS_GETUID,                 SYS_GETGID,                 SYS_GETEUID,                 SYS_GETEGID,
    SYS_GETRESUID,              SYS_GETRESGID,              SYS_EXIT_GROUP,             SYS_EXIT,                    SYS_PRCTL,
    SYS_ARCH_PRCTL,

    // Misc
                SYS_GETRANDOM,              SYS_SCHED_YIELD,            SYS_SCHED_SETATTR,           SYS_SCHED_GETATTR,
    SYS_SCHED_SETAFFINITY,      SYS_SCHED_GETAFFINITY,      SYS_SCHED_SETPARAM,         SYS_SCHED_GETPARAM,          SYS_SCHED_SETSCHEDULER,
    SYS_SCHED_GETSCHEDULER,     SYS_SCHED_GET_PRIORITY_MAX, SYS_SCHED_GET_PRIORITY_MIN, SYS_SETPRIORITY,             SYS_GETPRIORITY,
    SYS_SYSINFO,                SYS_UNAME,                  SYS_RSEQ,                   SYS_RESTART_SYSCALL,         SYS_ACCESS,
    SYS_UMASK,                  SYS_GETCWD,                 SYS_CHDIR,                  SYS_GETRUSAGE,               SYS_PRLIMIT64,

    // MPK
    SYS_PKEY_ALLOC,             SYS_PKEY_FREE,              SYS_PKEY_MPROTECT,

    // Landlock
             SYS_LANDLOCK_CREATE_RULESET, SYS_LANDLOCK_ADD_RULE,
    SYS_LANDLOCK_RESTRICT_SELF,

    // === Networking (additional server/binding syscalls) ===
    SYS_BIND,                   SYS_LISTEN,                 SYS_ACCEPT,                  SYS_ACCEPT4,

    // === Hajr IPC (descriptor hygiene + z-net io_uring runtime) ===
    SYS_DUP3,                   SYS_CLOSE_RANGE,
    SYS_IO_URING_SETUP,         SYS_IO_URING_ENTER,         SYS_IO_URING_REGISTER,
});

/// GPUProcess: minimal — memory + IPC only (closest to original jit_allowed)
const gpu_process_filter = buildFilter(&[_]u32{
    // Memory management
    SYS_MMAP,      SYS_MUNMAP,       SYS_MPROTECT,     SYS_BRK,                     SYS_MADVISE,           SYS_MEMFD_CREATE,

    // Basic I/O (for /dev/dri access + OOL memfd send/recv)
    SYS_READ,      SYS_WRITE,        SYS_CLOSE,        SYS_OPENAT,                  SYS_FSTAT,             SYS_FTRUNCATE,
    SYS_PWRITE64,  SYS_LSEEK,        SYS_IOCTL,

    // IPC / event loop (+ SCM_RIGHTS FD passing for OOL memfd spillover)
           SYS_EPOLL_CREATE1,           SYS_EPOLL_CTL,         SYS_EPOLL_WAIT,   SYS_EPOLL_PWAIT,
    SYS_PIPE2,     SYS_FCNTL,        SYS_POLL,         SYS_PPOLL,                   SYS_EVENTFD2,          SYS_SOCKETPAIR,
    SYS_SENDMSG,   SYS_RECVMSG,

    // Thread management
         SYS_CLONE,        SYS_CLONE3,                  SYS_SET_TID_ADDRESS,   SYS_FUTEX,
    SYS_GETTID,

    // Signals
       SYS_RT_SIGRETURN, SYS_RT_SIGACTION, SYS_RT_SIGPROCMASK,          SYS_SIGALTSTACK,

    // Time
          SYS_CLOCK_GETTIME,

    // Process
    SYS_GETPID,    SYS_EXIT_GROUP,   SYS_PRCTL,        SYS_ARCH_PRCTL,              SYS_GETCWD,            SYS_CHDIR,
    SYS_GETRUSAGE, SYS_PRLIMIT64,

    // Misc
       SYS_GETRANDOM,

    // Landlock
       SYS_LANDLOCK_CREATE_RULESET, SYS_LANDLOCK_ADD_RULE, SYS_LANDLOCK_RESTRICT_SELF,
});

// ============================================================================
// Legacy filters (backward compat)
// ============================================================================

const jit_allowed_filter = web_process_filter;

const minimal_filter = buildFilter(&[_]u32{
    SYS_READ, SYS_WRITE, SYS_EXIT_GROUP, SYS_RT_SIGRETURN, SYS_FUTEX, SYS_CLOCK_GETTIME,
});

// ============================================================================
// Debug variants (SECCOMP_RET_LOG instead of SECCOMP_RET_KILL)
// These log denied syscalls to the audit log instead of killing the process.
// Use during development to discover missing syscall allowlist entries.
// ============================================================================

const web_process_debug_filter = buildWebProcessFilter(SECCOMP_RET_LOG);

const network_process_debug_filter = buildFilterWithAction(&[_]u32{
    SYS_MMAP,                   SYS_MUNMAP,                 SYS_MPROTECT,               SYS_BRK,                     SYS_MADVISE,
    SYS_MREMAP,                 SYS_MSYNC,                  SYS_MLOCK,                  SYS_MUNLOCK,                 SYS_MEMFD_CREATE,
    SYS_READ,                   SYS_WRITE,                  SYS_CLOSE,                  SYS_OPENAT,                  SYS_FSTAT,
    SYS_NEWFSTATAT,             SYS_READLINK,               SYS_READLINKAT,             SYS_GETDENTS64,              SYS_LSEEK,
    SYS_PREAD64,                SYS_PWRITE64,               SYS_READV,                  SYS_WRITEV,                  SYS_PREADV,
    SYS_PWRITEV,                SYS_DUP,                    SYS_DUP2,                   SYS_DUP3,                    SYS_FSYNC,
    SYS_FDATASYNC,              SYS_STATX,                  SYS_FALLOCATE,              SYS_FTRUNCATE,               SYS_STAT,
    SYS_LSTAT,                  SYS_STATFS,                 SYS_FSTATFS,                SYS_UNLINK,                  SYS_UNLINKAT,
    SYS_RMDIR,                  SYS_RENAME,                 SYS_RENAMEAT,               SYS_RENAMEAT2,               SYS_MKDIR,
    SYS_MKDIRAT,                SYS_CHMOD,                  SYS_FCHMOD,                 SYS_FCHMODAT,                SYS_FCHOWN,
    SYS_FCHOWNAT,               SYS_LINK,                   SYS_LINKAT,                 SYS_GETXATTR,               SYS_LGETXATTR,              SYS_FGETXATTR,              SYS_UTIMENSAT,              SYS_FLOCK,                  SYS_FACCESSAT,               SYS_FACCESSAT2,
    SYS_CLOSE_RANGE,            SYS_EPOLL_CREATE1,          SYS_EPOLL_CTL,              SYS_EPOLL_WAIT,              SYS_EPOLL_PWAIT,             SYS_PIPE,
    SYS_PIPE2,                  SYS_FCNTL,                  SYS_IOCTL,                  SYS_EVENTFD2,                SYS_SOCKETPAIR,
    SYS_POLL,                   SYS_PPOLL,                  SYS_INOTIFY_INIT1,          SYS_INOTIFY_ADD_WATCH,       SYS_INOTIFY_RM_WATCH,
    SYS_TIMERFD_CREATE,         SYS_TIMERFD_SETTIME,        SYS_TIMERFD_GETTIME,        SYS_SIGNALFD4,               SYS_SOCKET,
    SYS_CONNECT,                SYS_GETPEERNAME,            SYS_GETSOCKNAME,            SYS_SENDTO,                  SYS_RECVFROM,
    SYS_SENDMSG,                SYS_RECVMSG,                SYS_SENDMMSG,               SYS_RECVMMSG,                SYS_SHUTDOWN,
    SYS_GETSOCKOPT,             SYS_SETSOCKOPT,             SYS_CLONE,                  SYS_CLONE3,                  SYS_SET_TID_ADDRESS,
    SYS_SET_ROBUST_LIST,        SYS_GET_ROBUST_LIST,        SYS_FUTEX,                  SYS_GETTID,                  SYS_TGKILL,
    SYS_TKILL,                  SYS_RT_SIGRETURN,           SYS_RT_SIGACTION,           SYS_RT_SIGPROCMASK,          SYS_RT_SIGSUSPEND,
    SYS_SIGALTSTACK,            SYS_CLOCK_GETTIME,          SYS_GETTIMEOFDAY,           SYS_CLOCK_NANOSLEEP,         SYS_GETPID,
    SYS_GETPPID,                SYS_GETUID,                 SYS_GETGID,                 SYS_GETEUID,                 SYS_GETEGID,
    SYS_GETRESUID,              SYS_GETRESGID,              SYS_EXIT_GROUP,             SYS_EXIT,                    SYS_PRCTL,
    SYS_ARCH_PRCTL,             SYS_GETRANDOM,              SYS_SCHED_YIELD,            SYS_SCHED_SETATTR,           SYS_SCHED_GETATTR,
    SYS_SCHED_SETAFFINITY,      SYS_SCHED_GETAFFINITY,      SYS_SCHED_SETPARAM,         SYS_SCHED_GETPARAM,          SYS_SCHED_SETSCHEDULER,
    SYS_SCHED_GETSCHEDULER,     SYS_SCHED_GET_PRIORITY_MAX, SYS_SCHED_GET_PRIORITY_MIN, SYS_SETPRIORITY,             SYS_GETPRIORITY,
    SYS_SYSINFO,                SYS_UNAME,                  SYS_RSEQ,                   SYS_RESTART_SYSCALL,         SYS_ACCESS,
    SYS_UMASK,                  SYS_GETCWD,                 SYS_CHDIR,                  SYS_GETRUSAGE,               SYS_PRLIMIT64,
    SYS_PKEY_ALLOC,             SYS_PKEY_FREE,              SYS_PKEY_MPROTECT,          SYS_LANDLOCK_CREATE_RULESET, SYS_LANDLOCK_ADD_RULE,
    SYS_LANDLOCK_RESTRICT_SELF,
    // === Networking (additional server/binding syscalls) ===
    SYS_BIND,                   SYS_LISTEN,                 SYS_ACCEPT,                  SYS_ACCEPT4,

    // === Hajr IPC (descriptor hygiene + z-net io_uring runtime) ===
    SYS_DUP3,                   SYS_CLOSE_RANGE,
    SYS_IO_URING_SETUP,         SYS_IO_URING_ENTER,         SYS_IO_URING_REGISTER,
}, SECCOMP_RET_LOG);

const gpu_process_debug_filter = buildFilterWithAction(&[_]u32{
    SYS_MMAP,      SYS_MUNMAP,       SYS_MPROTECT,     SYS_BRK,                     SYS_MADVISE,           SYS_MEMFD_CREATE,
    SYS_READ,      SYS_WRITE,        SYS_CLOSE,        SYS_OPENAT,                  SYS_FSTAT,             SYS_FTRUNCATE,
    SYS_PWRITE64,  SYS_LSEEK,        SYS_IOCTL,        SYS_EPOLL_CREATE1,           SYS_EPOLL_CTL,         SYS_EPOLL_WAIT,  SYS_EPOLL_PWAIT,
    SYS_PIPE2,     SYS_FCNTL,        SYS_POLL,         SYS_PPOLL,                   SYS_EVENTFD2,          SYS_SOCKETPAIR,
    SYS_SENDMSG,   SYS_RECVMSG,      SYS_CLONE,        SYS_CLONE3,                  SYS_SET_TID_ADDRESS,   SYS_FUTEX,
    SYS_GETTID,    SYS_RT_SIGRETURN, SYS_RT_SIGACTION, SYS_RT_SIGPROCMASK,          SYS_SIGALTSTACK,       SYS_CLOCK_GETTIME,
    SYS_GETPID,    SYS_EXIT_GROUP,   SYS_PRCTL,        SYS_ARCH_PRCTL,              SYS_GETCWD,            SYS_CHDIR,
    SYS_GETRUSAGE, SYS_PRLIMIT64,    SYS_GETRANDOM,    SYS_LANDLOCK_CREATE_RULESET, SYS_LANDLOCK_ADD_RULE, SYS_LANDLOCK_RESTRICT_SELF,
}, SECCOMP_RET_LOG);

// ============================================================================
// Public API
// ============================================================================

pub const FilterKind = enum {
    web_process,
    network_process,
    gpu_process,
    web_process_debug,
    network_process_debug,
    gpu_process_debug,
    jit_allowed,
    minimal,
};

pub fn install(kind: FilterKind) !void {
    if (builtin.os.tag != .linux) return error.UnsupportedPlatform;

    const rc = std.os.linux.syscall5(.prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if (std.os.linux.errno(rc) != .SUCCESS) return error.PrctlFailed;

    const filter: []const sock_filter = switch (kind) {
        .web_process => &web_process_filter,
        .network_process => &network_process_filter,
        .gpu_process => &gpu_process_filter,
        .web_process_debug => &web_process_debug_filter,
        .network_process_debug => &network_process_debug_filter,
        .gpu_process_debug => &gpu_process_debug_filter,
        .jit_allowed => &jit_allowed_filter,
        .minimal => &minimal_filter,
    };

    const fprog = sock_fprog{
        .len = @as(u16, @intCast(filter.len)),
        .filter = @ptrCast(filter.ptr),
    };

    var res = std.os.linux.syscall4(
        .seccomp,
        SECCOMP_SET_MODE_FILTER,
        SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_LOG,
        @intFromPtr(&fprog),
        0,
    );
    if (std.os.linux.errno(res) == .INVAL) {
        // Fallback on kernels without SECCOMP_FILTER_FLAG_LOG (< 4.14)
        const warn = "[HAJR-SECCOMP] WARNING: SECCOMP_FILTER_FLAG_LOG unsupported (EINVAL), retrying without audit logging\n";
        _ = std.os.linux.syscall3(.write, 2, @intFromPtr(warn.ptr), warn.len);
        res = std.os.linux.syscall4(.seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, @intFromPtr(&fprog), 0);
    }
    if (std.os.linux.errno(res) != .SUCCESS) return error.SeccompFailed;
}

// ============================================================================
// Tests
// ============================================================================

fn scanFilterForSyscall(comptime nrs: []const u32, target: u32) bool {
    // BPF layout: [load_arch, check_arch, load_nr, ...check_each_nr, deny, allow]
    // Each check instruction has .k == syscall_number
    for (nrs) |nr| {
        if (nr == target) return true;
    }
    return false;
}

fn scanBpfForSyscall(comptime prog: []const sock_filter, target: u32) bool {
    // BPF layout: [0]=load_arch, [1]=check_arch, [2]=load_nr, [3..N]=syscall_checks, [N]=deny, [N+1]=allow
    // Skip the first 3 instructions (arch load/check and nr load) to avoid false matches
    if (prog.len <= 4) return false;
    for (prog[3 .. prog.len - 2]) |inst| {
        if (inst.code == (BPF_JMP | BPF_JEQ | BPF_K) and inst.k == target) return true;
    }
    return false;
}

test "seccomp syscall constants — x86_64 values" {
    if (builtin.cpu.arch != .x86_64) return error.SkipZigTest;

    try std.testing.expectEqual(@as(u32, 438), SYS_PIDFD_GETFD);
    try std.testing.expectEqual(@as(u32, 310), SYS_PROCESS_VM_READV);
    try std.testing.expectEqual(@as(u32, 311), SYS_PROCESS_VM_WRITEV);
    try std.testing.expectEqual(@as(u32, 292), SYS_DUP3);
    try std.testing.expectEqual(@as(u32, 436), SYS_CLOSE_RANGE);
    try std.testing.expectEqual(@as(u32, 93), SYS_FCHOWN);
    try std.testing.expectEqual(@as(u32, 260), SYS_FCHOWNAT);
    try std.testing.expectEqual(@as(u32, 46), SYS_SENDMSG);
    try std.testing.expectEqual(@as(u32, 47), SYS_RECVMSG);
    try std.testing.expectEqual(@as(u32, 53), SYS_SOCKETPAIR);
    try std.testing.expectEqual(@as(u32, 77), SYS_FTRUNCATE);
    try std.testing.expectEqual(@as(u32, 290), SYS_EVENTFD2);
    try std.testing.expectEqual(@as(u32, 18), SYS_PWRITE64);
    try std.testing.expectEqual(@as(u32, 8), SYS_LSEEK);
}

test "seccomp syscall constants — aarch64 values" {
    if (builtin.cpu.arch != .aarch64) return error.SkipZigTest;

    try std.testing.expectEqual(@as(u32, 438), SYS_PIDFD_GETFD);
    try std.testing.expectEqual(@as(u32, 270), SYS_PROCESS_VM_READV);
    try std.testing.expectEqual(@as(u32, 271), SYS_PROCESS_VM_WRITEV);
    try std.testing.expectEqual(@as(u32, 24), SYS_DUP3);
    try std.testing.expectEqual(@as(u32, 436), SYS_CLOSE_RANGE);
    try std.testing.expectEqual(@as(u32, 55), SYS_FCHOWN);
    try std.testing.expectEqual(@as(u32, 54), SYS_FCHOWNAT);
    try std.testing.expectEqual(@as(u32, 211), SYS_SENDMSG);
    try std.testing.expectEqual(@as(u32, 212), SYS_RECVMSG);
    try std.testing.expectEqual(@as(u32, 199), SYS_SOCKETPAIR);
    try std.testing.expectEqual(@as(u32, 46), SYS_FTRUNCATE);
    try std.testing.expectEqual(@as(u32, 19), SYS_EVENTFD2);
    try std.testing.expectEqual(@as(u32, 68), SYS_PWRITE64);
    try std.testing.expectEqual(@as(u32, 62), SYS_LSEEK);
}

test "seccomp network filter — does NOT contain pidfd_getfd" {
    try std.testing.expect(!scanBpfForSyscall(&network_process_filter, SYS_PIDFD_GETFD));
}

test "seccomp network filter — does NOT contain process_vm_readv" {
    try std.testing.expect(!scanBpfForSyscall(&network_process_filter, SYS_PROCESS_VM_READV));
}

test "seccomp network filter — does NOT contain process_vm_writev" {
    try std.testing.expect(!scanBpfForSyscall(&network_process_filter, SYS_PROCESS_VM_WRITEV));
}

test "seccomp network filter — contains dup3" {
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_DUP3));
}

test "seccomp network filter — contains close_range" {
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_CLOSE_RANGE));
}

test "seccomp network filter — does NOT contain pidfd_getfd in web filter" {
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, SYS_PIDFD_GETFD));
}

test "seccomp network filter — does NOT contain process_vm_readv in web filter" {
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, SYS_PROCESS_VM_READV));
}

test "seccomp network debug filter — does NOT contain pidfd_getfd" {
    try std.testing.expect(!scanBpfForSyscall(&network_process_debug_filter, SYS_PIDFD_GETFD));
}

test "seccomp network debug filter — does NOT contain process_vm_readv" {
    try std.testing.expect(!scanBpfForSyscall(&network_process_debug_filter, SYS_PROCESS_VM_READV));
}

test "seccomp network debug filter — does NOT contain process_vm_writev" {
    try std.testing.expect(!scanBpfForSyscall(&network_process_debug_filter, SYS_PROCESS_VM_WRITEV));
}

test "seccomp network debug filter — contains dup3" {
    try std.testing.expect(scanBpfForSyscall(&network_process_debug_filter, SYS_DUP3));
}

test "seccomp network debug filter — contains close_range" {
    try std.testing.expect(scanBpfForSyscall(&network_process_debug_filter, SYS_CLOSE_RANGE));
}

test "seccomp network filter — contains core Hajr syscalls" {
    // socket, connect, epoll, pipe — base IPC stack
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_SOCKET));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_CONNECT));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_EPOLL_CREATE1));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_EPOLL_CTL));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_EPOLL_WAIT));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_EPOLL_PWAIT));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_PIPE2));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_EVENTFD2));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_SOCKETPAIR));
}

test "seccomp web and network filters — contain inotify syscalls" {
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_INOTIFY_INIT1));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_INOTIFY_ADD_WATCH));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_INOTIFY_RM_WATCH));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_INOTIFY_INIT1));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_INOTIFY_ADD_WATCH));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_INOTIFY_RM_WATCH));
}

test "seccomp web and network filters — contain timerfd and signalfd syscalls" {
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_TIMERFD_CREATE));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_TIMERFD_SETTIME));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_TIMERFD_GETTIME));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_SIGNALFD4));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_TIMERFD_CREATE));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_TIMERFD_SETTIME));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_TIMERFD_GETTIME));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_SIGNALFD4));
}

test "seccomp network filter — size ordering" {
    // network > web > gpu > minimal
    try std.testing.expect(network_process_filter.len > web_process_filter.len);
    try std.testing.expect(web_process_filter.len > gpu_process_filter.len);
    try std.testing.expect(gpu_process_filter.len > minimal_filter.len);
    // debug variants same size as production
    try std.testing.expectEqual(network_process_filter.len, network_process_debug_filter.len);
    try std.testing.expectEqual(web_process_filter.len, web_process_debug_filter.len);
    try std.testing.expectEqual(gpu_process_filter.len, gpu_process_debug_filter.len);
}

test "seccomp web filter — MUST NOT contain networking syscalls" {
    // Web process must not listen/bind server ports or raw networking send/recv
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, SYS_BIND));
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, SYS_LISTEN));
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, SYS_ACCEPT));
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, SYS_ACCEPT4));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_SENDTO));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_RECVFROM));
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, SYS_SENDMMSG));
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, SYS_RECVMMSG));
    // Safe descriptor queries on open Unix domain sockets ARE retained
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_GETPEERNAME));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_GETSOCKNAME));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_GETSOCKOPT));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_SETSOCKOPT));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_SHUTDOWN));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_SENDMSG));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_RECVMSG));
    // Socket domain inspection (AF_UNIX only) & connect() on AF_UNIX sockets
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_SOCKET));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_CONNECT));
}

test "seccomp web filter — MUST NOT contain Hajr IPC syscalls" {
    // Web process should not pidfd_getfd or process_vm_readv
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, SYS_PIDFD_GETFD));
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, SYS_PROCESS_VM_READV));
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, SYS_PROCESS_VM_WRITEV));
}

test "seccomp gpu filter — MUST NOT contain networking syscalls" {
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, SYS_SOCKET));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, SYS_CONNECT));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, SYS_BIND));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, SYS_LISTEN));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, SYS_ACCEPT));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, SYS_ACCEPT4));
}

test "seccomp gpu filter — contains OOL and SCM_RIGHTS syscalls" {
    try std.testing.expect(scanBpfForSyscall(&gpu_process_filter, SYS_SENDMSG));
    try std.testing.expect(scanBpfForSyscall(&gpu_process_filter, SYS_RECVMSG));
    try std.testing.expect(scanBpfForSyscall(&gpu_process_filter, SYS_SOCKETPAIR));
    try std.testing.expect(scanBpfForSyscall(&gpu_process_filter, SYS_FTRUNCATE));
    try std.testing.expect(scanBpfForSyscall(&gpu_process_filter, SYS_PWRITE64));
    try std.testing.expect(scanBpfForSyscall(&gpu_process_filter, SYS_LSEEK));
    try std.testing.expect(scanBpfForSyscall(&gpu_process_debug_filter, SYS_SENDMSG));
    try std.testing.expect(scanBpfForSyscall(&gpu_process_debug_filter, SYS_RECVMSG));
    try std.testing.expect(scanBpfForSyscall(&gpu_process_debug_filter, SYS_SOCKETPAIR));
    try std.testing.expect(scanBpfForSyscall(&gpu_process_debug_filter, SYS_FTRUNCATE));
    try std.testing.expect(scanBpfForSyscall(&gpu_process_debug_filter, SYS_PWRITE64));
    try std.testing.expect(scanBpfForSyscall(&gpu_process_debug_filter, SYS_LSEEK));
}

test "seccomp gpu filter — MUST NOT contain Hajr IPC syscalls" {
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, SYS_PIDFD_GETFD));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, SYS_PROCESS_VM_READV));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, SYS_PROCESS_VM_WRITEV));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, SYS_DUP3));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, SYS_CLOSE_RANGE));
}

test "seccomp gpu filter — MUST NOT contain thread mgmt beyond clone/futex" {
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, SYS_TGKILL));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, SYS_TKILL));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, SYS_SET_ROBUST_LIST));
}

test "seccomp ALL filters — MUST NOT contain ptrace" {
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, sys("ptrace")));
    try std.testing.expect(!scanBpfForSyscall(&network_process_filter, sys("ptrace")));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, sys("ptrace")));
}

test "seccomp ALL filters — MUST NOT contain mount" {
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, sys("mount")));
    try std.testing.expect(!scanBpfForSyscall(&network_process_filter, sys("mount")));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, sys("mount")));
}

test "seccomp ALL filters — MUST NOT contain reboot" {
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, sys("reboot")));
    try std.testing.expect(!scanBpfForSyscall(&network_process_filter, sys("reboot")));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, sys("reboot")));
}

test "seccomp ALL filters — MUST NOT contain init_module" {
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, sys("init_module")));
    try std.testing.expect(!scanBpfForSyscall(&network_process_filter, sys("init_module")));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, sys("init_module")));
}

test "seccomp ALL filters — MUST NOT contain unshare" {
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, sys("unshare")));
    try std.testing.expect(!scanBpfForSyscall(&network_process_filter, sys("unshare")));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, sys("unshare")));
}

test "seccomp ALL filters — MUST NOT contain setns" {
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, sys("setns")));
    try std.testing.expect(!scanBpfForSyscall(&network_process_filter, sys("setns")));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, sys("setns")));
}

test "seccomp network filter — MUST contain all core syscalls" {
    // Process management
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_GETPID));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_GETPPID));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_GETUID));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_GETGID));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_GETEUID));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_GETEGID));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_EXIT_GROUP));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_PRCTL));

    // Thread management
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_CLONE));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_FUTEX));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_GETTID));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_SET_TID_ADDRESS));

    // Signals
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_RT_SIGRETURN));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_RT_SIGACTION));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_RT_SIGPROCMASK));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_SIGALTSTACK));

    // Memory
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_MMAP));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_MUNMAP));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_MPROTECT));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_BRK));

    // I/O
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_READ));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_WRITE));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_CLOSE));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_OPENAT));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_EPOLL_CREATE1));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_EPOLL_CTL));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_EPOLL_WAIT));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_EPOLL_PWAIT));

    // MPK
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_PKEY_ALLOC));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_PKEY_FREE));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_PKEY_MPROTECT));
}

test "seccomp web and network filters — contain extended I/O syscalls" {
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_READLINK));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_FACCESSAT));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_FACCESSAT2));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_DUP3));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_PIPE));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_FLOCK));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_MKDIR));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_MKDIRAT));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_SETPRIORITY));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_GETPRIORITY));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_CHMOD));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_FCHMOD));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_FCHMODAT));
    try std.testing.expect(scanBpfForSyscall(&web_process_filter, SYS_UNAME));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_READLINK));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_FACCESSAT));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_FACCESSAT2));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_DUP3));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_PIPE));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_FLOCK));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_MKDIR));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_MKDIRAT));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_CHMOD));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_FCHMOD));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_FCHMODAT));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_SETPRIORITY));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_GETPRIORITY));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_SENDMMSG));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_RECVMMSG));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_UNAME));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_IO_URING_SETUP));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_IO_URING_ENTER));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_IO_URING_REGISTER));
    try std.testing.expect(scanBpfForSyscall(&network_process_debug_filter, SYS_IO_URING_SETUP));
    try std.testing.expect(scanBpfForSyscall(&network_process_debug_filter, SYS_IO_URING_ENTER));
    try std.testing.expect(scanBpfForSyscall(&network_process_debug_filter, SYS_IO_URING_REGISTER));
    try std.testing.expect(scanBpfForSyscall(&network_process_debug_filter, SYS_SENDMMSG));
    try std.testing.expect(scanBpfForSyscall(&network_process_debug_filter, SYS_RECVMMSG));
    try std.testing.expect(scanBpfForSyscall(&network_process_debug_filter, SYS_SETPRIORITY));
    try std.testing.expect(scanBpfForSyscall(&network_process_debug_filter, SYS_GETPRIORITY));
}

test "seccomp filter layout — web process" {
    try std.testing.expect(web_process_filter.len > 0);
    try std.testing.expect(web_process_filter[web_process_filter.len - 1].k == SECCOMP_RET_ALLOW);
    try std.testing.expect(web_process_filter[web_process_filter.len - 2].k == (SECCOMP_RET_ERRNO | 1));
    try std.testing.expect(web_process_filter[web_process_filter.len - 3].k == SECCOMP_RET_KILL_PROCESS);
    try std.testing.expectEqual(@as(u8, 0), web_process_filter[1].jt);
}

test "seccomp network filters — allow fchown and fchownat for SQLite/GLib profile writes" {
    const fchown_nr: u32 = @intFromEnum(std.os.linux.SYS.fchown);
    const fchownat_nr: u32 = @intFromEnum(std.os.linux.SYS.fchownat);
    try std.testing.expectEqual(fchown_nr, SYS_FCHOWN);
    try std.testing.expectEqual(fchownat_nr, SYS_FCHOWNAT);
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, fchown_nr));
    try std.testing.expect(scanBpfForSyscall(&network_process_debug_filter, fchown_nr));
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, fchownat_nr));
    try std.testing.expect(scanBpfForSyscall(&network_process_debug_filter, fchownat_nr));
}
