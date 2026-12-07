const std = @import("std");
const builtin = @import("builtin");

comptime {
    if (builtin.os.tag != .linux) @compileError("seccomp is Linux-specific");
}

const sock_filter = extern struct { code: u16, jt: u8, jf: u8, k: u32 };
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

const is_64: bool = builtin.cpu.arch == .x86_64 or builtin.cpu.arch == .aarch64;

// ============================================================================
// Syscall number constants — x86_64 (64-bit) and aarch64
// ============================================================================

// --- Basic I/O ---
const SYS_READ: u32 = if (is_64) 0 else 3;
const SYS_WRITE: u32 = if (is_64) 1 else 4;
const SYS_OPEN: u32 = if (is_64) 2 else 5;
const SYS_CLOSE: u32 = if (is_64) 3 else 6;
const SYS_FSTAT: u32 = if (is_64) 5 else 197;
const SYS_LSEEK: u32 = if (is_64) 8 else 199;
const SYS_MMAP: u32 = if (is_64) 9 else 192;
const SYS_MPROTECT: u32 = if (is_64) 10 else 125;
const SYS_MUNMAP: u32 = if (is_64) 11 else 91;
const SYS_BRK: u32 = if (is_64) 12 else 45;
const SYS_IOCTL: u32 = if (is_64) 16 else 54;
const SYS_ACCESS: u32 = if (is_64) 21 else 33;
const SYS_PIPE: u32 = if (builtin.cpu.arch == .aarch64) 0 else 22;
const SYS_DUP2: u32 = if (is_64) 33 else 90;
const SYS_USLEEP: u32 = if (is_64) 35 else 158; // maps to nanosleep on 64-bit
const SYS_NANOSLEEP: u32 = if (is_64) 35 else 162;
const SYS_GETPID: u32 = if (is_64) 39 else 20;
const SYS_SOCKET: u32 = if (is_64) 41 else 97;
const SYS_CONNECT: u32 = if (is_64) 42 else 98;
const SYS_ACCEPT: u32 = if (is_64) 43 else 30;
const SYS_SENDTO: u32 = if (is_64) 44 else 133;
const SYS_RECVFROM: u32 = if (is_64) 45 else 125;
const SYS_SENDMSG: u32 = if (is_64) 46 else 146;
const SYS_RECVMSG: u32 = if (is_64) 47 else 147;
const SYS_SENDMMSG: u32 = if (builtin.cpu.arch == .aarch64) 269 else 307;
const SYS_RECVMMSG: u32 = if (builtin.cpu.arch == .aarch64) 243 else 299;
const SYS_SHUTDOWN: u32 = if (is_64) 48 else 137;
const SYS_BIND: u32 = if (is_64) 49 else 104;
const SYS_LISTEN: u32 = if (is_64) 50 else 106;
const SYS_GETSOCKNAME: u32 = if (is_64) 51 else 118;
const SYS_GETPEERNAME: u32 = if (is_64) 52 else 119;
const SYS_SOCKETPAIR: u32 = if (is_64) 53 else 135;
const SYS_SETSOCKOPT: u32 = if (is_64) 54 else 105;
const SYS_GETSOCKOPT: u32 = if (is_64) 55 else 118;
const SYS_CLONE: u32 = if (is_64) 56 else 120;
const SYS_CLONE3: u32 = 435;
const SYS_FORK: u32 = if (is_64) 57 else 2;
const SYS_VFORK: u32 = if (is_64) 58 else 190;
const SYS_EXECVE: u32 = if (is_64) 59 else 11;
const SYS_EXIT: u32 = if (is_64) 60 else 1;
const SYS_WAIT4: u32 = if (is_64) 61 else 114;
const SYS_KILL: u32 = if (is_64) 62 else 37;
const SYS_UNAME: u32 = if (is_64) 63 else 122;
const SYS_FCNTL: u32 = if (is_64) 72 else 92;
const SYS_FLOCK: u32 = if (is_64) 73 else 195;
const SYS_FSYNC: u32 = if (is_64) 74 else 118;
const SYS_FDATASYNC: u32 = if (is_64) 75 else 120;
const SYS_TRUNCATE: u32 = if (is_64) 76 else 193;
const SYS_FTRUNCATE: u32 = if (is_64) 77 else 194;
const SYS_GETDENTS: u32 = if (is_64) 78 else 141;
const SYS_GETCWD: u32 = if (is_64) 79 else 183;
const SYS_CHDIR: u32 = if (is_64) 80 else 12;
const SYS_FCHDIR: u32 = if (is_64) 81 else 133;
const SYS_RENAME: u32 = if (is_64) 82 else 38;
const SYS_MKDIR: u32 = if (is_64) 83 else 39;
const SYS_RMDIR: u32 = if (is_64) 84 else 40;
const SYS_CREAT: u32 = if (is_64) 85 else 8;
const SYS_UNLINK: u32 = if (is_64) 87 else 10;
const SYS_READLINK: u32 = if (builtin.cpu.arch == .aarch64) 0 else 89;
const SYS_CHMOD: u32 = if (is_64) 90 else 15;
const SYS_FCHMOD: u32 = if (is_64) 91 else 124;
const SYS_CHOWN: u32 = if (is_64) 92 else 182;
const SYS_FCHOWN: u32 = @intFromEnum(std.os.linux.SYS.fchown);
const SYS_UMASK: u32 = if (is_64) 95 else 60;
const SYS_GETTIMEOFDAY: u32 = if (is_64) 96 else 169;
const SYS_GETUID: u32 = if (is_64) 102 else 24;
const SYS_GETGID: u32 = if (is_64) 104 else 47;
const SYS_GETEUID: u32 = if (is_64) 107 else 31;
const SYS_GETEGID: u32 = if (is_64) 108 else 49;
const SYS_GETRESUID: u32 = if (builtin.cpu.arch == .aarch64) 148 else if (is_64) 118 else 165;
const SYS_GETRESGID: u32 = if (builtin.cpu.arch == .aarch64) 150 else if (is_64) 120 else 171;
const SYS_SETUID: u32 = if (is_64) 105 else 23;
const SYS_SETGID: u32 = if (is_64) 106 else 46;
const SYS_GETPGID: u32 = if (is_64) 121 else 45;
const SYS_SETPGID: u32 = if (is_64) 109 else 39;
const SYS_SETSID: u32 = if (is_64) 112 else 66;
const SYS_GETPPID: u32 = if (is_64) 110 else 64;
const SYS_SETFSUID: u32 = if (is_64) 138 else 138;
const SYS_SETFSGID: u32 = if (is_64) 139 else 139;
const SYS_GETTID: u32 = if (is_64) 186 else 207;
const SYS_TGKILL: u32 = if (is_64) 234 else 240;
const SYS_TKILL: u32 = if (is_64) 200 else 238;
const SYS_FUTEX: u32 = if (is_64) 202 else 240;
const SYS_SET_TID_ADDRESS: u32 = if (is_64) 218 else 230;
const SYS_SET_ROBUST_LIST: u32 = if (is_64) 273 else 311;
const SYS_GET_ROBUST_LIST: u32 = if (is_64) 274 else 312;
const SYS_GETEVENTFD: u32 = if (is_64) 280 else 0; // aarch64 doesn't have eventfd directly
const SYS_CLOCK_GETTIME: u32 = if (is_64) 228 else 263;
const SYS_UTIMENSAT: u32 = if (builtin.cpu.arch == .aarch64) 88 else if (is_64) 280 else 320;
const SYS_PRLIMIT64: u32 = if (builtin.cpu.arch == .aarch64) 261 else if (is_64) 302 else 340;
const SYS_RT_SIGSUSPEND: u32 = if (builtin.cpu.arch == .aarch64) 133 else if (is_64) 130 else 179;
const SYS_CLOCK_GETRES: u32 = if (is_64) 229 else 264;
const SYS_CLOCK_NANOSLEEP: u32 = if (is_64) 230 else 267;
const SYS_EXIT_GROUP: u32 = if (is_64) 231 else 248;
const SYS_EPOLL_WAIT: u32 = if (is_64) 232 else 252;
const SYS_EPOLL_CTL: u32 = if (is_64) 233 else 251;
const SYS_TGKILL2: u32 = if (is_64) 234 else 240;
const SYS_OPENAT: u32 = if (is_64) 257 else 286;
const SYS_MKDIRAT: u32 = if (is_64) 258 else 287;
const SYS_NEWFSTATAT: u32 = if (is_64) 262 else 271;
const SYS_UNLINKAT: u32 = if (is_64) 263 else 292;
const SYS_RENAMEAT: u32 = if (is_64) 264 else 302;
const SYS_READLINKAT: u32 = if (is_64) 265 else 296;
const SYS_FCHMODAT: u32 = if (is_64) 268 else 299;
const SYS_FCHOWNAT: u32 = @intFromEnum(std.os.linux.SYS.fchownat);
const SYS_FACCESSAT: u32 = if (builtin.cpu.arch == .aarch64) 48 else 269;
const SYS_FACCESSAT2: u32 = 439;
const SYS_OPENAT2: u32 = if (is_64) 437 else 0; // arm64 may not have this
const SYS_CLOSE_RANGE: u32 = if (is_64) 436 else 0;
const SYS_PIDFD_GETFD: u32 = if (is_64) 438 else 438;
const SYS_IO_URING_SETUP: u32 = 425;
const SYS_IO_URING_ENTER: u32 = 426;
const SYS_IO_URING_REGISTER: u32 = 427;
const SYS_PROCESS_VM_READV: u32 = if (is_64) 310 else 270;
const SYS_PROCESS_VM_WRITEV: u32 = if (is_64) 311 else 271;
const SYS_PIPE2: u32 = if (is_64) 293 else 0;
const SYS_DUP3: u32 = if (builtin.cpu.arch == .aarch64) 24 else 292;
const SYS_EPOLL_CREATE1: u32 = if (is_64) 291 else 20;
const SYS_ACCEPT4: u32 = if (is_64) 288 else 20;
const SYS_EVENTFD2: u32 = if (is_64) 290 else 20;
const SYS_GETDENTS64: u32 = if (is_64) 217 else 217;
const SYS_PREAD64: u32 = if (is_64) 17 else 180;
const SYS_PWRITE64: u32 = if (is_64) 18 else 181;
const SYS_READV: u32 = if (is_64) 19 else 145;
const SYS_WRITEV: u32 = if (is_64) 20 else 146;
const SYS_PREADV: u32 = if (is_64) 295 else 265;
const SYS_PWRITEV: u32 = if (is_64) 296 else 266;
const SYS_DUP: u32 = if (is_64) 32 else 41;
const SYS_MADVISE: u32 = if (is_64) 28 else 220;
const SYS_MREMAP: u32 = if (is_64) 25 else 163;
const SYS_MSYNC: u32 = if (is_64) 26 else 144;
const SYS_MLOCK: u32 = if (is_64) 149 else 221;
const SYS_MUNLOCK: u32 = if (is_64) 150 else 222;
const SYS_MLOCKALL: u32 = if (is_64) 151 else 223;
const SYS_MUNLOCKALL: u32 = if (is_64) 152 else 224;
const SYS_MINCORE: u32 = if (is_64) 27 else 218;
const SYS_MMAP2: u32 = if (is_64) 0 else 192; // aarch64 uses mmap directly

// --- Signals ---
const SYS_RT_SIGRETURN: u32 = if (is_64) 15 else 139;
const SYS_RT_SIGACTION: u32 = if (is_64) 13 else 134;
const SYS_RT_SIGPROCMASK: u32 = if (is_64) 14 else 126;
const SYS_RT_SIGPENDING: u32 = if (is_64) 127 else 127;
const SYS_RT_SIGTIMEDWAIT: u32 = if (is_64) 220 else 177;
const SYS_SIGALTSTACK: u32 = if (is_64) 131 else 185;

// --- Process ---
const SYS_SETRLIMIT: u32 = if (builtin.cpu.arch == .aarch64) 164 else 160;
const SYS_GETRLIMIT: u32 = if (builtin.cpu.arch == .aarch64) 163 else 97;
const SYS_GETRUSAGE: u32 = if (builtin.cpu.arch == .aarch64) 165 else 165;
const SYS_PRCTL: u32 = if (builtin.cpu.arch == .aarch64) 167 else 157;
const SYS_SET_MEMPOLICY: u32 = if (is_64) 236 else 260;
const SYS_ARCH_PRCTL: u32 = if (builtin.cpu.arch == .x86_64) 158 else 0; // x86_64 only

// --- Misc ---
const SYS_GETRANDOM: u32 = if (is_64) 318 else 278;
const SYS_SCHED_YIELD: u32 = if (is_64) 24 else 158;
const SYS_SCHED_SETATTR: u32 = if (is_64) 314 else 380;
const SYS_SCHED_GETATTR: u32 = if (is_64) 315 else 381;
const SYS_SCHED_SETAFFINITY: u32 = if (is_64) 203 else 241;
const SYS_SCHED_GETAFFINITY: u32 = if (is_64) 204 else 242;
const SYS_SCHED_SETPARAM: u32 = if (builtin.cpu.arch == .aarch64) 118 else 142;
const SYS_SCHED_GETPARAM: u32 = if (builtin.cpu.arch == .aarch64) 121 else 143;
const SYS_SCHED_SETSCHEDULER: u32 = if (builtin.cpu.arch == .aarch64) 119 else 144;
const SYS_SCHED_GETSCHEDULER: u32 = if (builtin.cpu.arch == .aarch64) 120 else 145;
const SYS_SCHED_GET_PRIORITY_MAX: u32 = if (builtin.cpu.arch == .aarch64) 125 else 146;
const SYS_SCHED_GET_PRIORITY_MIN: u32 = if (builtin.cpu.arch == .aarch64) 126 else 147;
const SYS_SETPRIORITY: u32 = if (builtin.cpu.arch == .aarch64) 140 else 141;
const SYS_GETPRIORITY: u32 = if (builtin.cpu.arch == .aarch64) 141 else 140;
const SYS_SYSINFO: u32 = if (builtin.cpu.arch == .aarch64) 179 else 99;
const SYS_RESTART_SYSCALL: u32 = if (is_64) 219 else 0;
const SYS_RSEQ: u32 = if (is_64) 334 else 293;

// --- MPK (Memory Protection Keys) ---
const SYS_PKEY_ALLOC: u32 = if (is_64) 330 else 0;
const SYS_PKEY_FREE: u32 = if (is_64) 331 else 0;
const SYS_PKEY_MPROTECT: u32 = if (is_64) 329 else 0;

// --- Stat variants ---
const SYS_STAT: u32 = if (is_64) 4 else 189;
const SYS_LSTAT: u32 = if (is_64) 6 else 190;
const SYS_STATFS: u32 = if (builtin.cpu.arch == .aarch64) 43 else 137;
const SYS_FSTATFS: u32 = if (builtin.cpu.arch == .aarch64) 44 else 138;

// --- Event loop & Extended I/O ---
// aarch64 has no poll(2); syscall 73 there is ppoll(2), so SYS_POLL aliases it.
// buildFilterWithAction() de-duplicates the final list so this does not emit
// a redundant BPF rule on aarch64.
const SYS_POLL: u32 = if (builtin.cpu.arch == .aarch64) 73 else 7;
const SYS_PPOLL: u32 = if (builtin.cpu.arch == .aarch64) 73 else 271;
const SYS_MEMFD_CREATE: u32 = if (builtin.cpu.arch == .aarch64) 279 else 319;
const SYS_STATX: u32 = if (builtin.cpu.arch == .aarch64) 291 else 332;
const SYS_FALLOCATE: u32 = if (builtin.cpu.arch == .aarch64) 47 else 285;
const SYS_RENAMEAT2: u32 = if (builtin.cpu.arch == .aarch64) 276 else 316;
const SYS_LANDLOCK_CREATE_RULESET: u32 = 444;
const SYS_LANDLOCK_ADD_RULE: u32 = 445;
const SYS_LANDLOCK_RESTRICT_SELF: u32 = 446;
const SYS_INOTIFY_INIT1: u32 = if (builtin.cpu.arch == .aarch64) 26 else 294;
const SYS_INOTIFY_ADD_WATCH: u32 = if (builtin.cpu.arch == .aarch64) 27 else 254;
const SYS_INOTIFY_RM_WATCH: u32 = if (builtin.cpu.arch == .aarch64) 28 else 255;
const SYS_TIMERFD_CREATE: u32 = if (builtin.cpu.arch == .aarch64) 85 else 283;
const SYS_TIMERFD_SETTIME: u32 = if (builtin.cpu.arch == .aarch64) 86 else 286;
const SYS_TIMERFD_GETTIME: u32 = if (builtin.cpu.arch == .aarch64) 87 else 287;
const SYS_SIGNALFD4: u32 = if (builtin.cpu.arch == .aarch64) 74 else 289;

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
    SYS_MKDIRAT,                SYS_CHMOD,                  SYS_FCHMOD,                 SYS_FCHMODAT,                SYS_UTIMENSAT,
    SYS_FLOCK,                  SYS_FACCESSAT,              SYS_FACCESSAT2,             SYS_CLOSE_RANGE,

    // IPC / event loop
                SYS_EPOLL_CREATE1,
    SYS_EPOLL_CTL,              SYS_EPOLL_WAIT,             SYS_PIPE,                   SYS_PIPE2,                   SYS_FCNTL,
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
    SYS_FCHOWNAT,               SYS_UTIMENSAT,              SYS_FLOCK,                  SYS_FACCESSAT,               SYS_FACCESSAT2,
    SYS_CLOSE_RANGE,

    // IPC / event loop
               SYS_EPOLL_CREATE1,          SYS_EPOLL_CTL,              SYS_EPOLL_WAIT,              SYS_PIPE,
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

    // === Hajr IPC (FD transfer + cross-process read) ===
    SYS_PIDFD_GETFD,            SYS_PROCESS_VM_READV,       SYS_PROCESS_VM_WRITEV,      SYS_DUP3,                    SYS_CLOSE_RANGE,
    SYS_IO_URING_SETUP,         SYS_IO_URING_ENTER,         SYS_IO_URING_REGISTER,
});

/// GPUProcess: minimal — memory + IPC only (closest to original jit_allowed)
const gpu_process_filter = buildFilter(&[_]u32{
    // Memory management
    SYS_MMAP,         SYS_MUNMAP,                  SYS_MPROTECT,          SYS_BRK,                    SYS_MADVISE,   SYS_MEMFD_CREATE,

    // Basic I/O (for /dev/dri access + OOL memfd sizing)
    SYS_READ,         SYS_WRITE,                   SYS_CLOSE,             SYS_OPENAT,                 SYS_FSTAT,     SYS_FTRUNCATE,
    SYS_IOCTL,

    // IPC / event loop (+ SCM_RIGHTS FD passing for OOL memfd spillover)
           SYS_EPOLL_CREATE1,           SYS_EPOLL_CTL,         SYS_EPOLL_WAIT,             SYS_PIPE2,     SYS_FCNTL,
    SYS_POLL,         SYS_PPOLL,                   SYS_EVENTFD2,          SYS_SOCKETPAIR,             SYS_SENDMSG,   SYS_RECVMSG,

    // Thread management
    SYS_CLONE,        SYS_CLONE3,                  SYS_SET_TID_ADDRESS,   SYS_FUTEX,                  SYS_GETTID,

    // Signals
       SYS_RT_SIGRETURN,
    SYS_RT_SIGACTION, SYS_RT_SIGPROCMASK,          SYS_SIGALTSTACK,

    // Time
          SYS_CLOCK_GETTIME,

    // Process
             SYS_GETPID,    SYS_EXIT_GROUP,
    SYS_PRCTL,        SYS_ARCH_PRCTL,              SYS_GETCWD,            SYS_CHDIR,                  SYS_GETRUSAGE, SYS_PRLIMIT64,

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
    SYS_FCHOWNAT,               SYS_UTIMENSAT,              SYS_FLOCK,                  SYS_FACCESSAT,               SYS_FACCESSAT2,
    SYS_CLOSE_RANGE,            SYS_EPOLL_CREATE1,          SYS_EPOLL_CTL,              SYS_EPOLL_WAIT,              SYS_PIPE,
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

    // === Hajr IPC (FD transfer + cross-process read) ===
    SYS_PIDFD_GETFD,            SYS_PROCESS_VM_READV,       SYS_PROCESS_VM_WRITEV,      SYS_DUP3,                    SYS_CLOSE_RANGE,
    SYS_IO_URING_SETUP,         SYS_IO_URING_ENTER,         SYS_IO_URING_REGISTER,
}, SECCOMP_RET_LOG);

const gpu_process_debug_filter = buildFilterWithAction(&[_]u32{
    SYS_MMAP,         SYS_MUNMAP,                  SYS_MPROTECT,          SYS_BRK,                    SYS_MADVISE,   SYS_MEMFD_CREATE,
    SYS_READ,         SYS_WRITE,                   SYS_CLOSE,             SYS_OPENAT,                 SYS_FSTAT,     SYS_FTRUNCATE,
    SYS_IOCTL,        SYS_EPOLL_CREATE1,           SYS_EPOLL_CTL,         SYS_EPOLL_WAIT,             SYS_PIPE2,     SYS_FCNTL,
    SYS_POLL,         SYS_PPOLL,                   SYS_EVENTFD2,          SYS_SOCKETPAIR,             SYS_SENDMSG,   SYS_RECVMSG,
    SYS_CLONE,        SYS_CLONE3,                  SYS_SET_TID_ADDRESS,   SYS_FUTEX,                  SYS_GETTID,    SYS_RT_SIGRETURN,
    SYS_RT_SIGACTION, SYS_RT_SIGPROCMASK,          SYS_SIGALTSTACK,       SYS_CLOCK_GETTIME,          SYS_GETPID,    SYS_EXIT_GROUP,
    SYS_PRCTL,        SYS_ARCH_PRCTL,              SYS_GETCWD,            SYS_CHDIR,                  SYS_GETRUSAGE, SYS_PRLIMIT64,
    SYS_GETRANDOM,    SYS_LANDLOCK_CREATE_RULESET, SYS_LANDLOCK_ADD_RULE, SYS_LANDLOCK_RESTRICT_SELF,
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
}

test "seccomp network filter — contains pidfd_getfd" {
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_PIDFD_GETFD));
}

test "seccomp network filter — contains process_vm_readv" {
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_PROCESS_VM_READV));
}

test "seccomp network filter — contains process_vm_writev" {
    try std.testing.expect(scanBpfForSyscall(&network_process_filter, SYS_PROCESS_VM_WRITEV));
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

test "seccomp network debug filter — contains pidfd_getfd" {
    try std.testing.expect(scanBpfForSyscall(&network_process_debug_filter, SYS_PIDFD_GETFD));
}

test "seccomp network debug filter — contains process_vm_readv" {
    try std.testing.expect(scanBpfForSyscall(&network_process_debug_filter, SYS_PROCESS_VM_READV));
}

test "seccomp network debug filter — contains process_vm_writev" {
    try std.testing.expect(scanBpfForSyscall(&network_process_debug_filter, SYS_PROCESS_VM_WRITEV));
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
    try std.testing.expect(scanBpfForSyscall(&gpu_process_debug_filter, SYS_SENDMSG));
    try std.testing.expect(scanBpfForSyscall(&gpu_process_debug_filter, SYS_RECVMSG));
    try std.testing.expect(scanBpfForSyscall(&gpu_process_debug_filter, SYS_SOCKETPAIR));
    try std.testing.expect(scanBpfForSyscall(&gpu_process_debug_filter, SYS_FTRUNCATE));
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

test "seccomp ALL filters — MUST NOT contain ptrace (101)" {
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, 101));
    try std.testing.expect(!scanBpfForSyscall(&network_process_filter, 101));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, 101));
}

test "seccomp ALL filters — MUST NOT contain mount (166)" {
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, 166));
    try std.testing.expect(!scanBpfForSyscall(&network_process_filter, 166));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, 166));
}

test "seccomp ALL filters — MUST NOT contain reboot (169)" {
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, 169));
    try std.testing.expect(!scanBpfForSyscall(&network_process_filter, 169));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, 169));
}

test "seccomp ALL filters — MUST NOT contain init_module (175)" {
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, 175));
    try std.testing.expect(!scanBpfForSyscall(&network_process_filter, 175));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, 175));
}

test "seccomp ALL filters — MUST NOT contain unshare (272)" {
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, 272));
    try std.testing.expect(!scanBpfForSyscall(&network_process_filter, 272));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, 272));
}

test "seccomp ALL filters — MUST NOT contain setns (308)" {
    try std.testing.expect(!scanBpfForSyscall(&web_process_filter, 308));
    try std.testing.expect(!scanBpfForSyscall(&network_process_filter, 308));
    try std.testing.expect(!scanBpfForSyscall(&gpu_process_filter, 308));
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
