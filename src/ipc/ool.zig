//! Hajr IPC Out-Of-Line (OOL) `memfd` Spillover
//!
//! Provides automatic, backwards-compatible spillover for IPC payloads that
//! exceed a ring buffer's inline threshold (default: `ring_capacity / 2`):
//!
//! - Payloads `<= threshold` are framed and written directly into the shared
//!   memory ring with zero extra syscalls.
//! - Payloads `> threshold` are written into an anonymous `memfd_create`
//!   (`MFD_CLOEXEC | MFD_ALLOW_SEALING`), sealed against further mutation
//!   (`F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL` when
//!   supported), and transferred via `SCM_RIGHTS` over an ancillary UNIX
//!   domain socket while only a 16-byte `OolFrameHeader` traverses the ring.
//! - On receive, OOL descriptors are size-verified against the received
//!   `memfd` and mapped read-only (`PROT_READ, MAP_PRIVATE`). Calling
//!   `release()` cleanly unmaps and closes the descriptor.

const std = @import("std");
const builtin = @import("builtin");
const sandbox = @import("../core/sandbox.zig");
const comptime_safety = @import("../comptime_safety.zig");

/// Magic tag ("HOOL") identifying framed inline/OOL messages in the ring.
pub const FRAME_MAGIC: u32 = 0x484F4F4C;

/// Frame flag: payload follows the header inline inside the ring buffer.
pub const FRAME_FLAG_INLINE: u32 = 0;

/// Frame flag: payload is stored out-of-line in a `memfd` passed via `SCM_RIGHTS`.
pub const FRAME_FLAG_OOL_MEMFD: u32 = 1;

/// Default upper bound for any single OOL payload (256 MiB).
pub const DEFAULT_MAX_PAYLOAD_SIZE: usize = 256 * 1024 * 1024;

/// Fixed 16-byte wire header placed in the ring buffer for every framed message.
pub const OolFrameHeader = extern struct {
    magic: u32 = FRAME_MAGIC,
    flags: u32 = FRAME_FLAG_INLINE,
    payload_len: u64 = 0,
};

comptime {
    if (@sizeOf(OolFrameHeader) != 16) {
        @compileError("OolFrameHeader must be exactly 16 bytes");
    }
    comptime_safety.assertPod(OolFrameHeader);
    comptime_safety.assertNoPointers(OolConfig);
    comptime_safety.assertNoPointers(SendResult);
}

/// Configuration for OOL spillover behavior.
pub const OolConfig = struct {
    /// Payloads strictly larger than `threshold` spill to `memfd`.
    /// When `null`, `defaultThreshold(ring.size)` (`ring.size / 2`) is used.
    threshold: ?usize = null,
    /// Maximum accepted payload size on both send and receive.
    max_payload_size: usize = DEFAULT_MAX_PAYLOAD_SIZE,
};

/// Delivery path taken for a sent message.
pub const DeliveryMode = enum {
    inline_ring,
    ool_memfd,
};

/// Metadata returned by `send`.
pub const SendResult = struct {
    mode: DeliveryMode,
    bytes_sent: usize,
    sealed: bool,
};

/// Lightweight non-owning view over any Hajr power-of-two byte ring buffer
/// (`HardenedRingBuffer` or `C_HardenedRingBuffer`).
pub const RingView = struct {
    metadata: *sandbox.RingMetadata,
    data: [*]u8,
    size: usize,

    pub fn fromHardened(ring: *sandbox.HardenedRingBuffer) RingView {
        return .{
            .metadata = ring.metadata,
            .data = ring.data,
            .size = ring.size,
        };
    }
};

pub const OolError = error{
    RingFull,
    RingPoisoned,
    CorruptRingIndices,
    InvalidRingSize,
    InvalidFrameMagic,
    InvalidFrameFlags,
    InvalidPayloadLength,
    PayloadTooLarge,
    SizeMismatch,
    FdChannelRequired,
    MemfdCreateFailed,
    MemfdTruncateFailed,
    MemfdWriteFailed,
    MemfdStatFailed,
    MemfdUnsealed,
    FdSendFailed,
    FdRecvFailed,
    MmapFailed,
    UnsupportedPlatform,
    OutOfMemory,
};

/// Received IPC message (either inline buffer or read-only `mmap`ped `memfd`).
/// Always call `release()` when done to free memory or unmap + close the FD.
pub const OolMessage = struct {
    /// Read-only view of the message payload.
    data: []const u8,
    /// True if payload was transferred out-of-line via `memfd`.
    is_ool: bool,
    /// Received `memfd` descriptor (`-1` for inline messages or after `release()`).
    memfd: i32,
    /// Backing heap slice for inline messages (null for OOL or 0-byte messages).
    inline_alloc: ?[]u8 = null,
    /// Allocator that owns `inline_alloc`.
    allocator: ?std.mem.Allocator = null,
    /// Backing `mmap` slice for OOL messages (null for inline messages).
    mapped_region: ?[]align(std.heap.page_size_min) u8 = null,

    /// Unmap/close OOL resources or free inline heap buffer. Idempotent.
    pub fn release(self: *OolMessage) void {
        if (self.is_ool) {
            if (self.mapped_region) |region| {
                if (comptime builtin.os.tag != .windows) {
                    std.posix.munmap(region);
                }
                self.mapped_region = null;
            }
            if (self.memfd >= 0) {
                if (comptime builtin.os.tag != .windows) {
                    _ = std.posix.system.close(self.memfd);
                }
                self.memfd = -1;
            }
        } else {
            if (self.inline_alloc) |buf| {
                if (self.allocator) |alloc| {
                    alloc.free(buf);
                }
                self.inline_alloc = null;
            }
        }
        self.data = &.{};
    }
};

/// Compute the default inline threshold for a ring of `ring_capacity` bytes.
/// Returns `ring_capacity / 2` for all standard rings, clamped so that
/// `@sizeOf(OolFrameHeader) + threshold <= ring_capacity`.
pub fn defaultThreshold(ring_capacity: usize) usize {
    if (ring_capacity <= @sizeOf(OolFrameHeader)) return 0;
    return @min(ring_capacity / 2, ring_capacity - @sizeOf(OolFrameHeader));
}

fn effectiveThreshold(ring_capacity: usize, config: OolConfig) usize {
    const max_inline = if (ring_capacity > @sizeOf(OolFrameHeader))
        ring_capacity - @sizeOf(OolFrameHeader)
    else
        0;
    const requested = config.threshold orelse defaultThreshold(ring_capacity);
    return @min(requested, max_inline);
}

fn isPowerOfTwo(n: usize) bool {
    return n != 0 and (n & (n - 1)) == 0;
}

// ============================================================================
// Linux memfd + SCM_RIGHTS Primitives
// ============================================================================

const darwin_ool = if (builtin.os.tag == .macos) struct {
    const c = std.c;
    var shm_counter = std.atomic.Value(u32).init(1);

    extern "c" fn shm_open(name: [*:0]const u8, oflag: c_int, mode: c_uint) callconv(.c) c_int;
    extern "c" fn shm_unlink(name: [*:0]const u8) callconv(.c) c_int;
    extern "c" fn ftruncate(fd: c_int, length: i64) callconv(.c) c_int;
    extern "c" fn pwrite(fd: c_int, buf: [*]const u8, count: usize, offset: i64) callconv(.c) isize;
    extern "c" fn sendmsg(sockfd: c_int, msg: *const std.posix.msghdr_const, flags: c_int) callconv(.c) isize;
    extern "c" fn recvmsg(sockfd: c_int, msg: *std.posix.msghdr, flags: c_int) callconv(.c) isize;

    const O_RDWR: c_int = 0x0002;
    const O_CREAT: c_int = 0x0200;
    const O_EXCL: c_int = 0x0800;
    const SOL_SOCKET: c_int = 0xffff;
    const SCM_RIGHTS: c_int = 0x01;

    const Cmsghdr = extern struct {
        cmsg_len: u32,
        cmsg_level: c_int,
        cmsg_type: c_int,
    };

    fn cmsgAlign(len: usize) usize {
        const align_mask: usize = @sizeOf(u32) - 1;
        return (len + align_mask) & ~align_mask;
    }

    const CMSG_HDR_ALIGNED: usize = cmsgAlign(@sizeOf(Cmsghdr));
    const CMSG_LEN_FD: usize = CMSG_HDR_ALIGNED + @sizeOf(i32);
    const CMSG_SPACE_FD: usize = CMSG_HDR_ALIGNED + cmsgAlign(@sizeOf(i32));

    pub const CreatedShm = struct {
        fd: i32,
        sealed: bool,
    };

    pub fn createShm(payload: []const u8) OolError!CreatedShm {
        const pid = std.posix.system.getpid();
        const seq = shm_counter.fetchAdd(1, .monotonic);
        var name_buf: [64:0]u8 = undefined;
        const name = std.fmt.bufPrintZ(&name_buf, "/hajr-ool-{d}-{d}", .{ pid, seq }) catch return error.MemfdCreateFailed;
        const fd = shm_open(name.ptr, O_RDWR | O_CREAT | O_EXCL, 0o600);
        if (fd < 0) return error.MemfdCreateFailed;
        _ = shm_unlink(name.ptr);
        errdefer _ = std.posix.system.close(fd);

        if (ftruncate(fd, @intCast(payload.len)) != 0) return error.MemfdTruncateFailed;

        var offset: usize = 0;
        while (offset < payload.len) {
            const rc = pwrite(fd, payload[offset..].ptr, payload.len - offset, @intCast(offset));
            if (rc > 0) {
                offset += @intCast(rc);
                continue;
            }
            if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
            return error.MemfdWriteFailed;
        }
        return .{ .fd = fd, .sealed = false };
    }

    pub fn sendFd(fd_sock: i32, fd: i32) OolError!void {
        var dummy: [1]u8 = .{'H'};
        var iov = [1]std.posix.iovec_const{.{ .base = &dummy, .len = 1 }};
        var cmsg_buf: [CMSG_SPACE_FD]u8 align(@alignOf(Cmsghdr)) = @splat(0);
        const hdr: *Cmsghdr = @ptrCast(@alignCast(&cmsg_buf));
        hdr.* = .{
            .cmsg_len = @intCast(CMSG_LEN_FD),
            .cmsg_level = SOL_SOCKET,
            .cmsg_type = SCM_RIGHTS,
        };
        @memcpy(cmsg_buf[CMSG_HDR_ALIGNED..][0..@sizeOf(i32)], std.mem.asBytes(&fd));
        var msg = std.posix.msghdr_const{
            .name = null,
            .namelen = 0,
            .iov = &iov,
            .iovlen = 1,
            .control = &cmsg_buf,
            .controllen = @intCast(CMSG_SPACE_FD),
            .flags = 0,
        };
        while (true) {
            const rc = sendmsg(fd_sock, &msg, 0);
            if (rc > 0) return;
            if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
            return error.FdSendFailed;
        }
    }

    pub fn recvFd(fd_sock: i32) OolError!i32 {
        if (fd_sock < 0) return error.FdChannelRequired;
        var dummy: [1]u8 = .{0};
        var iov = [1]std.posix.iovec{.{ .base = &dummy, .len = 1 }};
        var cmsg_buf: [CMSG_SPACE_FD]u8 align(@alignOf(Cmsghdr)) = @splat(0);
        var msg = std.posix.msghdr{
            .name = null,
            .namelen = 0,
            .iov = &iov,
            .iovlen = 1,
            .control = &cmsg_buf,
            .controllen = @intCast(CMSG_SPACE_FD),
            .flags = 0,
        };
        while (true) {
            const rc = recvmsg(fd_sock, &msg, 0);
            if (rc > 0) break;
            if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
            return error.FdRecvFailed;
        }
        if (msg.controllen < CMSG_LEN_FD) return error.FdRecvMalformed;
        const hdr: *const Cmsghdr = @ptrCast(@alignCast(&cmsg_buf));
        if (hdr.cmsg_level != SOL_SOCKET or hdr.cmsg_type != SCM_RIGHTS or hdr.cmsg_len < CMSG_LEN_FD) {
            return error.FdRecvMalformed;
        }
        var recv_fd: i32 = -1;
        @memcpy(std.mem.asBytes(&recv_fd), cmsg_buf[CMSG_HDR_ALIGNED..][0..@sizeOf(i32)]);
        if (recv_fd < 0) return error.FdRecvMalformed;
        return recv_fd;
    }

    pub fn getShmSize(fd: i32) OolError!u64 {
        const st = std.posix.fstat(fd) catch return error.MemfdStatFailed;
        if (st.size < 0) return error.MemfdStatFailed;
        return @intCast(st.size);
    }

    pub fn mmapReadOnly(fd: i32, len: usize) OolError![]align(std.heap.page_size_min) u8 {
        return std.posix.mmap(
            null,
            len,
            std.posix.PROT.READ,
            .{ .TYPE = .PRIVATE },
            fd,
            0,
        ) catch return error.MmapFailed;
    }
} else struct {};

const linux_ool = if (builtin.os.tag == .linux) struct {
    const linux = std.os.linux;

    const F_ADD_SEALS: usize = 1033;
    const F_GET_SEALS: usize = 1034;
    pub const F_SEAL_SEAL: usize = 0x0001;
    pub const F_SEAL_SHRINK: usize = 0x0002;
    pub const F_SEAL_GROW: usize = 0x0004;
    pub const F_SEAL_WRITE: usize = 0x0008;
    pub const REQUIRED_RECV_SEALS: usize = F_SEAL_SHRINK | F_SEAL_WRITE;
    pub const ALL_READONLY_SEALS: usize = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL;

    const SEEK_END: usize = 2;

    fn cmsgAlign(len: usize) usize {
        const align_mask: usize = @sizeOf(usize) - 1;
        return (len + align_mask) & ~align_mask;
    }

    const CMSG_HDR_ALIGNED: usize = cmsgAlign(@sizeOf(linux.cmsghdr));
    const CMSG_LEN_FD: usize = CMSG_HDR_ALIGNED + @sizeOf(i32);
    const CMSG_SPACE_FD: usize = CMSG_HDR_ALIGNED + cmsgAlign(@sizeOf(i32));

    pub const SealedMemfd = struct {
        fd: i32,
        sealed: bool,
    };

    pub fn createSealedMemfd(payload: []const u8) OolError!SealedMemfd {
        const name: [*:0]const u8 = "hajr-ool";
        const flags: usize = linux.MFD.CLOEXEC | linux.MFD.ALLOW_SEALING;
        const fd_rc = linux.syscall2(.memfd_create, @intFromPtr(name), flags);
        if (linux.errno(fd_rc) != .SUCCESS) {
            return error.MemfdCreateFailed;
        }
        const fd: i32 = @intCast(fd_rc);
        errdefer _ = std.posix.system.close(fd);

        // Size the memfd to exact payload length.
        const trunc_rc = linux.syscall2(.ftruncate, @as(usize, @intCast(fd)), payload.len);
        if (linux.errno(trunc_rc) != .SUCCESS) {
            return error.MemfdTruncateFailed;
        }

        // Populate payload using pwrite loop (avoids leaving a writable mmap
        // that would cause F_SEAL_WRITE to return EBUSY).
        var offset: usize = 0;
        while (offset < payload.len) {
            const chunk = payload[offset..];
            const written = std.posix.system.pwrite(fd, chunk.ptr, chunk.len, @intCast(offset));
            if (written < 0) {
                if (std.posix.errno(written) == .INTR) continue;
                return error.MemfdWriteFailed;
            }
            if (written == 0) return error.MemfdWriteFailed;
            offset += @intCast(written);
        }

        // Apply read-only seals; fail-fast if sealing fails or is unsupported.
        const seal_rc = linux.syscall3(
            .fcntl,
            @as(usize, @intCast(fd)),
            F_ADD_SEALS,
            ALL_READONLY_SEALS,
        );
        if (linux.errno(seal_rc) != .SUCCESS) {
            return error.MemfdUnsealed;
        }

        return .{
            .fd = fd,
            .sealed = true,
        };
    }

    pub fn getSeals(fd: i32) ?usize {
        const rc = linux.syscall3(.fcntl, @as(usize, @intCast(fd)), F_GET_SEALS, 0);
        if (linux.errno(rc) != .SUCCESS) return null;
        return rc;
    }

    pub fn getMemfdSize(fd: i32) OolError!u64 {
        const rc = linux.syscall3(.lseek, @as(usize, @intCast(fd)), 0, SEEK_END);
        if (linux.errno(rc) != .SUCCESS) {
            return error.MemfdStatFailed;
        }
        return @intCast(rc);
    }

    const FD_POLL_TIMEOUT_MS: i32 = 500;
    const FD_POLL_MAX_RETRIES: u32 = 10;

    const PollResult = enum {
        ready,
        timeout,
        failed,
    };

    fn pollSocket(sock: i32, events: i16, timeout_ms: i32) PollResult {
        var pfd = [_]linux.pollfd{.{
            .fd = sock,
            .events = events,
            .revents = 0,
        }};
        while (true) {
            const prc = linux.poll(&pfd, 1, timeout_ms);
            const perr = linux.errno(prc);
            if (perr == .INTR) continue;
            if (perr != .SUCCESS) return .failed;
            if (prc == 0) return .timeout;
            if ((pfd[0].revents & (linux.POLL.ERR | linux.POLL.NVAL)) != 0) return .failed;
            if ((events & linux.POLL.OUT) != 0 and (pfd[0].revents & linux.POLL.HUP) != 0) return .failed;
            if ((pfd[0].revents & events) != 0) return .ready;
            if ((events & linux.POLL.IN) != 0 and (pfd[0].revents & linux.POLL.HUP) != 0) return .ready;
            return .failed;
        }
    }

    pub fn sendFd(sock: i32, fd: i32) OolError!void {
        return sendFdWithPoll(sock, fd, FD_POLL_TIMEOUT_MS, FD_POLL_MAX_RETRIES);
    }

    fn sendFdWithPoll(sock: i32, fd: i32, timeout_ms: i32, max_retries: u32) OolError!void {
        if (sock < 0) return error.FdChannelRequired;

        var sentinel: [1]u8 = .{'O'};
        var iov = [_]std.posix.iovec_const{.{
            .base = &sentinel,
            .len = sentinel.len,
        }};

        var ctrl_buf: [CMSG_SPACE_FD]u8 align(@alignOf(linux.cmsghdr)) = @splat(0);
        const cmsg: *linux.cmsghdr = @ptrCast(&ctrl_buf[0]);
        cmsg.* = .{
            .len = CMSG_LEN_FD,
            .level = linux.SOL.SOCKET,
            .type = linux.SCM.RIGHTS,
        };
        const fd_bytes = std.mem.asBytes(&fd);
        @memcpy(ctrl_buf[CMSG_HDR_ALIGNED .. CMSG_HDR_ALIGNED + @sizeOf(i32)], fd_bytes);

        const msg = linux.msghdr_const{
            .name = null,
            .namelen = 0,
            .iov = &iov,
            .iovlen = 1,
            .control = &ctrl_buf[0],
            .controllen = CMSG_SPACE_FD,
            .flags = 0,
        };

        var poll_retries: u32 = 0;
        while (true) {
            const rc = linux.sendmsg(sock, &msg, linux.MSG.NOSIGNAL);
            const err = linux.errno(rc);
            if (err == .INTR) continue;
            if (err == .AGAIN) {
                if (poll_retries >= max_retries) return error.FdSendFailed;
                poll_retries += 1;
                if (pollSocket(sock, linux.POLL.OUT, timeout_ms) == .failed) {
                    return error.FdSendFailed;
                }
                continue;
            }
            if (err != .SUCCESS) return error.FdSendFailed;
            return;
        }
    }

    pub const FdRecvError = error{
        FdChannelRequired,
        FdRecvFailed,
        /// `recvmsg` already dequeued a datagram from `fd_sock` (and any
        /// attached FDs have been closed), so callers must advance the ring
        /// read index to keep the ring and `fd_sock` synchronized.
        FdRecvMalformed,
    };

    pub fn recvFd(sock: i32) FdRecvError!i32 {
        return recvFdWithPoll(sock, FD_POLL_TIMEOUT_MS, FD_POLL_MAX_RETRIES);
    }

    fn closeAllControlFds(ctrl_buf: []const u8, controllen: usize) void {
        const limit = @min(controllen, ctrl_buf.len);
        var offset: usize = 0;
        while (offset + CMSG_HDR_ALIGNED <= limit) {
            const cmsg: *const linux.cmsghdr = @ptrCast(@alignCast(&ctrl_buf[offset]));
            const cmsg_len: usize = @intCast(cmsg.len);
            if (cmsg_len < CMSG_HDR_ALIGNED) break;
            const cmsg_end = @min(offset + cmsg_len, limit);
            if (cmsg.level == linux.SOL.SOCKET and cmsg.type == linux.SCM.RIGHTS) {
                const data_start = offset + CMSG_HDR_ALIGNED;
                if (cmsg_end > data_start) {
                    const cmsg_data_len = cmsg_end - data_start;
                    const num_fds = cmsg_data_len / @sizeOf(i32);
                    for (0..num_fds) |i| {
                        var fd: i32 = -1;
                        const fd_off = data_start + i * @sizeOf(i32);
                        @memcpy(std.mem.asBytes(&fd), ctrl_buf[fd_off .. fd_off + @sizeOf(i32)]);
                        if (fd >= 0) _ = std.posix.system.close(fd);
                    }
                }
            }
            const step = cmsgAlign(cmsg_len);
            if (step == 0 or step > limit - offset) break;
            offset += step;
        }
    }

    fn recvFdWithPoll(sock: i32, timeout_ms: i32, max_retries: u32) FdRecvError!i32 {
        if (sock < 0) return error.FdChannelRequired;

        var sentinel: [1]u8 = .{0};
        var iov = [_]std.posix.iovec{.{
            .base = &sentinel,
            .len = sentinel.len,
        }};

        var ctrl_buf: [CMSG_SPACE_FD]u8 align(@alignOf(linux.cmsghdr)) = @splat(0);
        var msg = linux.msghdr{
            .name = null,
            .namelen = 0,
            .iov = &iov,
            .iovlen = 1,
            .control = &ctrl_buf[0],
            .controllen = CMSG_SPACE_FD,
            .flags = 0,
        };

        var poll_retries: u32 = 0;
        while (true) {
            msg.controllen = CMSG_SPACE_FD;
            msg.flags = 0;
            const rc = linux.recvmsg(sock, &msg, linux.MSG.CMSG_CLOEXEC);
            const err = linux.errno(rc);
            if (err == .INTR) continue;
            if (err == .AGAIN) {
                if (poll_retries >= max_retries) return error.FdRecvFailed;
                poll_retries += 1;
                if (pollSocket(sock, linux.POLL.IN, timeout_ms) == .failed) {
                    return error.FdRecvFailed;
                }
                continue;
            }
            if (err != .SUCCESS) return error.FdRecvFailed;
            if (rc == 0) {
                closeAllControlFds(&ctrl_buf, @intCast(msg.controllen));
                return error.FdRecvMalformed;
            }
            break;
        }

        const controllen: usize = @intCast(msg.controllen);
        if ((msg.flags & linux.MSG.CTRUNC) != 0) {
            closeAllControlFds(&ctrl_buf, controllen);
            return error.FdRecvMalformed;
        }

        if (controllen < CMSG_LEN_FD) {
            closeAllControlFds(&ctrl_buf, controllen);
            return error.FdRecvMalformed;
        }

        const cmsg: *const linux.cmsghdr = @ptrCast(&ctrl_buf[0]);
        const cmsg_len: usize = @intCast(cmsg.len);
        if (cmsg.level != linux.SOL.SOCKET or
            cmsg.type != linux.SCM.RIGHTS or
            cmsg_len < CMSG_LEN_FD)
        {
            closeAllControlFds(&ctrl_buf, controllen);
            return error.FdRecvMalformed;
        }

        const cmsg_end = @min(cmsg_len, @min(controllen, ctrl_buf.len));
        const cmsg_data_len = cmsg_end - CMSG_HDR_ALIGNED;
        const num_fds = cmsg_data_len / @sizeOf(i32);
        if (num_fds != 1 or cmsg_data_len != @sizeOf(i32)) {
            closeAllControlFds(&ctrl_buf, controllen);
            return error.FdRecvMalformed;
        }

        var received_fd: i32 = -1;
        @memcpy(
            std.mem.asBytes(&received_fd),
            ctrl_buf[CMSG_HDR_ALIGNED .. CMSG_HDR_ALIGNED + @sizeOf(i32)],
        );
        if (received_fd < 0) return error.FdRecvMalformed;
        return received_fd;
    }

    pub fn mmapReadOnly(fd: i32, len: usize) OolError![]align(std.heap.page_size_min) u8 {
        const prot = std.posix.PROT{ .READ = true };
        const flags = std.posix.MAP{ .TYPE = .PRIVATE };
        return std.posix.mmap(null, len, prot, flags, fd, 0) catch return error.MmapFailed;
    }
} else struct {
    pub const ALL_READONLY_SEALS: usize = 0;

    pub fn getSeals(_: i32) ?usize {
        return null;
    }
};

// ============================================================================
// Ring Byte Helpers
// ============================================================================

fn writeRingAt(ring: RingView, base_idx: u64, offset: usize, bytes: []const u8) void {
    if (bytes.len == 0) return;
    const pos = @as(usize, @intCast((base_idx +% offset) & (ring.size - 1)));
    const first_len = @min(bytes.len, ring.size - pos);
    @memcpy(ring.data[pos .. pos + first_len], bytes[0..first_len]);
    if (first_len < bytes.len) {
        @memcpy(ring.data[0 .. bytes.len - first_len], bytes[first_len..]);
    }
}

fn readRingAt(ring: RingView, base_idx: u64, offset: usize, dst: []u8) void {
    if (dst.len == 0) return;
    const pos = @as(usize, @intCast((base_idx +% offset) & (ring.size - 1)));
    const first_len = @min(dst.len, ring.size - pos);
    @memcpy(dst[0..first_len], ring.data[pos .. pos + first_len]);
    if (first_len < dst.len) {
        @memcpy(dst[first_len..], ring.data[0 .. dst.len - first_len]);
    }
}

// ============================================================================
// Public OOL Spillover Send / Receive API
// ============================================================================

/// Send a framed payload over `ring`, automatically spilling payloads larger
/// than `threshold` (default: `ring.size / 2`) into a sealed `memfd` sent over
/// `fd_sock` via `SCM_RIGHTS`.
///
/// Inline payloads (`<= threshold`) touch only the shared-memory ring with zero
/// extra syscalls and do not require a valid `fd_sock`.
pub fn send(
    ring: RingView,
    fd_sock: i32,
    payload: []const u8,
    config: OolConfig,
) OolError!SendResult {
    if (!isPowerOfTwo(ring.size) or ring.size < @sizeOf(OolFrameHeader)) {
        return error.InvalidRingSize;
    }
    if (payload.len > config.max_payload_size) {
        return error.PayloadTooLarge;
    }

    const meta = ring.metadata;
    if (meta.poison_bit.load(.acquire)) {
        return error.RingPoisoned;
    }

    const threshold = effectiveThreshold(ring.size, config);

    // Fast path: inline in the ring buffer (zero extra syscalls).
    if (payload.len <= threshold) {
        const total_len = @sizeOf(OolFrameHeader) + payload.len;
        const write_idx = meta.write_index.load(.acquire);
        const read_idx = meta.read_index.load(.acquire);
        const used_u64 = write_idx -% read_idx;
        if (used_u64 > ring.size) {
            return error.CorruptRingIndices;
        }
        const used: usize = @intCast(used_u64);
        const avail = ring.size - used;
        if (total_len > avail) {
            return error.RingFull;
        }

        const header = OolFrameHeader{
            .magic = FRAME_MAGIC,
            .flags = FRAME_FLAG_INLINE,
            .payload_len = @intCast(payload.len),
        };
        writeRingAt(ring, write_idx, 0, std.mem.asBytes(&header));
        writeRingAt(ring, write_idx, @sizeOf(OolFrameHeader), payload);

        // Single atomic release makes both header and payload visible together.
        meta.write_index.store(write_idx +% total_len, .release);
        _ = meta.sequence.fetchAdd(1, .acq_rel);

        return .{
            .mode = .inline_ring,
            .bytes_sent = payload.len,
            .sealed = false,
        };
    }

    // Spillover path: anonymous sealed memfd (Linux) or unlinked shm_open (macOS) + SCM_RIGHTS.
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) {
        return error.UnsupportedPlatform;
    }
    if (fd_sock < 0) {
        return error.FdChannelRequired;
    }

    // Ensure the ring has space for the 16-byte OOL descriptor BEFORE creating
    // a memfd or sending an FD over the socket.
    const write_idx = meta.write_index.load(.acquire);
    const read_idx = meta.read_index.load(.acquire);
    const used_u64 = write_idx -% read_idx;
    if (used_u64 > ring.size) {
        return error.CorruptRingIndices;
    }
    const used: usize = @intCast(used_u64);
    const avail = ring.size - used;
    if (@sizeOf(OolFrameHeader) > avail) {
        return error.RingFull;
    }

    const created = if (comptime builtin.os.tag == .linux)
        try linux_ool.createSealedMemfd(payload)
    else
        try darwin_ool.createShm(payload);
    // Always close the sender's local FD once queued into SCM_RIGHTS (or on error).
    defer _ = std.posix.system.close(created.fd);

    // Queue the FD on the ancillary socket BEFORE publishing the ring descriptor
    // so a polling receiver never races ahead of sendmsg.
    if (comptime builtin.os.tag == .linux) {
        try linux_ool.sendFd(fd_sock, created.fd);
    } else {
        try darwin_ool.sendFd(fd_sock, created.fd);
    }

    const header = OolFrameHeader{
        .magic = FRAME_MAGIC,
        .flags = FRAME_FLAG_OOL_MEMFD,
        .payload_len = @intCast(payload.len),
    };
    writeRingAt(ring, write_idx, 0, std.mem.asBytes(&header));
    meta.write_index.store(write_idx +% @sizeOf(OolFrameHeader), .release);
    _ = meta.sequence.fetchAdd(1, .acq_rel);

    return .{
        .mode = .ool_memfd,
        .bytes_sent = payload.len,
        .sealed = created.sealed,
    };
}

/// Receive the next framed message from `ring`.
///
/// Returns `null` if no complete message is currently available.
/// For inline messages, allocates a buffer from `allocator` (zero allocations
/// for 0-byte payloads). For OOL messages, receives the `memfd` from `fd_sock`,
/// verifies its backing size matches the descriptor, and maps it read-only
/// (`PROT_READ, MAP_PRIVATE`).
///
/// Caller must call `msg.release()` on any non-null return value.
pub fn recv(
    ring: RingView,
    fd_sock: i32,
    allocator: std.mem.Allocator,
    config: OolConfig,
) OolError!?OolMessage {
    if (!isPowerOfTwo(ring.size) or ring.size < @sizeOf(OolFrameHeader)) {
        return error.InvalidRingSize;
    }

    const meta = ring.metadata;
    if (meta.poison_bit.load(.acquire)) {
        return error.RingPoisoned;
    }

    const write_idx = meta.write_index.load(.acquire);
    const read_idx = meta.read_index.load(.acquire);
    const used_u64 = write_idx -% read_idx;
    if (used_u64 > ring.size) {
        return error.CorruptRingIndices;
    }
    const avail: usize = @intCast(used_u64);
    if (avail < @sizeOf(OolFrameHeader)) {
        return null;
    }

    // Peek header without advancing read_index until fully validated.
    var header_bytes: [@sizeOf(OolFrameHeader)]u8 = undefined;
    readRingAt(ring, read_idx, 0, &header_bytes);
    const header: OolFrameHeader = std.mem.bytesToValue(OolFrameHeader, &header_bytes);

    if (header.magic != FRAME_MAGIC) {
        return error.InvalidFrameMagic;
    }

    if (header.flags == FRAME_FLAG_INLINE) {
        const max_inline = ring.size - @sizeOf(OolFrameHeader);
        if (header.payload_len > max_inline or header.payload_len > config.max_payload_size) {
            return error.PayloadTooLarge;
        }
        const payload_len: usize = @intCast(header.payload_len);
        const total_len = @sizeOf(OolFrameHeader) + payload_len;
        if (avail < total_len) {
            return null;
        }

        if (payload_len == 0) {
            meta.read_index.store(read_idx +% total_len, .release);
            return OolMessage{
                .data = &.{},
                .is_ool = false,
                .memfd = -1,
                .inline_alloc = null,
                .allocator = null,
                .mapped_region = null,
            };
        }

        const buf = allocator.alloc(u8, payload_len) catch return error.OutOfMemory;
        errdefer allocator.free(buf);

        readRingAt(ring, read_idx, @sizeOf(OolFrameHeader), buf);
        meta.read_index.store(read_idx +% total_len, .release);

        return OolMessage{
            .data = buf,
            .is_ool = false,
            .memfd = -1,
            .inline_alloc = buf,
            .allocator = allocator,
            .mapped_region = null,
        };
    }

    if (header.flags == FRAME_FLAG_OOL_MEMFD) {
        if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) {
            return error.UnsupportedPlatform;
        }
        if (header.payload_len == 0) {
            return error.InvalidPayloadLength;
        }
        if (header.payload_len > config.max_payload_size) {
            return error.PayloadTooLarge;
        }

        const payload_len: usize = @intCast(header.payload_len);
        const recv_res = if (comptime builtin.os.tag == .linux)
            linux_ool.recvFd(fd_sock)
        else
            darwin_ool.recvFd(fd_sock);
        const fd = recv_res catch |err| switch (err) {
            error.FdRecvMalformed => {
                // recvmsg already popped the malformed datagram from fd_sock
                // (and closed any attached FDs); advance read_index past the
                // 16-byte OolFrameHeader so subsequent messages stay in sync.
                meta.read_index.store(read_idx +% @sizeOf(OolFrameHeader), .release);
                return error.FdRecvFailed;
            },
            error.FdChannelRequired => return error.FdChannelRequired,
            error.FdRecvFailed => return error.FdRecvFailed,
            else => return error.FdRecvFailed,
        };
        // Once recvFd has popped the FD datagram from fd_sock, advance read_index
        // past the 16-byte OolFrameHeader before any subsequent validation error
        // so the ring and fd_sock never desync on the next recv().
        meta.read_index.store(read_idx +% @sizeOf(OolFrameHeader), .release);
        errdefer _ = std.posix.system.close(fd);

        if (comptime builtin.os.tag == .linux) {
            // Require F_SEAL_SHRINK | F_SEAL_WRITE before mmap to prevent SIGBUS DoS / TOCTOU.
            const seals = linux_ool.getSeals(fd) orelse return error.MemfdUnsealed;
            if ((seals & linux_ool.REQUIRED_RECV_SEALS) != linux_ool.REQUIRED_RECV_SEALS) {
                return error.MemfdUnsealed;
            }
        }

        // Verify the backing memfd/shm size matches the descriptor exactly.
        const actual_size = if (comptime builtin.os.tag == .linux)
            try linux_ool.getMemfdSize(fd)
        else
            try darwin_ool.getShmSize(fd);
        if (actual_size != header.payload_len) {
            return error.SizeMismatch;
        }

        const mapped = if (comptime builtin.os.tag == .linux)
            try linux_ool.mmapReadOnly(fd, payload_len)
        else
            try darwin_ool.mmapReadOnly(fd, payload_len);
        errdefer std.posix.munmap(mapped);

        return OolMessage{
            .data = mapped[0..payload_len],
            .is_ool = true,
            .memfd = fd,
            .inline_alloc = null,
            .allocator = null,
            .mapped_region = mapped,
        };
    }

    return error.InvalidFrameFlags;
}

/// Convenience wrapper for `sandbox.HardenedRingBuffer` send.
pub fn sendHardened(
    ring: *sandbox.HardenedRingBuffer,
    fd_sock: i32,
    payload: []const u8,
    config: OolConfig,
) OolError!SendResult {
    return send(RingView.fromHardened(ring), fd_sock, payload, config);
}

/// Convenience wrapper for `sandbox.HardenedRingBuffer` receive.
pub fn recvHardened(
    ring: *sandbox.HardenedRingBuffer,
    fd_sock: i32,
    allocator: std.mem.Allocator,
    config: OolConfig,
) OolError!?OolMessage {
    return recv(RingView.fromHardened(ring), fd_sock, allocator, config);
}

/// Inspect Linux seals applied to a `memfd` (returns `null` on non-Linux or error).
pub fn getMemfdSeals(fd: i32) ?usize {
    return linux_ool.getSeals(fd);
}

// ============================================================================
// Unit Tests
// ============================================================================

const test_helpers = if (builtin.os.tag == .linux) struct {
    const linux = std.os.linux;

    fn createUnixDgramPair() ![2]i32 {
        var sv: [2]i32 = .{ -1, -1 };
        const rc = linux.socketpair(
            linux.AF.UNIX,
            linux.SOCK.DGRAM | linux.SOCK.CLOEXEC,
            0,
            &sv,
        );
        if (linux.errno(rc) != .SUCCESS) return error.SocketpairFailed;
        return sv;
    }

    fn createNonBlockingUnixDgramPair() ![2]i32 {
        var sv: [2]i32 = .{ -1, -1 };
        const rc = linux.socketpair(
            linux.AF.UNIX,
            linux.SOCK.DGRAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK,
            0,
            &sv,
        );
        if (linux.errno(rc) != .SUCCESS) return error.SocketpairFailed;
        return sv;
    }

    /// Count currently open file descriptors by probing `/proc/self/fd`.
    /// Uses raw openat + getdents64 so no external Zig Io context is needed.
    fn countOpenFds() !usize {
        const path: [*:0]const u8 = "/proc/self/fd";
        const AT_FDCWD: usize = @bitCast(@as(isize, -100));
        const O_RDONLY: usize = 0;
        const O_DIRECTORY: usize = 0o200000;
        const O_CLOEXEC: usize = 0o2000000;
        const dir_rc = linux.syscall4(.openat, AT_FDCWD, @intFromPtr(path), O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
        if (linux.errno(dir_rc) != .SUCCESS) return error.ProcFdOpenFailed;
        const dir_fd: i32 = @intCast(dir_rc);
        defer _ = std.posix.system.close(dir_fd);

        var count: usize = 0;
        var buf: [4096]u8 align(8) = undefined;
        while (true) {
            const nread = linux.syscall3(.getdents64, @as(usize, @intCast(dir_fd)), @intFromPtr(&buf), buf.len);
            if (linux.errno(nread) != .SUCCESS) return error.GetdentsFailed;
            if (nread == 0) break;

            var pos: usize = 0;
            while (pos < nread) {
                const reclen = std.mem.readInt(u16, buf[pos + 16 ..][0..2], .little);
                const name_ptr: [*:0]const u8 = @ptrCast(&buf[pos + 19]);
                const name = std.mem.span(name_ptr);
                if (!std.mem.eql(u8, name, ".") and !std.mem.eql(u8, name, "..")) {
                    count += 1;
                }
                pos += reclen;
            }
        }
        // Subtract 1 for dir_fd itself (which will be closed on defer).
        return if (count > 0) count - 1 else 0;
    }

    fn fillPattern(buf: []u8, seed: u8) void {
        for (buf, 0..) |*b, i| {
            b.* = @truncate((i *% 131) ^ (i >> 8) ^ seed);
        }
    }
} else struct {};

test "OOL spillover: small inline round-trip creates zero memfds" {
    var ring = try sandbox.HardenedRingBuffer.create(4096, .{ .value = 0, .tier = 0 }, .trusted);
    defer ring.destroy();

    const fds_before = if (comptime builtin.os.tag == .linux) try test_helpers.countOpenFds() else 0;

    const payload = "hello from inline Hajr IPC!";
    // Pass fd_sock = -1 to prove inline path never touches the FD socket.
    const res = try sendHardened(&ring, -1, payload, .{});
    try std.testing.expectEqual(DeliveryMode.inline_ring, res.mode);
    try std.testing.expectEqual(payload.len, res.bytes_sent);
    try std.testing.expect(!res.sealed);

    var msg = (try recvHardened(&ring, -1, std.testing.allocator, .{})) orelse return error.TestExpectedMessage;
    defer msg.release();

    try std.testing.expect(!msg.is_ool);
    try std.testing.expectEqual(@as(i32, -1), msg.memfd);
    try std.testing.expectEqualSlices(u8, payload, msg.data);

    // Next receive on empty ring returns null.
    try std.testing.expect((try recvHardened(&ring, -1, std.testing.allocator, .{})) == null);

    if (comptime builtin.os.tag == .linux) {
        const fds_after = try test_helpers.countOpenFds();
        try std.testing.expectEqual(fds_before, fds_after);
    }
}

test "OOL spillover: oversized 2 MiB payload memfd + SCM_RIGHTS round-trip" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;

    var ring = try sandbox.HardenedRingBuffer.create(4096, .{ .value = 0, .tier = 0 }, .trusted);
    defer ring.destroy();

    const sv = try test_helpers.createUnixDgramPair();
    defer _ = std.posix.system.close(sv[0]);
    defer _ = std.posix.system.close(sv[1]);

    const fds_before = try test_helpers.countOpenFds();

    // 2 MiB payload (well above 4096 / 2 = 2048 B threshold).
    const payload_len: usize = 2 * 1024 * 1024;
    const payload = try std.testing.allocator.alloc(u8, payload_len);
    defer std.testing.allocator.free(payload);
    test_helpers.fillPattern(payload, 0x5A);

    const res = try sendHardened(&ring, sv[0], payload, .{});
    try std.testing.expectEqual(DeliveryMode.ool_memfd, res.mode);
    try std.testing.expectEqual(payload_len, res.bytes_sent);

    // Only the 16-byte descriptor should occupy the ring.
    const used = ring.metadata.write_index.load(.acquire) -% ring.metadata.read_index.load(.acquire);
    try std.testing.expectEqual(@as(u64, @sizeOf(OolFrameHeader)), used);

    {
        var msg = (try recvHardened(&ring, sv[1], std.testing.allocator, .{})) orelse return error.TestExpectedMessage;
        defer msg.release();

        try std.testing.expect(msg.is_ool);
        try std.testing.expect(msg.memfd >= 0);
        try std.testing.expectEqual(payload_len, msg.data.len);
        try std.testing.expectEqualSlices(u8, payload, msg.data);

        // Verify seals were applied.
        try std.testing.expect(res.sealed);
        const seals = getMemfdSeals(msg.memfd) orelse return error.TestExpectedSeals;
        try std.testing.expect((seals & linux_ool.ALL_READONLY_SEALS) == linux_ool.ALL_READONLY_SEALS);

        // Idempotent release check.
        msg.release();
        try std.testing.expectEqual(@as(i32, -1), msg.memfd);
        try std.testing.expectEqual(@as(usize, 0), msg.data.len);
    }

    // Verify zero leaked FDs after release.
    const fds_after = try test_helpers.countOpenFds();
    try std.testing.expectEqual(fds_before, fds_after);
}

test "OOL spillover: exact threshold boundary (<= inline, > OOL)" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;

    var ring = try sandbox.HardenedRingBuffer.create(4096, .{ .value = 0, .tier = 0 }, .trusted);
    defer ring.destroy();

    const sv = try test_helpers.createUnixDgramPair();
    defer _ = std.posix.system.close(sv[0]);
    defer _ = std.posix.system.close(sv[1]);

    const threshold = defaultThreshold(ring.size);
    try std.testing.expectEqual(@as(usize, 2048), threshold);

    // 1. Exactly at threshold -> inline.
    const at_thresh = try std.testing.allocator.alloc(u8, threshold);
    defer std.testing.allocator.free(at_thresh);
    test_helpers.fillPattern(at_thresh, 0x11);

    const res_inline = try sendHardened(&ring, sv[0], at_thresh, .{});
    try std.testing.expectEqual(DeliveryMode.inline_ring, res_inline.mode);

    var msg_inline = (try recvHardened(&ring, sv[1], std.testing.allocator, .{})) orelse return error.TestExpectedMessage;
    defer msg_inline.release();
    try std.testing.expect(!msg_inline.is_ool);
    try std.testing.expectEqualSlices(u8, at_thresh, msg_inline.data);

    // 2. One byte above threshold -> OOL memfd.
    const above_thresh = try std.testing.allocator.alloc(u8, threshold + 1);
    defer std.testing.allocator.free(above_thresh);
    test_helpers.fillPattern(above_thresh, 0x22);

    const res_ool = try sendHardened(&ring, sv[0], above_thresh, .{});
    try std.testing.expectEqual(DeliveryMode.ool_memfd, res_ool.mode);

    var msg_ool = (try recvHardened(&ring, sv[1], std.testing.allocator, .{})) orelse return error.TestExpectedMessage;
    defer msg_ool.release();
    try std.testing.expect(msg_ool.is_ool);
    try std.testing.expectEqualSlices(u8, above_thresh, msg_ool.data);
}

test "OOL spillover: 0-byte payload inline round-trip" {
    var ring = try sandbox.HardenedRingBuffer.create(4096, .{ .value = 0, .tier = 0 }, .trusted);
    defer ring.destroy();

    const res = try sendHardened(&ring, -1, &.{}, .{});
    try std.testing.expectEqual(DeliveryMode.inline_ring, res.mode);
    try std.testing.expectEqual(@as(usize, 0), res.bytes_sent);

    var msg = (try recvHardened(&ring, -1, std.testing.allocator, .{})) orelse return error.TestExpectedMessage;
    defer msg.release();
    try std.testing.expect(!msg.is_ool);
    try std.testing.expectEqual(@as(i32, -1), msg.memfd);
    try std.testing.expectEqual(@as(usize, 0), msg.data.len);
}

test "OOL spillover: corrupt and oversized length rejection" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;

    const sv = try test_helpers.createUnixDgramPair();
    defer _ = std.posix.system.close(sv[0]);
    defer _ = std.posix.system.close(sv[1]);

    const fds_before = try test_helpers.countOpenFds();

    // Case 1: Send rejects payload > max_payload_size.
    {
        var ring = try sandbox.HardenedRingBuffer.create(4096, .{ .value = 0, .tier = 0 }, .trusted);
        defer ring.destroy();
        var small_buf: [64]u8 = @splat(0xAB);
        try std.testing.expectError(
            error.PayloadTooLarge,
            sendHardened(&ring, sv[0], &small_buf, .{ .max_payload_size = 32 }),
        );
    }

    // Case 2: Corrupt magic is rejected without consuming or crashing.
    {
        var ring = try sandbox.HardenedRingBuffer.create(4096, .{ .value = 0, .tier = 0 }, .trusted);
        defer ring.destroy();
        const bad_hdr = OolFrameHeader{ .magic = 0xDEADBEEF, .flags = FRAME_FLAG_INLINE, .payload_len = 4 };
        try ring.write(std.mem.asBytes(&bad_hdr));
        try std.testing.expectError(
            error.InvalidFrameMagic,
            recvHardened(&ring, sv[1], std.testing.allocator, .{}),
        );
    }

    // Case 3: Unknown flags rejected.
    {
        var ring = try sandbox.HardenedRingBuffer.create(4096, .{ .value = 0, .tier = 0 }, .trusted);
        defer ring.destroy();
        const bad_hdr = OolFrameHeader{ .magic = FRAME_MAGIC, .flags = 99, .payload_len = 4 };
        try ring.write(std.mem.asBytes(&bad_hdr));
        try std.testing.expectError(
            error.InvalidFrameFlags,
            recvHardened(&ring, sv[1], std.testing.allocator, .{}),
        );
    }

    // Case 4: Inline payload_len exceeding ring capacity rejected.
    {
        var ring = try sandbox.HardenedRingBuffer.create(4096, .{ .value = 0, .tier = 0 }, .trusted);
        defer ring.destroy();
        const bad_hdr = OolFrameHeader{ .magic = FRAME_MAGIC, .flags = FRAME_FLAG_INLINE, .payload_len = 4096 };
        try ring.write(std.mem.asBytes(&bad_hdr));
        try std.testing.expectError(
            error.PayloadTooLarge,
            recvHardened(&ring, sv[1], std.testing.allocator, .{}),
        );
    }

    // Case 5: OOL payload_len == 0 rejected.
    {
        var ring = try sandbox.HardenedRingBuffer.create(4096, .{ .value = 0, .tier = 0 }, .trusted);
        defer ring.destroy();
        const bad_hdr = OolFrameHeader{ .magic = FRAME_MAGIC, .flags = FRAME_FLAG_OOL_MEMFD, .payload_len = 0 };
        try ring.write(std.mem.asBytes(&bad_hdr));
        try std.testing.expectError(
            error.InvalidPayloadLength,
            recvHardened(&ring, sv[1], std.testing.allocator, .{}),
        );
    }

    // Case 6: OOL payload_len > max_payload_size rejected before touching fd_sock.
    {
        var ring = try sandbox.HardenedRingBuffer.create(4096, .{ .value = 0, .tier = 0 }, .trusted);
        defer ring.destroy();
        const bad_hdr = OolFrameHeader{
            .magic = FRAME_MAGIC,
            .flags = FRAME_FLAG_OOL_MEMFD,
            .payload_len = DEFAULT_MAX_PAYLOAD_SIZE + 1,
        };
        try ring.write(std.mem.asBytes(&bad_hdr));
        try std.testing.expectError(
            error.PayloadTooLarge,
            recvHardened(&ring, sv[1], std.testing.allocator, .{}),
        );
    }

    // Case 7: Forged OOL descriptor whose payload_len does not match actual memfd size
    // must be rejected AND must close the received FD without leaking.
    {
        var ring = try sandbox.HardenedRingBuffer.create(4096, .{ .value = 0, .tier = 0 }, .trusted);
        defer ring.destroy();

        const created = try linux_ool.createSealedMemfd("actual-16-bytes!");
        defer _ = std.posix.system.close(created.fd);
        try linux_ool.sendFd(sv[0], created.fd);

        const forged_hdr = OolFrameHeader{
            .magic = FRAME_MAGIC,
            .flags = FRAME_FLAG_OOL_MEMFD,
            .payload_len = 4096, // lies about size (actual is 16)
        };
        try ring.write(std.mem.asBytes(&forged_hdr));
        try std.testing.expectError(
            error.SizeMismatch,
            recvHardened(&ring, sv[1], std.testing.allocator, .{}),
        );
    }

    const fds_after = try test_helpers.countOpenFds();
    try std.testing.expectEqual(fds_before, fds_after);
}

test "OOL spillover: burst round-trips and ring wrap-around leak zero FDs" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;

    var ring = try sandbox.HardenedRingBuffer.create(4096, .{ .value = 0, .tier = 0 }, .trusted);
    defer ring.destroy();

    const sv = try test_helpers.createUnixDgramPair();
    defer _ = std.posix.system.close(sv[0]);
    defer _ = std.posix.system.close(sv[1]);

    const fds_before = try test_helpers.countOpenFds();

    // Alternating inline (1500 B, forces wrap-around) and OOL (1.5 MiB) messages.
    const large_len: usize = 1536 * 1024;
    const large_buf = try std.testing.allocator.alloc(u8, large_len);
    defer std.testing.allocator.free(large_buf);

    var small_buf: [1500]u8 = undefined;

    for (0..12) |i| {
        const seed: u8 = @truncate(i + 1);
        test_helpers.fillPattern(&small_buf, seed);
        const r1 = try sendHardened(&ring, sv[0], &small_buf, .{});
        try std.testing.expectEqual(DeliveryMode.inline_ring, r1.mode);

        var m1 = (try recvHardened(&ring, sv[1], std.testing.allocator, .{})) orelse return error.TestExpectedMessage;
        defer m1.release();
        try std.testing.expect(!m1.is_ool);
        try std.testing.expectEqualSlices(u8, &small_buf, m1.data);

        test_helpers.fillPattern(large_buf, seed ^ 0xFF);
        const r2 = try sendHardened(&ring, sv[0], large_buf, .{});
        try std.testing.expectEqual(DeliveryMode.ool_memfd, r2.mode);

        var m2 = (try recvHardened(&ring, sv[1], std.testing.allocator, .{})) orelse return error.TestExpectedMessage;
        defer m2.release();
        try std.testing.expect(m2.is_ool);
        try std.testing.expectEqual(large_len, m2.data.len);
        // Spot-check start, middle, and end + full slice equality.
        try std.testing.expectEqualSlices(u8, large_buf, m2.data);
    }

    const fds_after = try test_helpers.countOpenFds();
    try std.testing.expectEqual(fds_before, fds_after);
}

test "OOL spillover: non-blocking SOCK_DGRAM sendFd/recvFd and EAGAIN poll retry" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;

    const sv = try test_helpers.createNonBlockingUnixDgramPair();
    defer _ = std.posix.system.close(sv[0]);
    defer _ = std.posix.system.close(sv[1]);

    const fds_before = try test_helpers.countOpenFds();

    // 1. Full OOL round-trip over SOCK_NONBLOCK socketpair.
    {
        var ring = try sandbox.HardenedRingBuffer.create(4096, .{ .value = 0, .tier = 0 }, .trusted);
        defer ring.destroy();

        const payload_len: usize = 8192;
        const payload = try std.testing.allocator.alloc(u8, payload_len);
        defer std.testing.allocator.free(payload);
        test_helpers.fillPattern(payload, 0x3C);

        const res = try sendHardened(&ring, sv[0], payload, .{});
        try std.testing.expectEqual(DeliveryMode.ool_memfd, res.mode);

        var msg = (try recvHardened(&ring, sv[1], std.testing.allocator, .{})) orelse return error.TestExpectedMessage;
        defer msg.release();
        try std.testing.expect(msg.is_ool);
        try std.testing.expectEqualSlices(u8, payload, msg.data);
    }

    // 2. Delayed sender forces recvFd to hit EAGAIN on SOCK_NONBLOCK and wake via poll(POLLIN).
    {
        const created = try linux_ool.createSealedMemfd("delayed-nonblock-fd");
        defer _ = std.posix.system.close(created.fd);

        const DelayedSender = struct {
            fn run(sock: i32, fd: i32) void {
                var ts = std.os.linux.timespec{ .sec = 0, .nsec = 30 * 1000 * 1000 };
                _ = std.os.linux.nanosleep(&ts, null);
                linux_ool.sendFd(sock, fd) catch {};
            }
        };

        const thread = try std.Thread.spawn(.{}, DelayedSender.run, .{ sv[0], created.fd });
        defer thread.join();

        const received_fd = try linux_ool.recvFd(sv[1]);
        defer _ = std.posix.system.close(received_fd);
        try std.testing.expect(received_fd >= 0);
        try std.testing.expectEqual(@as(u64, "delayed-nonblock-fd".len), try linux_ool.getMemfdSize(received_fd));
    }

    // 3. Empty SOCK_NONBLOCK socket hits EAGAIN and fails cleanly after bounded poll retries.
    try std.testing.expectError(error.FdRecvFailed, linux_ool.recvFdWithPoll(sv[1], 10, 2));

    const fds_after = try test_helpers.countOpenFds();
    try std.testing.expectEqual(fds_before, fds_after);
}

test "OOL spillover: unsealed memfd rejected without ring/fd_sock desync or FD leak" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;

    const linux = std.os.linux;
    var ring = try sandbox.HardenedRingBuffer.create(4096, .{ .value = 0, .tier = 0 }, .trusted);
    defer ring.destroy();

    const sv = try test_helpers.createUnixDgramPair();
    defer _ = std.posix.system.close(sv[0]);
    defer _ = std.posix.system.close(sv[1]);

    const fds_before = try test_helpers.countOpenFds();

    // 1. Send an unsealed memfd (no F_SEAL_SHRINK / F_SEAL_WRITE) + matching ring header.
    const unsealed_payload = "unsealed-memfd-data";
    const name: [*:0]const u8 = "hajr-unsealed";
    const fd_rc = linux.syscall2(.memfd_create, @intFromPtr(name), linux.MFD.CLOEXEC | linux.MFD.ALLOW_SEALING);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(fd_rc));
    const unsealed_fd: i32 = @intCast(fd_rc);
    defer _ = std.posix.system.close(unsealed_fd);

    const trunc_rc = linux.syscall2(.ftruncate, @as(usize, @intCast(unsealed_fd)), unsealed_payload.len);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(trunc_rc));
    _ = std.posix.system.pwrite(unsealed_fd, unsealed_payload.ptr, unsealed_payload.len, 0);

    try linux_ool.sendFd(sv[0], unsealed_fd);
    const bad_hdr = OolFrameHeader{
        .magic = FRAME_MAGIC,
        .flags = FRAME_FLAG_OOL_MEMFD,
        .payload_len = unsealed_payload.len,
    };
    try ring.write(std.mem.asBytes(&bad_hdr));

    // 2. Queue a legitimate OOL message immediately behind it.
    const good_len: usize = 4096;
    const good_payload = try std.testing.allocator.alloc(u8, good_len);
    defer std.testing.allocator.free(good_payload);
    test_helpers.fillPattern(good_payload, 0x7E);
    const send_res = try sendHardened(&ring, sv[0], good_payload, .{});
    try std.testing.expectEqual(DeliveryMode.ool_memfd, send_res.mode);

    // First recv must reject the unsealed memfd AND consume its 16-byte header.
    try std.testing.expectError(
        error.MemfdUnsealed,
        recvHardened(&ring, sv[1], std.testing.allocator, .{}),
    );

    // Second recv must cleanly receive the follow-up OOL message with zero desync.
    {
        var good_msg = (try recvHardened(&ring, sv[1], std.testing.allocator, .{})) orelse return error.TestExpectedMessage;
        defer good_msg.release();
        try std.testing.expect(good_msg.is_ool);
        try std.testing.expectEqualSlices(u8, good_payload, good_msg.data);
    }

    // Close our local test unsealed_fd before checking for leaked FDs.
    // Note: defer above would close it later, so check fds_before + 1 here.
    const fds_after = try test_helpers.countOpenFds();
    try std.testing.expectEqual(fds_before + 1, fds_after);
}

test "OOL spillover: corrupted ring indices (used > ring.size) rejected without panic" {
    var ring = try sandbox.HardenedRingBuffer.create(4096, .{ .value = 0, .tier = 0 }, .trusted);
    defer ring.destroy();

    // Corrupt indices so write_index -% read_index > ring.size (would underflow ring.size - used).
    ring.metadata.read_index.store(100, .release);
    ring.metadata.write_index.store(100 + 4096 + 16, .release);

    // Inline send path must reject with CorruptRingIndices.
    try std.testing.expectError(
        error.CorruptRingIndices,
        sendHardened(&ring, -1, "hello", .{}),
    );

    // Recv path must reject with CorruptRingIndices.
    try std.testing.expectError(
        error.CorruptRingIndices,
        recvHardened(&ring, -1, std.testing.allocator, .{}),
    );

    // OOL send path must also reject with CorruptRingIndices on Linux.
    if (comptime builtin.os.tag == .linux) {
        const sv = try test_helpers.createUnixDgramPair();
        defer _ = std.posix.system.close(sv[0]);
        defer _ = std.posix.system.close(sv[1]);

        var big: [3000]u8 = @splat(0x42);
        try std.testing.expectError(
            error.CorruptRingIndices,
            sendHardened(&ring, sv[0], &big, .{}),
        );
    }

    // Also test wrapped-around underflow case (read_index > write_index by small amount).
    ring.metadata.read_index.store(500, .release);
    ring.metadata.write_index.store(499, .release);
    try std.testing.expectError(
        error.CorruptRingIndices,
        sendHardened(&ring, -1, "wrap", .{}),
    );
    try std.testing.expectError(
        error.CorruptRingIndices,
        recvHardened(&ring, -1, std.testing.allocator, .{}),
    );
}

test "OOL spillover: multi-FD SCM_RIGHTS datagram rejected with zero FD leaks" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;

    const linux = std.os.linux;
    const sv = try test_helpers.createUnixDgramPair();
    defer _ = std.posix.system.close(sv[0]);
    defer _ = std.posix.system.close(sv[1]);

    const fd1 = (try linux_ool.createSealedMemfd("multi-fd-1")).fd;
    defer _ = std.posix.system.close(fd1);
    const fd2 = (try linux_ool.createSealedMemfd("multi-fd-2")).fd;
    defer _ = std.posix.system.close(fd2);

    const fds_before = try test_helpers.countOpenFds();

    // Craft an SCM_RIGHTS message carrying 2 FDs (fits inside 24-byte CMSG_SPACE_FD on 64-bit
    // without triggering MSG_CTRUNC!).
    const cmsg_hdr_len = linux_ool.CMSG_HDR_ALIGNED;
    const two_fd_cmsg_len = cmsg_hdr_len + 2 * @sizeOf(i32);
    const two_fd_cmsg_space = linux_ool.cmsgAlign(two_fd_cmsg_len);

    var sentinel: [1]u8 = .{'X'};
    var iov = [_]std.posix.iovec_const{.{
        .base = &sentinel,
        .len = sentinel.len,
    }};
    var ctrl_buf: [64]u8 align(@alignOf(linux.cmsghdr)) = @splat(0);
    const cmsg: *linux.cmsghdr = @ptrCast(&ctrl_buf[0]);
    cmsg.* = .{
        .len = two_fd_cmsg_len,
        .level = linux.SOL.SOCKET,
        .type = linux.SCM.RIGHTS,
    };
    const fds_pair = [2]i32{ fd1, fd2 };
    @memcpy(ctrl_buf[cmsg_hdr_len .. cmsg_hdr_len + 2 * @sizeOf(i32)], std.mem.asBytes(&fds_pair));

    const msg = linux.msghdr_const{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = &ctrl_buf[0],
        .controllen = two_fd_cmsg_space,
        .flags = 0,
    };
    const send_rc = linux.sendmsg(sv[0], &msg, linux.MSG.NOSIGNAL);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(send_rc));

    // recvFd must reject the 2-FD datagram as post-dequeue malformed and close BOTH received FDs.
    try std.testing.expectError(error.FdRecvMalformed, linux_ool.recvFd(sv[1]));

    const fds_after = try test_helpers.countOpenFds();
    try std.testing.expectEqual(fds_before, fds_after);
}

test "OOL spillover: malformed/multi-FD datagram rejected without ring/fd_sock desync" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;

    const linux = std.os.linux;
    var ring = try sandbox.HardenedRingBuffer.create(4096, .{ .value = 0, .tier = 0 }, .trusted);
    defer ring.destroy();

    const sv = try test_helpers.createUnixDgramPair();
    defer _ = std.posix.system.close(sv[0]);
    defer _ = std.posix.system.close(sv[1]);

    const fds_before = try test_helpers.countOpenFds();

    // 1. Queue a malformed 2-FD SCM_RIGHTS datagram + matching OOL header in the ring.
    {
        const fd1 = (try linux_ool.createSealedMemfd("bad-multi-1")).fd;
        defer _ = std.posix.system.close(fd1);
        const fd2 = (try linux_ool.createSealedMemfd("bad-multi-2")).fd;
        defer _ = std.posix.system.close(fd2);

        const cmsg_hdr_len = linux_ool.CMSG_HDR_ALIGNED;
        const two_fd_cmsg_len = cmsg_hdr_len + 2 * @sizeOf(i32);
        const two_fd_cmsg_space = linux_ool.cmsgAlign(two_fd_cmsg_len);

        var sentinel: [1]u8 = .{'X'};
        var iov = [_]std.posix.iovec_const{.{
            .base = &sentinel,
            .len = sentinel.len,
        }};
        var ctrl_buf: [64]u8 align(@alignOf(linux.cmsghdr)) = @splat(0);
        const cmsg: *linux.cmsghdr = @ptrCast(&ctrl_buf[0]);
        cmsg.* = .{
            .len = two_fd_cmsg_len,
            .level = linux.SOL.SOCKET,
            .type = linux.SCM.RIGHTS,
        };
        const fds_pair = [2]i32{ fd1, fd2 };
        @memcpy(ctrl_buf[cmsg_hdr_len .. cmsg_hdr_len + 2 * @sizeOf(i32)], std.mem.asBytes(&fds_pair));

        const bad_msg = linux.msghdr_const{
            .name = null,
            .namelen = 0,
            .iov = &iov,
            .iovlen = 1,
            .control = &ctrl_buf[0],
            .controllen = two_fd_cmsg_space,
            .flags = 0,
        };
        const send_rc = linux.sendmsg(sv[0], &bad_msg, linux.MSG.NOSIGNAL);
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(send_rc));

        const bad_hdr = OolFrameHeader{
            .magic = FRAME_MAGIC,
            .flags = FRAME_FLAG_OOL_MEMFD,
            .payload_len = 4096,
        };
        try ring.write(std.mem.asBytes(&bad_hdr));
    }

    // 2. Queue a legitimate OOL message immediately behind the malformed one.
    const good_len: usize = 4096;
    const good_payload = try std.testing.allocator.alloc(u8, good_len);
    defer std.testing.allocator.free(good_payload);
    test_helpers.fillPattern(good_payload, 0xA5);

    const send_res = try sendHardened(&ring, sv[0], good_payload, .{});
    try std.testing.expectEqual(DeliveryMode.ool_memfd, send_res.mode);

    // First recv must reject the malformed multi-FD datagram with FdRecvFailed
    // AND advance meta.read_index past its 16-byte header.
    try std.testing.expectError(
        error.FdRecvFailed,
        recvHardened(&ring, sv[1], std.testing.allocator, .{}),
    );

    // Second recv must pair cleanly with the legitimate follow-up OOL message.
    {
        var good_msg = (try recvHardened(&ring, sv[1], std.testing.allocator, .{})) orelse return error.TestExpectedMessage;
        defer good_msg.release();
        try std.testing.expect(good_msg.is_ool);
        try std.testing.expectEqualSlices(u8, good_payload, good_msg.data);
    }

    // Ring must now be empty and zero FDs leaked.
    try std.testing.expect((try recvHardened(&ring, sv[1], std.testing.allocator, .{})) == null);
    const fds_after = try test_helpers.countOpenFds();
    try std.testing.expectEqual(fds_before, fds_after);
}
