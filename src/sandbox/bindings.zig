const std = @import("std");
const hw = @import("../hw/mod.zig");
const sandbox = @import("../core/sandbox.zig");
const process = @import("../core/process.zig");
const lockdown = @import("lockdown.zig");
const trace = @import("../trace/trace.zig");
const ool = @import("../ipc/ool.zig");
const builtin = @import("builtin");

comptime {
    _ = lockdown;
}

const win32 = if (builtin.os.tag == .windows) struct {
    pub const INVALID_HANDLE_VALUE: ?*anyopaque = @ptrFromInt(std.math.maxInt(usize));
    pub const PAGE_READWRITE: u32 = 0x00000004;
    pub const FILE_MAP_WRITE: u32 = 0x0002;
    pub const FILE_MAP_READ: u32 = 0x0004;

    pub extern "kernel32" fn GetCurrentProcessId() callconv(.winapi) u32;

    pub extern "kernel32" fn CreateFileMappingW(
        hFile: ?*anyopaque,
        lpFileMappingAttributes: ?*anyopaque,
        flProtect: u32,
        dwMaximumSizeHigh: u32,
        dwMaximumSizeLow: u32,
        lpName: ?[*:0]const u16,
    ) callconv(.winapi) ?*anyopaque;

    pub extern "kernel32" fn OpenFileMappingW(
        dwDesiredAccess: u32,
        bInheritHandle: i32,
        lpName: [*:0]const u16,
    ) callconv(.winapi) ?*anyopaque;

    pub extern "kernel32" fn MapViewOfFile(
        hFileMappingObject: ?*anyopaque,
        dwDesiredAccess: u32,
        dwFileOffsetHigh: u32,
        dwFileOffsetLow: u32,
        dwNumberOfBytesToMap: usize,
    ) callconv(.winapi) ?*anyopaque;

    pub extern "kernel32" fn UnmapViewOfFile(
        lpBaseAddress: ?*const anyopaque,
    ) callconv(.winapi) i32;

    pub extern "kernel32" fn CreateEventW(
        lpEventAttributes: ?*anyopaque,
        bManualReset: i32,
        bInitialState: i32,
        lpName: ?[*:0]const u16,
    ) callconv(.winapi) ?*anyopaque;

    pub extern "kernel32" fn SetEvent(
        hEvent: ?*anyopaque,
    ) callconv(.winapi) i32;

    pub extern "kernel32" fn ResetEvent(
        hEvent: ?*anyopaque,
    ) callconv(.winapi) i32;

    pub const MEMORY_BASIC_INFORMATION = extern struct {
        BaseAddress: ?*anyopaque,
        AllocationBase: ?*anyopaque,
        AllocationProtect: u32,
        PartitionId: u16,
        RegionSize: usize,
        State: u32,
        Protect: u32,
        Type: u32,
    };

    pub extern "kernel32" fn VirtualQuery(
        lpAddress: ?*const anyopaque,
        lpBuffer: *MEMORY_BASIC_INFORMATION,
        dwLength: usize,
    ) callconv(.winapi) usize;
} else struct {};

const darwin = if (builtin.os.tag == .macos) struct {
    extern "c" fn socket(domain: c_int, sock_type: c_int, protocol: c_int) callconv(.c) c_int;
    extern "c" fn bind(sockfd: c_int, addr: *const anyopaque, addrlen: u32) callconv(.c) c_int;
    extern "c" fn connect(sockfd: c_int, addr: *const anyopaque, addrlen: u32) callconv(.c) c_int;
    extern "c" fn close(fd: c_int) callconv(.c) c_int;
    extern "c" fn unlink(path: [*:0]const u8) callconv(.c) c_int;
    extern "c" fn fcntl(fd: c_int, cmd: c_int, ...) callconv(.c) c_int;
    extern "c" fn shm_open(name: [*:0]const u8, oflag: c_int, mode: c_uint) callconv(.c) c_int;
    extern "c" fn shm_unlink(name: [*:0]const u8) callconv(.c) c_int;
    extern "c" fn ftruncate(fd: c_int, length: i64) callconv(.c) c_int;
} else struct {};

var darwin_ring_counter = std.atomic.Value(u32).init(1);

/// Windows ring sections are created as *named* file mappings so that another
/// process can obtain a valid section handle via OpenFileMappingW. A process
/// local HANDLE value cannot be used by a different process unless it is
/// duplicated (or looked up by name), so the numeric id returned across the
/// FFI boundary is a locally generated ring id rather than a raw HANDLE.
const windows_ring = if (builtin.os.tag == .windows) struct {
    var spinlock: std.atomic.Mutex = .unlocked;
    var handles: std.AutoHashMapUnmanaged(u64, *anyopaque) = .empty;
    var next_id = std.atomic.Value(u64).init(1);

    fn lock() void {
        while (!spinlock.tryLock()) std.atomic.spinLoopHint();
    }

    fn unlock() void {
        spinlock.unlock();
    }

    fn name(id: u64, buf: *[96:0]u16) ?[*:0]const u16 {
        var utf8_buf: [64:0]u8 = undefined;
        const s = bufPrintZ(&utf8_buf, "Local\\hajr-ring-{d}", .{id}) catch return null;
        const len = std.unicode.utf8ToUtf16Le(buf, s) catch return null;
        buf[len] = 0;
        return @ptrCast(buf);
    }
} else struct {};

/// Win64 HANDLEs are 32-bit handle values carried in a pointer-sized type
/// (sign-extended). Encode/decode through the low 32 bits and sign-extend on
/// the way back so a 64-bit handle value survives the i32 FFI field.
fn windowsSignalFdFromHandle(handle: *anyopaque) i32 {
    return @bitCast(@as(u32, @truncate(@intFromPtr(handle))));
}

fn windowsHandleFromSignalFd(fd: i32) ?*anyopaque {
    const raw: u32 = @bitCast(fd);
    const extended: usize = @bitCast(@as(isize, @as(i32, @bitCast(raw))));
    return @ptrFromInt(extended);
}

fn createDarwinSelfSignalingSocket() i32 {
    if (comptime builtin.os.tag != .macos) return -1;
    const AF_UNIX: c_int = 1;
    const SOCK_DGRAM: c_int = 2;
    const F_SETFL: c_int = 4;
    const O_NONBLOCK: c_int = 0x0004;

    const sock = darwin.socket(AF_UNIX, SOCK_DGRAM, 0);
    if (sock < 0) return -1;

    const pid = std.posix.system.getpid();
    const count = darwin_ring_counter.fetchAdd(1, .monotonic);

    var sun = std.posix.sockaddr.un{
        .family = @intCast(AF_UNIX),
        .path = undefined,
    };
    @memset(&sun.path, 0);
    const path_str = std.fmt.bufPrint(&sun.path, "/tmp/hajr-sig-{d}-{d}.sock", .{ pid, count }) catch {
        _ = darwin.close(sock);
        return -1;
    };
    sun.path[path_str.len] = 0;
    const sun_len: u32 = @intCast(@sizeOf(std.posix.sa_family_t) + path_str.len + 1);

    if (darwin.bind(sock, @ptrCast(&sun), sun_len) != 0) {
        _ = darwin.close(sock);
        return -1;
    }
    if (darwin.connect(sock, @ptrCast(&sun), sun_len) != 0) {
        _ = darwin.unlink(@as([*:0]const u8, @ptrCast(&sun.path)));
        _ = darwin.close(sock);
        return -1;
    }
    _ = darwin.unlink(@as([*:0]const u8, @ptrCast(&sun.path)));

    _ = darwin.fcntl(sock, F_SETFL, O_NONBLOCK);

    return sock;
}

// ============================================================================
// Trace Subsystem FFI Exports
// ============================================================================

pub export fn hajr_trace_init() callconv(.c) void {
    trace.init(std.heap.c_allocator);
}

pub export fn hajr_trace_set_process_kind(kind: u8) callconv(.c) void {
    if (std.enums.fromInt(trace.ProcessKind, kind)) |k| trace.setProcessKind(k);
}

pub export fn hajr_trace_get_process_kind() callconv(.c) u8 {
    return @backingInt(trace.getProcessKind());
}

pub export fn hajr_trace_ipc_msg(msg_name_id: u32, dst_id: u64, payload_len: u32, direction: u8) callconv(.c) void {
    if (trace.global.load(.acquire) == null) {
        trace.init(std.heap.c_allocator);
    }
    const event: trace.TraceEventKind = if (direction == 0) .ipc_send else .ipc_recv;
    trace.recordIpc(
        event,
        if (direction == 0) 0 else dst_id,
        dst_id,
        trace.nextIpcSeq(),
        payload_len,
        msg_name_id,
        trace.getProcessKind(),
        .unknown,
        0,
        0,
    );
}

pub export fn hajr_trace_register_msg(msg_name_id: u32, name: [*:0]const u8) callconv(.c) void {
    trace.registerMsgName(msg_name_id, name);
}

pub export fn hajr_trace_policy_event(request_id: u64, action: u8, reason_code: u32) callconv(.c) void {
    if (trace.global.load(.acquire) == null) {
        trace.init(std.heap.c_allocator);
    }
    trace.recordPolicy(request_id, action, reason_code);

    if (std.c.getenv("HAJR_IPC_DEBUG") != null) {
        var buf: [128]u8 = undefined;
        if (std.fmt.bufPrint(&buf, "[HAJR-POLICY-TRACE] req={d} action={d} reason={d}\n", .{ request_id, action, reason_code })) |msg| {
            const stderr_handle: hw.os.OsHandle = if (comptime builtin.os.tag == .windows)
                hw.windows.GetStdHandle(hw.windows.STD_ERROR_HANDLE)
            else
                2;
            _ = hw.posix_io.fileWrite(stderr_handle, msg, 0) catch 0;
        } else |_| {}
    }
}

// ============================================================================
// JavaScriptCore Zero-Copy FFI Bindings (Task 2)
// ============================================================================

pub const RingMetadata = sandbox.RingMetadata;

/// JavaScriptCore External ArrayBuffer representation
pub const JSCExternalBuffer = extern struct {
    data: [*]u8,
    length: usize,
    free_func: ?*const fn ([*]u8, usize, *anyopaque) callconv(.c) void,
    user_data: *anyopaque,
};

pub const FFIConfig = extern struct {
    inbound_base: [*]u8,
    inbound_size: usize,
    inbound_meta: *sandbox.RingMetadata,
    outbound_base: [*]u8,
    outbound_size: usize,
    outbound_meta: *sandbox.RingMetadata,
};

var g_ffi_config: ?*const FFIConfig = null;

export fn __zawra_init_ffi(config: *const FFIConfig) callconv(.c) void {
    g_ffi_config = config;
}

pub fn initFFI(config: *const FFIConfig) void {
    __zawra_init_ffi(config);
}

/// Read a payload from the inbound ring.
/// CRITICAL ZERO-COPY DIRECTIVE: Uses JavaScriptCore's external ArrayBuffer API.
/// Does not copy bytes into JS heap. Passes memory-mapped ring pointer directly.
export fn __zawra_ring_read(out_ext_buf: *JSCExternalBuffer) callconv(.c) i32 {
    const config = g_ffi_config orelse return -1;
    const meta = config.inbound_meta;

    if (meta.poison_bit.load(.acquire)) return -2; // Poisoned
    if (config.inbound_size == 0 or (config.inbound_size & (config.inbound_size - 1)) != 0) return -3;

    const read_idx = meta.read_index.load(.acquire);
    const write_idx = meta.write_index.load(.acquire);

    const available = write_idx -% read_idx;
    if (available == 0) return 0; // Empty
    if (available > config.inbound_size) return -3; // Corrupt indices

    const read_pos: usize = @intCast(read_idx & (config.inbound_size - 1));

    // Strict length boundary: Limit to contiguous memory chunk to ensure safe zero-copy mapping
    const contiguous_len = @min(@as(usize, @intCast(available)), config.inbound_size - read_pos);

    // Pass the memory-mapped ring pointer directly to the JS engine.
    const raw_ptr: [*]u8 = @ptrFromInt(@intFromPtr(config.inbound_base) + read_pos);

    out_ext_buf.data = raw_ptr;
    out_ext_buf.length = contiguous_len;
    out_ext_buf.free_func = null;
    out_ext_buf.user_data = @ptrCast(@constCast(config));

    trace.recordFfi(.ffi_ring_read, contiguous_len, meta.sequence.load(.acquire), 0, 0);

    return 1; // Success
}

/// JavaScriptCore calls this after finished processing the external buffer
export fn __zawra_ring_commit_read(bytes_consumed: u64) callconv(.c) void {
    const config = g_ffi_config orelse return;
    const meta = config.inbound_meta;
    const current = meta.read_index.load(.acquire);
    const write_idx = meta.write_index.load(.acquire);
    const available = write_idx -% current;
    if (available > config.inbound_size or bytes_consumed > available) return;
    meta.read_index.store(current +% bytes_consumed, .release);
}

// ============================================================================
// General C/C++ FFI Bindings for Multi-Connection IPC
// ============================================================================

pub const C_HardenedRingBuffer = extern struct {
    memory_ptr: [*]u8,
    memory_len: usize,
    metadata_ptr: *RingMetadata,
    data_ptr: [*]u8,
    size: usize,
    key_val: u32,
    tier_val: u8,
    signal_fd: i32,
    owns_mapping: bool = false,
    mapped_len: usize = 0,
};

export fn hajr_ring_init(
    buffer: ?[*]u8,
    buffer_len: usize,
    size: usize,
    key_value: u32,
    tier_value: u8,
) callconv(.c) ?*C_HardenedRingBuffer {
    trace.init(std.heap.c_allocator);

    const buf = buffer orelse return null;
    if (@intFromPtr(buf) % @alignOf(RingMetadata) != 0) return null;

    // Validate size is power-of-two (required for bitwise AND modulo) and fits in buffer_len
    if (size == 0 or (size & (size - 1)) != 0) return null;
    const required_len = std.math.add(usize, sandbox.RingConfig.METADATA_SIZE, size) catch return null;
    if (buffer_len < required_len) return null;

    const allocator = std.heap.c_allocator;
    const c_ring = allocator.create(C_HardenedRingBuffer) catch return null;

    const metadata = @as(*RingMetadata, @ptrCast(@alignCast(buf)));
    metadata.write_index.store(0, .release);
    metadata.read_index.store(0, .release);
    metadata.sequence.store(0, .release);
    metadata.poison_bit.store(false, .release);
    metadata.poison_cause.store(0, .release);

    var s_fd: i32 = -1;
    if (comptime builtin.os.tag == .linux) {
        s_fd = hw.os.eventfdCreate(std.os.linux.EFD.CLOEXEC | std.os.linux.EFD.NONBLOCK) catch -1;
    } else if (comptime builtin.os.tag == .macos) {
        s_fd = createDarwinSelfSignalingSocket();
    } else if (comptime builtin.os.tag == .windows) {
        if (win32.CreateEventW(null, 0, 0, null)) |ev| {
            s_fd = windowsSignalFdFromHandle(ev);
        }
    }

    c_ring.* = .{
        .memory_ptr = buf,
        .memory_len = buffer_len,
        .metadata_ptr = metadata,
        .data_ptr = @ptrFromInt(@intFromPtr(buf) + sandbox.RingConfig.METADATA_SIZE),
        .size = size,
        .key_val = key_value,
        .tier_val = tier_value,
        .signal_fd = s_fd,
    };
    return c_ring;
}

export fn hajr_ring_map(
    buffer: ?[*]u8,
    buffer_len: usize,
    size: usize,
    key_value: u32,
    tier_value: u8,
) callconv(.c) ?*C_HardenedRingBuffer {
    return hajr_ring_map_with_signal(buffer, buffer_len, size, key_value, tier_value, -1);
}

export fn hajr_ring_map_with_signal(
    buffer: ?[*]u8,
    buffer_len: usize,
    size: usize,
    key_value: u32,
    tier_value: u8,
    signal_fd: i32,
) callconv(.c) ?*C_HardenedRingBuffer {
    trace.init(std.heap.c_allocator);

    const buf = buffer orelse return null;
    if (@intFromPtr(buf) % @alignOf(RingMetadata) != 0) return null;

    // Validate size is power-of-two (required for bitwise AND modulo) and fits in buffer_len
    if (size == 0 or (size & (size - 1)) != 0) return null;
    const required_len = std.math.add(usize, sandbox.RingConfig.METADATA_SIZE, size) catch return null;
    if (buffer_len < required_len) return null;

    const allocator = std.heap.c_allocator;
    const c_ring = allocator.create(C_HardenedRingBuffer) catch return null;
    const metadata = @as(*RingMetadata, @ptrCast(@alignCast(buf)));
    c_ring.* = .{
        .memory_ptr = buf,
        .memory_len = buffer_len,
        .metadata_ptr = metadata,
        .data_ptr = @ptrFromInt(@intFromPtr(buf) + sandbox.RingConfig.METADATA_SIZE),
        .size = size,
        .key_val = key_value,
        .tier_val = tier_value,
        .signal_fd = signal_fd,
    };
    return c_ring;
}

export fn hajr_ring_free(c_ring: ?*C_HardenedRingBuffer) callconv(.c) void {
    if (c_ring) |r| {
        if (r.signal_fd != -1) {
            if (comptime builtin.os.tag != .windows) {
                _ = std.posix.system.close(r.signal_fd);
            } else {
                _ = CloseHandle(windowsHandleFromSignalFd(r.signal_fd));
            }
        }
        if (r.owns_mapping and r.mapped_len > 0) {
            if (comptime builtin.os.tag == .windows) {
                _ = win32.UnmapViewOfFile(@ptrCast(r.memory_ptr));
            } else {
                const aligned_ptr: [*]align(std.heap.page_size_min) u8 = @alignCast(r.memory_ptr);
                std.posix.munmap(aligned_ptr[0..r.mapped_len]); // RULE-06-OK: mapped_len is the mapping length recorded at mmap time
            }
        }
        std.heap.c_allocator.destroy(r);
    }
}

export fn hajr_ring_write(
    c_ring: ?*C_HardenedRingBuffer,
    data: ?[*]const u8,
    length: usize,
) callconv(.c) i32 {
    const ring = c_ring orelse return -1;
    const meta = ring.metadata_ptr;

    if (meta.poison_bit.load(.acquire)) return -2;
    if (ring.size == 0 or (ring.size & (ring.size - 1)) != 0) return -3;
    if (length == 0) return 1;
    const src = data orelse return -1;

    const write_idx = meta.write_index.load(.acquire);
    const read_idx = meta.read_index.load(.acquire);

    const used = write_idx -% read_idx;
    if (used > ring.size) return -3;
    const avail = ring.size - @as(usize, @intCast(used));

    if (length > avail) {
        trace.recordFfi(.ring_full, length, meta.sequence.load(.acquire), ring.key_val, ring.tier_val);
        return 0; // Full
    }

    const write_pos = write_idx & (ring.size - 1);
    const first_len = @min(length, ring.size - write_pos);
    const second_len = @min(if (first_len < length) length - first_len else @as(usize, 0), ring.size);

    @memcpy(ring.data_ptr[write_pos .. write_pos + first_len], src[0..first_len]);

    if (first_len < length) {
        @memcpy(ring.data_ptr[0..second_len], src[first_len..length]);
    }

    meta.write_index.store(write_idx +% length, .release);
    const seq = meta.sequence.fetchAdd(1, .acq_rel);

    trace.recordFfi(.ring_send, length, seq, ring.key_val, ring.tier_val);

    return 1;
}

export fn hajr_ring_read(
    c_ring: ?*C_HardenedRingBuffer,
    buf: [*]u8,
    length: usize,
    bytes_read: *usize,
) callconv(.c) i32 {
    const ring = c_ring orelse return -1;
    const meta = ring.metadata_ptr;

    if (meta.poison_bit.load(.acquire)) return -2;

    const write_idx = meta.write_index.load(.acquire);
    const read_idx = meta.read_index.load(.acquire);

    const used = write_idx -% read_idx;
    if (used > ring.size) return -3;
    const avail = used;
    if (avail == 0) {
        bytes_read.* = 0;
        return 1;
    }

    const to_read = @min(@as(usize, @intCast(avail)), length);
    const read_pos = read_idx & (ring.size - 1);
    const first_len = @min(to_read, ring.size - read_pos);
    @memcpy(buf[0..first_len], ring.data_ptr[read_pos .. read_pos + first_len]);

    if (first_len < to_read) {
        @memcpy(buf[first_len..to_read], ring.data_ptr[0 .. to_read - first_len]);
    }

    meta.read_index.store(read_idx +% to_read, .release);
    bytes_read.* = to_read;

    trace.recordFfi(.ring_recv, to_read, meta.sequence.load(.acquire), ring.key_val, ring.tier_val);

    return 1;
}

// ============================================================================
// Sandbox Allocation FFI (Task 3)
// ============================================================================

/// Allocate a sandbox and return its protection key/ID
export fn __zawra_allocate_sandbox(tier: u8) callconv(.c) u32 {
    const sb_tier: sandbox.SandboxTier = if (tier == 0) .trusted else .untrusted;
    const key = sandbox.SandboxTier.getProtectionKey(sb_tier);
    return key.value;
}

/// Free a sandbox
export fn __zawra_free_sandbox(id: u32) callconv(.c) void {
    if (id != 0) {
        hw.compartment.global_allocator.free(.{ .id = id });
    }
}

export fn hajr_ring_signal(c_ring: ?*C_HardenedRingBuffer) callconv(.c) i32 {
    const ring = c_ring orelse return -1;
    if (ring.signal_fd != -1) {
        if (comptime builtin.os.tag == .linux) {
            const val: u64 = 1;
            _ = std.os.linux.syscall3(.write, @as(usize, @intCast(ring.signal_fd)), @intFromPtr(&val), 8);
            return 1;
        } else if (comptime builtin.os.tag == .macos) {
            const val: u8 = 1;
            while (true) {
                const rc = std.posix.system.write(ring.signal_fd, @ptrCast(&val), 1);
                if (rc >= 0) return 1;
                const err = std.posix.errno(rc);
                if (err == .INTR) continue;
                if (err == .AGAIN) return 1; // pipe already has unread wakeup bytes
                return -1;
            }
        } else if (comptime builtin.os.tag == .windows) {
            const handle = windowsHandleFromSignalFd(ring.signal_fd);
            return if (win32.SetEvent(handle) != 0) 1 else -1;
        }
    }
    const meta = ring.metadata_ptr;
    const addr = @as(*volatile u32, @ptrCast(&meta.write_index));
    hw.os.futexWake(addr, 1);
    return 1;
}

export fn hajr_ring_wait(c_ring: ?*C_HardenedRingBuffer) callconv(.c) i32 {
    const ring = c_ring orelse return -1;
    if (ring.signal_fd != -1) {
        if (comptime builtin.os.tag == .linux) {
            var pfd = [1]std.posix.pollfd{.{
                .fd = ring.signal_fd,
                .events = std.posix.POLL.IN,
                .revents = 0,
            }};
            while (true) {
                const prc = std.os.linux.poll(&pfd, 1, -1);
                const perr = std.os.linux.errno(prc);
                if (perr == .INTR) continue;
                if (perr != .SUCCESS) return -1;
                if ((pfd[0].revents & (std.posix.POLL.ERR | std.posix.POLL.HUP | std.posix.POLL.NVAL)) != 0) {
                    return -1;
                }
                var val: u64 = 0;
                const rrc = std.os.linux.syscall3(.read, @as(usize, @intCast(ring.signal_fd)), @intFromPtr(&val), 8);
                const rerr = std.os.linux.errno(rrc);
                if (rerr == .AGAIN or rerr == .INTR) continue;
                if (rerr != .SUCCESS) return -1;
                return 1;
            }
        } else if (comptime builtin.os.tag == .macos) {
            var pfd = [1]std.posix.pollfd{.{
                .fd = ring.signal_fd,
                .events = std.posix.POLL.IN,
                .revents = 0,
            }};
            while (true) {
                const prc = std.posix.system.poll(&pfd, 1, -1);
                const perr = std.posix.errno(prc);
                if (perr == .INTR) continue;
                if (perr != .SUCCESS) return -1;
                if ((pfd[0].revents & (std.posix.POLL.ERR | std.posix.POLL.HUP | std.posix.POLL.NVAL)) != 0) {
                    return -1;
                }
                var val: u8 = 0;
                const rrc = std.posix.system.read(ring.signal_fd, @ptrCast(&val), 1);
                const rerr = std.posix.errno(rrc);
                if (rerr == .AGAIN or rerr == .INTR) continue;
                if (rrc <= 0) return -1;
                return 1;
            }
        } else if (comptime builtin.os.tag == .windows) {
            const handle = windowsHandleFromSignalFd(ring.signal_fd);
            const wait_res = WaitForSingleObject(handle, INFINITE);
            _ = win32.ResetEvent(handle);
            return if (wait_res == 0) 1 else -1;
        }
    }
    const meta = ring.metadata_ptr;
    const current = meta.write_index.load(.acquire);
    const read_idx = meta.read_index.load(.acquire);
    if (current != read_idx) return 1;
    const addr = @as(*volatile u32, @ptrCast(&meta.write_index));
    const expected = @as(u32, @truncate(current));
    hw.os.futexWait(addr, expected);
    return 1;
}

export fn hajr_ring_get_signal_fd(c_ring: ?*C_HardenedRingBuffer) callconv(.c) i32 {
    const ring = c_ring orelse return -1;
    return ring.signal_fd;
}

var g_other_pidfd: i32 = -1;

export fn hajr_ipc_set_other_pidfd(pidfd: i32) callconv(.c) void {
    if (g_other_pidfd != -1 and g_other_pidfd != pidfd) {
        if (comptime builtin.os.tag != .windows) {
            _ = std.posix.system.close(g_other_pidfd);
        }
    }
    g_other_pidfd = pidfd;
}

/// Send a file descriptor over the IPC ring.
/// In the pure ring model, we just return the FD number as a handle.
export fn hajr_ipc_send_fd(c_ring: ?*C_HardenedRingBuffer, fd: i32) callconv(.c) i32 {
    _ = c_ring;
    return fd;
}

/// Receive a file descriptor from the IPC ring.
/// Uses pidfd_getfd to pull the FD from the other process.
export fn hajr_ipc_recv_fd(c_ring: ?*C_HardenedRingBuffer, handle: i32) callconv(.c) i32 {
    _ = c_ring;
    // pidfd_getfd is blocked by Android's SELinux policy. On Android FDs must be
    // passed explicitly (Binder/SCM_RIGHTS) and mapped with
    // hajr_ring_map_with_signal, so report unsupported.
    if (comptime builtin.os.tag == .linux and !hw.os.isAndroid()) {
        if (g_other_pidfd == -1) return -1;
        const res = std.os.linux.syscall3(.pidfd_getfd, @as(usize, @intCast(g_other_pidfd)), @as(usize, @intCast(handle)), 0);
        if (std.os.linux.errno(res) == .SUCCESS) {
            return @intCast(res);
        }
    } else if (comptime builtin.os.tag == .macos) {
        return handle;
    }
    return -1;
}

/// Universal Monotonic Clock Bridge
/// CRITICAL: OS-agnostic time-keeping for WebKit/WTF.
export fn Zawra_Hajr_GetMonotonicTime() callconv(.c) f64 {
    return hw.os.getMonotonicTime();
}

// ============================================================================
// Agnostic Threading FFI
// ============================================================================

// Windows thread API declarations
extern "kernel32" fn SetThreadPriority(hThread: ?*anyopaque, nPriority: i32) callconv(.winapi) i32;
extern "kernel32" fn WaitForSingleObject(hHandle: ?*anyopaque, dwMilliseconds: u32) callconv(.winapi) u32;
extern "kernel32" fn CloseHandle(hObject: ?*anyopaque) callconv(.winapi) i32;
const INFINITE: u32 = 0xFFFFFFFF;

export fn hajr_thread_create(
    func: *const fn (?*anyopaque) callconv(.c) ?*anyopaque,
    arg: ?*anyopaque,
) callconv(.c) usize {
    const Wrapper = struct {
        fn entry(f: *const fn (?*anyopaque) callconv(.c) ?*anyopaque, a: ?*anyopaque) void {
            _ = f(a);
        }
    };
    const thread = std.Thread.spawn(.{}, Wrapper.entry, .{ func, arg }) catch {
        return 0;
    };
    if (comptime builtin.os.tag == .windows) {
        return @intFromPtr(thread.impl.thread.thread_handle);
    } else {
        return @intFromPtr(thread.impl.handle);
    }
}

export fn hajr_thread_join(handle: usize) callconv(.c) i32 {
    if (comptime builtin.os.tag == .windows) {
        _ = WaitForSingleObject(@ptrFromInt(handle), INFINITE);
        _ = CloseHandle(@ptrFromInt(handle));
    } else {
        const rc = std.posix.system.pthread_join(@ptrFromInt(handle), null);
        if (rc != .SUCCESS) return -1;
    }
    return 0;
}

export fn hajr_thread_set_priority(handle: usize, priority: u8) callconv(.c) i32 {
    if (comptime builtin.os.tag == .windows) {
        const win_prio: i32 = if (priority < 64)
            @as(i32, -2) // THREAD_PRIORITY_LOWEST
        else if (priority < 128)
            @as(i32, -1) // THREAD_PRIORITY_BELOW_NORMAL
        else if (priority < 192)
            @as(i32, 0) // THREAD_PRIORITY_NORMAL
        else
            @as(i32, 1); // THREAD_PRIORITY_ABOVE_NORMAL
        if (SetThreadPriority(@ptrFromInt(handle), win_prio) == 0) {
            return -1;
        }
    } else {
        if (@hasDecl(std.posix.system, "pthread_setschedprio")) {
            const rc = std.posix.system.pthread_setschedprio(@ptrFromInt(handle), @intCast(priority / 8));
            if (rc != .SUCCESS) return -1;
        }
    }
    return 0;
}

export fn Zawra_Thread_Create(
    func: *const fn (?*anyopaque) callconv(.c) ?*anyopaque,
    arg: ?*anyopaque,
) callconv(.c) usize {
    return hajr_thread_create(func, arg);
}

export fn Zawra_Hajr_MemAlloc(size: usize) callconv(.c) ?*anyopaque {
    const slice = hw.os.memAlloc(size) catch return null;
    return slice.ptr;
}

export fn Zawra_Hajr_MemProtect(ptr: ?*anyopaque, size: usize, read: bool, write: bool) callconv(.c) i32 {
    const raw_ptr: [*]u8 = @ptrCast(ptr orelse return -1);
    hw.os.memProtect(raw_ptr, size, read, write) catch return -1;
    return 0;
}

export fn Zawra_Hajr_SignalEventLoop() callconv(.c) void {
    // Wakeup signal stub for WPE generic runloop
}

export fn __hajr_create_anonymous_ring(data_size: usize) callconv(.c) u64 {
    const total_size = std.math.add(usize, sandbox.RingConfig.METADATA_SIZE, data_size) catch return std.math.maxInt(u64);
    if (comptime builtin.os.tag == .linux) {
        const name_ptr = @intFromPtr("hajr-ring");
        const fd = std.os.linux.syscall2(.memfd_create, name_ptr, std.os.linux.MFD.CLOEXEC);
        if (std.os.linux.errno(fd) != .SUCCESS) return std.math.maxInt(u64);
        // data_size is the ring data portion (must be power-of-two).
        // Total allocation = METADATA_SIZE + data_size.
        const trunc_rc = std.os.linux.syscall2(.ftruncate, @as(usize, @intCast(fd)), total_size);
        if (std.os.linux.errno(trunc_rc) != .SUCCESS) {
            _ = std.os.linux.syscall1(.close, @as(usize, @intCast(fd)));
            return std.math.maxInt(u64);
        }
        return @as(u64, @intCast(fd));
    } else if (comptime builtin.os.tag == .macos) {
        const pid = std.posix.system.getpid();
        const count = darwin_ring_counter.fetchAdd(1, .monotonic);
        var name_buf: [64:0]u8 = undefined;
        const name_slice = bufPrintZ(&name_buf, "/hajr-shm-{d}-{d}", .{ pid, count }) catch return std.math.maxInt(u64);

        const oflag: c_int = 0x0002 | 0x0200 | 0x0800; // O_RDWR | O_CREAT | O_EXCL
        const fd = darwin.shm_open(name_slice.ptr, oflag, @as(c_uint, 0o600));
        if (fd < 0) return std.math.maxInt(u64);

        // Immediately unlink from namespace so it acts as an anonymous shared memory object.
        _ = darwin.shm_unlink(name_slice.ptr);

        if (darwin.ftruncate(fd, @as(i64, @intCast(total_size))) != 0) {
            _ = darwin.close(fd);
            return std.math.maxInt(u64);
        }
        return @as(u64, @intCast(fd));
    } else if (comptime builtin.os.tag == .windows) {
        // Embed the creating PID in the id: the mapping name is derived from
        // the id alone, so this keeps names unique across concurrently running
        // processes while remaining transportable as a single u64.
        const pid: u64 = win32.GetCurrentProcessId();
        const seq = windows_ring.next_id.fetchAdd(1, .monotonic);
        const id = (pid << 32) | (seq & 0xFFFF_FFFF);
        var name_buf: [96:0]u16 = undefined;
        const name = windows_ring.name(id, &name_buf) orelse return std.math.maxInt(u64);
        const handle = win32.CreateFileMappingW(
            win32.INVALID_HANDLE_VALUE,
            null,
            win32.PAGE_READWRITE,
            @intCast((total_size >> 32) & 0xFFFFFFFF),
            @intCast(total_size & 0xFFFFFFFF),
            name,
        );
        if (handle == null or handle == win32.INVALID_HANDLE_VALUE) return std.math.maxInt(u64);

        // Keep the section handle alive for the lifetime of the mapping: the
        // named object would otherwise be destroyed once this process exits.
        windows_ring.lock();
        defer windows_ring.unlock();
        windows_ring.handles.put(std.heap.page_allocator, id, handle.?) catch {
            _ = CloseHandle(handle.?);
            return std.math.maxInt(u64);
        };
        return id;
    }
    return std.math.maxInt(u64);
}

export fn __hajr_map_anonymous_ring(id: u64) callconv(.c) ?*anyopaque {
    return __hajr_map_anonymous_ring_ex(id, -1);
}

export fn __hajr_map_anonymous_ring_ex(id: u64, signal_fd: i32) callconv(.c) ?*anyopaque {
    var buffer_len: usize = 0;
    var mmap_ptr: [*]u8 = undefined;

    if (comptime builtin.os.tag == .windows) {
        // Resolve the section handle. Locally created rings are kept in the
        // registry; rings created by another process must be opened by name
        // because a HANDLE value is process-local.
        var handle: ?*anyopaque = null;
        var close_handle_after_map = false;

        windows_ring.lock();
        handle = windows_ring.handles.get(id);
        windows_ring.unlock();

        if (handle == null) {
            var name_buf: [96:0]u16 = undefined;
            const name = windows_ring.name(id, &name_buf) orelse return null;
            handle = win32.OpenFileMappingW(
                win32.FILE_MAP_READ | win32.FILE_MAP_WRITE,
                0,
                name,
            ) orelse return null;
            // The mapped view keeps the section alive after the handle closes.
            close_handle_after_map = true;
        }

        const view = win32.MapViewOfFile(
            handle,
            win32.FILE_MAP_READ | win32.FILE_MAP_WRITE,
            0,
            0,
            buffer_len,
        ) orelse {
            if (close_handle_after_map) _ = CloseHandle(handle);
            return null;
        };
        if (close_handle_after_map) _ = CloseHandle(handle);
        mmap_ptr = @ptrCast(view);

        var mbi: win32.MEMORY_BASIC_INFORMATION = undefined;
        if (win32.VirtualQuery(mmap_ptr, &mbi, @sizeOf(win32.MEMORY_BASIC_INFORMATION)) == 0) {
            _ = win32.UnmapViewOfFile(view);
            return null;
        }
        const raw_len = mbi.RegionSize;
        const candidate_ring_size = if (raw_len > sandbox.RingConfig.METADATA_SIZE)
            std.math.floorPowerOfTwo(usize, raw_len - sandbox.RingConfig.METADATA_SIZE)
        else
            0;
        buffer_len = candidate_ring_size + sandbox.RingConfig.METADATA_SIZE;
    } else if (comptime builtin.os.tag == .linux) {
        const fd: i32 = @intCast(id);
        const rc = std.os.linux.syscall3(.lseek, @as(usize, @intCast(fd)), 0, 2); // SEEK_END
        const lseek_err = std.os.linux.errno(rc);
        {
            var diag_buf: [128]u8 = undefined;
            const diag_msg = std.fmt.bufPrint(&diag_buf, "[HAJR-CHILD] DIAG: lseek fd={d} rc={d} errno={s}\n", .{ fd, @as(isize, @bitCast(rc)), @tagName(lseek_err) });
            if (diag_msg) |str| {
                _ = std.os.linux.syscall3(.write, 2, @intFromPtr(str.ptr), str.len);
            } else |_| {}
        }
        if (lseek_err != .SUCCESS) return null;
        buffer_len = @intCast(rc);
        _ = std.os.linux.syscall3(.lseek, @as(usize, @intCast(fd)), 0, 0); // SEEK_SET

        const prot = std.posix.PROT{ .READ = true, .WRITE = true };
        const mmap_slice = std.posix.mmap(
            null,
            buffer_len,
            prot,
            std.posix.MAP{ .TYPE = .SHARED },
            fd,
            0,
        ) catch |err| {
            var diag_buf: [128]u8 = undefined;
            const diag_msg = std.fmt.bufPrint(&diag_buf, "[HAJR-CHILD] DIAG: mmap failed fd={d} len={d} err={s}\n", .{ fd, buffer_len, @errorName(err) });
            if (diag_msg) |str| {
                _ = std.os.linux.syscall3(.write, 2, @intFromPtr(str.ptr), str.len);
            } else |_| {}
            return null;
        };
        mmap_ptr = mmap_slice.ptr;
    } else {
        const fd: i32 = @intCast(id);
        var stat_buf: std.posix.Stat = undefined;
        if (std.posix.system.fstat(fd, &stat_buf) != 0) {
            const size = std.posix.system.lseek(fd, 0, 2); // SEEK_END
            if (size < 0) return null;
            buffer_len = @intCast(size);
            _ = std.posix.system.lseek(fd, 0, 0); // SEEK_SET
        } else {
            buffer_len = @intCast(stat_buf.size);
        }

        const prot = std.posix.PROT{ .READ = true, .WRITE = true };
        const mmap_slice = std.posix.mmap(
            null,
            buffer_len,
            prot,
            std.posix.MAP{ .TYPE = .SHARED },
            fd,
            0,
        ) catch return null;
        mmap_ptr = mmap_slice.ptr;
    }

    if (buffer_len <= sandbox.RingConfig.METADATA_SIZE) {
        if (comptime builtin.os.tag == .windows) {
            _ = win32.UnmapViewOfFile(@ptrCast(mmap_ptr));
        } else {
            std.posix.munmap(@alignCast(mmap_ptr[0..buffer_len])); // RULE-06-OK: buffer_len is the mmap length passed above
        }
        return null;
    }
    const ring_size = buffer_len - sandbox.RingConfig.METADATA_SIZE;

    // Validate ring_size is power-of-two (required for bitwise AND modulo)
    if (ring_size == 0 or (ring_size & (ring_size - 1)) != 0) {
        var diag_buf: [128]u8 = undefined;
        const diag_msg = std.fmt.bufPrint(&diag_buf, "[HAJR-CHILD] FATAL: ring_size={d} is not power-of-two!\n", .{ring_size});
        if (diag_msg) |str| {
            if (comptime builtin.os.tag == .linux) {
                _ = std.os.linux.syscall3(.write, 2, @intFromPtr(str.ptr), str.len);
            }
        } else |_| {}
        // The view/file mapping has already been established; release it
        // before bailing out so the region is not leaked.
        if (comptime builtin.os.tag == .windows) {
            _ = win32.UnmapViewOfFile(@ptrCast(mmap_ptr));
        } else {
            std.posix.munmap(@alignCast(mmap_ptr[0..buffer_len])); // RULE-06-OK: buffer_len is the mmap length passed above
        }
        return null;
    }

    // When no signal_fd is provided (-1), create an eventfd/socket for IPC signaling.
    // Without this, Zawra_Hajr_CreateRingPair would return -1 for both
    // signal FDs, making the child's connection identifier invalid.
    var actual_signal_fd = signal_fd;
    if (actual_signal_fd == -1) {
        if (comptime builtin.os.tag == .linux) {
            actual_signal_fd = hw.os.eventfdCreate(std.os.linux.EFD.CLOEXEC | std.os.linux.EFD.NONBLOCK) catch -1;
        } else if (comptime builtin.os.tag == .macos) {
            actual_signal_fd = createDarwinSelfSignalingSocket();
        } else if (comptime builtin.os.tag == .windows) {
            if (win32.CreateEventW(null, 0, 0, null)) |ev| {
                actual_signal_fd = @bitCast(@as(u32, @truncate(@intFromPtr(ev))));
            }
        }
    }

    const c_ring = hajr_ring_map_with_signal(
        mmap_ptr,
        buffer_len,
        ring_size,
        0,
        0,
        actual_signal_fd,
    ) orelse {
        if (actual_signal_fd != -1 and signal_fd == -1) {
            if (comptime builtin.os.tag != .windows) {
                _ = std.posix.system.close(actual_signal_fd);
            } else {
                _ = CloseHandle(windowsHandleFromSignalFd(actual_signal_fd));
            }
        }
        if (comptime builtin.os.tag == .windows) {
            _ = win32.UnmapViewOfFile(@ptrCast(mmap_ptr));
        } else {
            std.posix.munmap(@alignCast(mmap_ptr[0..buffer_len])); // RULE-06-OK: buffer_len is the mmap length passed above
        }
        return null;
    };
    c_ring.owns_mapping = true;
    c_ring.mapped_len = buffer_len;

    return @ptrCast(c_ring);
}

// ============================================================================
// Agnostic FileSystem FFI
// ============================================================================

export fn Zawra_File_Seek(handle: hw.os.OsHandle, offset: i64, origin: i32) callconv(.c) u64 {
    const seek_origin = std.enums.fromInt(hw.os.SeekOrigin, origin) orelse return 0;
    return hw.os.fileSeek(handle, offset, seek_origin) catch 0;
}

export fn Zawra_File_Stat(path: [*:0]const u8, info: *hw.os.FileInfo) callconv(.c) i32 {
    const path_slice = std.mem.span(path);
    const stat = hw.os.fileStat(path_slice) catch return -1;
    info.* = stat;
    return 0;
}

export fn Zawra_File_StatFD(handle: hw.os.OsHandle, info: *hw.os.FileInfo) callconv(.c) i32 {
    if (comptime builtin.os.tag == .linux) {
        const Stat = extern struct {
            dev: u64,
            ino: u64,
            nlink: u64,
            mode: u32,
            uid: u32,
            gid: u32,
            __pad0: u32,
            rdev: u64,
            size: i64,
            blksize: i64,
            blocks: i64,
            atime: i64,
            atime_nsec: i64,
            mtime: i64,
            mtime_nsec: i64,
            ctime: i64,
            ctime_nsec: i64,
            __unused: [3]i64,
        };
        var stat_buf: Stat = undefined;
        const rc = std.os.linux.syscall2(.fstat, @as(usize, @intCast(handle)), @intFromPtr(&stat_buf));
        if (rc != 0) return -1;
        info.* = .{
            .size = @as(u64, @intCast(stat_buf.size)),
            .mtime = stat_buf.mtime,
            .atime = stat_buf.atime,
            .ctime = stat_buf.ctime,
            .is_dir = (stat_buf.mode & 0o170000) == 0o040000,
        };
        return 0;
    } else if (comptime builtin.os.tag == .macos) {
        const st = std.posix.fstat(@intCast(handle)) catch return -1;
        info.* = .{
            .size = @as(u64, @intCast(@max(0, st.size))),
            .mtime = st.mtimespec.sec,
            .atime = st.atimespec.sec,
            .ctime = st.ctimespec.sec,
            .is_dir = (st.mode & 0o170000) == 0o040000,
        };
        return 0;
    } else if (comptime builtin.os.tag == .windows) {
        const BY_HANDLE_FILE_INFORMATION = extern struct {
            dwFileAttributes: u32,
            ftCreationTime: extern struct { low: u32, high: u32 },
            ftLastAccessTime: extern struct { low: u32, high: u32 },
            ftLastWriteTime: extern struct { low: u32, high: u32 },
            dwVolumeSerialNumber: u32,
            nFileSizeHigh: u32,
            nFileSizeLow: u32,
            nNumberOfLinks: u32,
            nFileIndexHigh: u32,
            nFileIndexLow: u32,
        };
        const k32 = struct {
            extern "kernel32" fn GetFileInformationByHandle(
                hFile: *anyopaque,
                lpFileInformation: *BY_HANDLE_FILE_INFORMATION,
            ) callconv(.winapi) c_int;
        };
        const filetimeToUnix = struct {
            fn convert(low: u32, high: u32) i64 {
                const ticks: u64 = (@as(u64, high) << 32) | @as(u64, low);
                const epoch_diff: u64 = 116_444_736_000_000_000;
                if (ticks < epoch_diff) return 0;
                return @intCast((ticks - epoch_diff) / 10_000_000);
            }
        }.convert;
        var fi: BY_HANDLE_FILE_INFORMATION = undefined;
        if (k32.GetFileInformationByHandle(@ptrCast(handle), &fi) == 0) return -1;
        info.* = .{
            .size = (@as(u64, fi.nFileSizeHigh) << 32) | @as(u64, fi.nFileSizeLow),
            .mtime = filetimeToUnix(fi.ftLastWriteTime.low, fi.ftLastWriteTime.high),
            .atime = filetimeToUnix(fi.ftLastAccessTime.low, fi.ftLastAccessTime.high),
            .ctime = filetimeToUnix(fi.ftCreationTime.low, fi.ftCreationTime.high),
            .is_dir = (fi.dwFileAttributes & 0x10) != 0,
        };
        return 0;
    } else {
        return -1;
    }
}

export fn Zawra_File_Access(path: [*:0]const u8, mode: u32) callconv(.c) i32 {
    const path_slice = std.mem.span(path);
    const access_mode = std.enums.fromInt(hw.os.AccessMode, mode) orelse return 0;
    return if (hw.os.fileAccess(path_slice, access_mode) catch false) 1 else 0;
}

export fn Zawra_File_Unlink(path: [*:0]const u8) callconv(.c) i32 {
    const path_slice = std.mem.span(path);
    hw.os.fileUnlink(path_slice) catch return -1;
    return 0;
}

export fn Zawra_File_Mkdir(path: [*:0]const u8) callconv(.c) i32 {
    const path_slice = std.mem.span(path);
    hw.os.fileMkdir(path_slice) catch return -1;
    return 0;
}

export fn hajr_spawn_compartment(
    path: [*:0]const u8,
    argv: [*]const ?[*:0]const u8,
    out_socket: *i32,
) callconv(.c) i32 {
    const allocator = std.heap.c_allocator;

    var zig_argv: std.ArrayListUnmanaged([]const u8) = .empty;
    defer zig_argv.deinit(allocator);

    var i: usize = 0;
    while (argv[i]) |arg| : (i += 1) {
        zig_argv.append(allocator, std.mem.span(arg)) catch return -1;
    }

    const pid = process.spawnCompartment(allocator, std.mem.span(path), zig_argv.items, out_socket) catch return -1;

    if (comptime builtin.os.tag == .linux and !hw.os.isAndroid()) {
        const res = std.os.linux.syscall2(.pidfd_open, pid, 0);
        if (std.os.linux.errno(res) == .SUCCESS) {
            if (g_other_pidfd != -1) {
                _ = std.posix.system.close(g_other_pidfd);
            }
            g_other_pidfd = @intCast(res);
        }
    }

    return @intCast(pid);
}

export fn hajr_get_supervisor_status_fd(process_type: u32) callconv(.c) i32 {
    return process.getSupervisorStatusFd(process_type);
}

// ============================================================================
// CRC32 Checksum FFI for IPC Message Integrity
// ============================================================================

/// CRC32 lookup table (Castagnoli polynomial 0x1EDC6F41)
const crc32_table = blk: {
    @setEvalBranchQuota(10000);
    var table: [256]u32 = undefined;
    const poly: u32 = 0x1EDC6F41; // Castagnoli
    var i: u32 = 0;
    while (i < 256) : (i += 1) {
        var crc = i;
        var j: u32 = 0;
        while (j < 8) : (j += 1) {
            if (crc & 1 != 0) {
                crc = (crc >> 1) ^ poly;
            } else {
                crc >>= 1;
            }
        }
        table[i] = crc;
    }
    break :blk table;
};

/// Calculate CRC32 checksum of data
pub fn crc32Calculate(data: []const u8) u32 {
    var crc: u32 = 0xFFFFFFFF;
    for (data) |byte| {
        crc = (crc >> 8) ^ crc32_table[(crc ^ byte) & 0xFF];
    }
    return crc ^ 0xFFFFFFFF;
}

/// C FFI: Calculate CRC32 checksum of a buffer
export fn hajr_crc32(data: ?[*]const u8, length: usize) callconv(.c) u32 {
    if (length == 0) return crc32Calculate(&.{});
    const ptr = data orelse return 0;
    return crc32Calculate(ptr[0..length]); // RULE-06-OK: caller-owned C buffer; length is the C caller's contract
}

/// C FFI: Calculate CRC32 of IPC message (header + payload)
export fn hajr_ipc_message_checksum(
    header: ?[*]const u8,
    header_len: usize,
    payload: ?[*]const u8,
    payload_len: usize,
) callconv(.c) u32 {
    var crc: u32 = 0xFFFFFFFF;

    // Hash header
    if (header_len > 0) {
        const hdr_ptr = header orelse return 0;
        for (hdr_ptr[0..header_len]) |byte| { // RULE-06-OK: caller-owned C buffer; length is the C caller's contract
            crc = (crc >> 8) ^ crc32_table[(crc ^ byte) & 0xFF];
        }
    }

    // Hash payload
    if (payload_len > 0) {
        const pay_ptr = payload orelse return 0;
        for (pay_ptr[0..payload_len]) |byte| { // RULE-06-OK: caller-owned C buffer; length is the C caller's contract
            crc = (crc >> 8) ^ crc32_table[(crc ^ byte) & 0xFF];
        }
    }

    return crc ^ 0xFFFFFFFF;
}

/// C FFI: Verify IPC message checksum
export fn hajr_ipc_verify_checksum(
    header: ?[*]const u8,
    header_len: usize,
    payload: ?[*]const u8,
    payload_len: usize,
    expected_checksum: u32,
) callconv(.c) bool {
    if ((header_len > 0 and header == null) or (payload_len > 0 and payload == null)) return false;
    const actual = hajr_ipc_message_checksum(header, header_len, payload, payload_len);
    return actual == expected_checksum;
}

// ============================================================================
// Out-Of-Line (OOL) memfd Spillover FFI (Additive, Backwards-Compatible)
// ============================================================================

/// C-ABI message descriptor populated by `hajr_ipc_recv_with_ool`.
/// Must be released with `hajr_ipc_ool_release`.
pub const C_OolMessage = extern struct {
    data: ?[*]const u8,
    length: usize,
    is_ool: bool,
    memfd: i32,
    /// Internal backing size used for munmap (OOL) or free (inline).
    _backing_len: usize,
};

/// Return the default inline/OOL spillover threshold for `c_ring` (`size / 2`),
/// or `0` if `c_ring` is null.
export fn hajr_ipc_ool_threshold(c_ring: ?*C_HardenedRingBuffer) callconv(.c) usize {
    const ring = c_ring orelse return 0;
    return ool.defaultThreshold(ring.size);
}

/// Send a framed payload over `c_ring` with automatic `memfd` OOL spillover.
///
/// Payloads `<= ring.size / 2` are written inline with zero extra syscalls
/// (`fd_sock` is unused and may be `-1`). Payloads `> ring.size / 2` spill into
/// a sealed anonymous `memfd` transferred via `SCM_RIGHTS` over `fd_sock`.
///
/// Returns:
///   1 = sent inline
///   2 = sent via OOL memfd spillover
///   0 = ring full (retry later)
///  -1 = invalid argument (null ring, null data with length > 0, or missing fd_sock)
///  -2 = ring poisoned
///  -3 = payload exceeds maximum allowed size or corrupt ring indices
///  -4 = OS / memfd / SCM_RIGHTS error or unsupported platform
export fn hajr_ipc_send_with_ool(
    c_ring: ?*C_HardenedRingBuffer,
    fd_sock: i32,
    data: ?[*]const u8,
    length: usize,
) callconv(.c) i32 {
    const ring = c_ring orelse return -1;
    const slice: []const u8 = if (length == 0)
        &.{}
    else if (data) |ptr|
        ptr[0..length]
    else
        return -1;

    const view = ool.RingView{
        .metadata = ring.metadata_ptr,
        .data = ring.data_ptr,
        .size = ring.size,
    };

    const res = ool.send(view, fd_sock, slice, .{}) catch |err| {
        return switch (err) {
            error.RingFull => 0,
            error.RingPoisoned => -2,
            error.InvalidRingSize, error.FdChannelRequired => -1,
            error.PayloadTooLarge, error.CorruptRingIndices => -3,
            else => -4,
        };
    };

    trace.recordFfi(.ring_send, length, ring.metadata_ptr.sequence.load(.acquire), ring.key_val, ring.tier_val);
    return if (res.mode == .ool_memfd) 2 else 1;
}

/// Receive a framed payload from `c_ring` (inline or OOL `memfd`).
///
/// On return code `1` (inline) or `2` (OOL), `out_msg` is populated and the
/// caller MUST invoke `hajr_ipc_ool_release(out_msg)` when finished.
///
/// Returns:
///   1 = received inline message
///   2 = received OOL memfd message (read-only mmap)
///   0 = ring empty / incomplete frame
///  -1 = invalid argument (null ring or null out_msg)
///  -2 = ring poisoned
///  -3 = corrupt frame / corrupt ring indices / unsealed memfd / invalid magic / invalid flags / size mismatch or overflow
///  -4 = OS / SCM_RIGHTS / mmap / OOM error or unsupported platform
export fn hajr_ipc_recv_with_ool(
    c_ring: ?*C_HardenedRingBuffer,
    fd_sock: i32,
    out_msg: ?*C_OolMessage,
) callconv(.c) i32 {
    const ring = c_ring orelse return -1;
    const msg_out = out_msg orelse return -1;
    msg_out.* = .{
        .data = null,
        .length = 0,
        .is_ool = false,
        .memfd = -1,
        ._backing_len = 0,
    };

    const view = ool.RingView{
        .metadata = ring.metadata_ptr,
        .data = ring.data_ptr,
        .size = ring.size,
    };

    const maybe_msg = ool.recv(view, fd_sock, std.heap.c_allocator, .{}) catch |err| {
        return switch (err) {
            error.RingPoisoned => -2,
            error.InvalidRingSize, error.FdChannelRequired => -1,
            error.CorruptRingIndices,
            error.MemfdUnsealed,
            error.InvalidFrameMagic,
            error.InvalidFrameFlags,
            error.InvalidPayloadLength,
            error.PayloadTooLarge,
            error.SizeMismatch,
            => -3,
            else => -4,
        };
    };

    const msg = maybe_msg orelse return 0;

    if (msg.is_ool) {
        const region = msg.mapped_region orelse return -4;
        msg_out.* = .{
            .data = region.ptr,
            .length = msg.data.len,
            .is_ool = true,
            .memfd = msg.memfd,
            ._backing_len = region.len,
        };
        trace.recordFfi(.ring_recv, msg.data.len, ring.metadata_ptr.sequence.load(.acquire), ring.key_val, ring.tier_val);
        return 2;
    } else {
        if (msg.inline_alloc) |buf| {
            msg_out.* = .{
                .data = buf.ptr,
                .length = buf.len,
                .is_ool = false,
                .memfd = -1,
                ._backing_len = buf.len,
            };
        } else {
            msg_out.* = .{
                .data = null,
                .length = 0,
                .is_ool = false,
                .memfd = -1,
                ._backing_len = 0,
            };
        }
        trace.recordFfi(.ring_recv, msg.data.len, ring.metadata_ptr.sequence.load(.acquire), ring.key_val, ring.tier_val);
        return 1;
    }
}

/// Release resources owned by a `C_OolMessage` returned from `hajr_ipc_recv_with_ool`.
/// Safe to call with null or multiple times (idempotent).
export fn hajr_ipc_ool_release(msg: ?*C_OolMessage) callconv(.c) void {
    const m = msg orelse return;
    if (m.is_ool) {
        if (m.data) |ptr| {
            if (m._backing_len > 0) {
                if (comptime builtin.os.tag != .windows) {
                    const mutable_ptr: [*]align(std.heap.page_size_min) u8 = @alignCast(@constCast(ptr));
                    std.posix.munmap(mutable_ptr[0..m._backing_len]); // RULE-06-OK: _backing_len is the backing allocation length recorded at creation
                }
            }
        }
        if (m.memfd >= 0) {
            if (comptime builtin.os.tag != .windows) {
                _ = std.posix.system.close(m.memfd);
            }
        }
    } else {
        if (m.data) |ptr| {
            if (m._backing_len > 0) {
                const mutable_ptr: [*]u8 = @constCast(ptr);
                std.heap.c_allocator.free(mutable_ptr[0..m._backing_len]); // RULE-06-OK: _backing_len is the backing allocation length recorded at creation
            }
        }
    }
    m.* = .{
        .data = null,
        .length = 0,
        .is_ool = false,
        .memfd = -1,
        ._backing_len = 0,
    };
}

test "C-ABI hajr_ipc_send_with_ool and hajr_ipc_recv_with_ool round-trip" {
    const ring_size: usize = 4096;
    const total_size = sandbox.RingConfig.METADATA_SIZE + ring_size;
    const raw_mem = try std.heap.c_allocator.alignedAlloc(u8, .fromByteUnits(64), total_size);
    defer std.heap.c_allocator.free(raw_mem);
    @memset(raw_mem, 0);

    const c_ring = hajr_ring_init(raw_mem.ptr, raw_mem.len, ring_size, 0, 0) orelse return error.RingInitFailed;
    defer hajr_ring_free(c_ring);

    try std.testing.expectEqual(@as(usize, 2048), hajr_ipc_ool_threshold(c_ring));
    try std.testing.expectEqual(@as(usize, 0), hajr_ipc_ool_threshold(null));

    // 1. Inline C-ABI round-trip.
    const small = "c-abi inline test";
    try std.testing.expectEqual(@as(i32, 1), hajr_ipc_send_with_ool(c_ring, -1, small.ptr, small.len));

    var out_msg: C_OolMessage = undefined;
    try std.testing.expectEqual(@as(i32, 1), hajr_ipc_recv_with_ool(c_ring, -1, &out_msg));
    defer hajr_ipc_ool_release(&out_msg);
    try std.testing.expect(!out_msg.is_ool);
    try std.testing.expectEqual(small.len, out_msg.length);
    try std.testing.expectEqualSlices(u8, small, out_msg.data.?[0..out_msg.length]);
    hajr_ipc_ool_release(&out_msg);

    // 2. 0-byte payload with null data pointer succeeds inline.
    try std.testing.expectEqual(@as(i32, 1), hajr_ipc_send_with_ool(c_ring, -1, null, 0));
    try std.testing.expectEqual(@as(i32, 1), hajr_ipc_recv_with_ool(c_ring, -1, &out_msg));
    try std.testing.expectEqual(@as(usize, 0), out_msg.length);
    hajr_ipc_ool_release(&out_msg);

    // 3. Invalid args and empty ring.
    try std.testing.expectEqual(@as(i32, -1), hajr_ipc_send_with_ool(c_ring, -1, null, 10));
    try std.testing.expectEqual(@as(i32, 0), hajr_ipc_recv_with_ool(c_ring, -1, &out_msg));

    // 4. Oversized 1.5 MiB OOL C-ABI round-trip on Linux.
    if (comptime builtin.os.tag == .linux) {
        var sv: [2]i32 = .{ -1, -1 };
        const rc = std.os.linux.socketpair(
            std.os.linux.AF.UNIX,
            std.os.linux.SOCK.DGRAM | std.os.linux.SOCK.CLOEXEC,
            0,
            &sv,
        );
        try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(rc));
        defer _ = std.posix.system.close(sv[0]);
        defer _ = std.posix.system.close(sv[1]);

        const big_len: usize = 1536 * 1024;
        const big = try std.testing.allocator.alloc(u8, big_len);
        defer std.testing.allocator.free(big);
        for (big, 0..) |*b, i| {
            b.* = @truncate((i *% 73) ^ 0xA5);
        }

        try std.testing.expectEqual(@as(i32, 2), hajr_ipc_send_with_ool(c_ring, sv[0], big.ptr, big.len));
        try std.testing.expectEqual(@as(i32, 2), hajr_ipc_recv_with_ool(c_ring, sv[1], &out_msg));
        defer hajr_ipc_ool_release(&out_msg);

        try std.testing.expect(out_msg.is_ool);
        try std.testing.expect(out_msg.memfd >= 0);
        try std.testing.expectEqual(big_len, out_msg.length);
        try std.testing.expectEqualSlices(u8, big, out_msg.data.?[0..out_msg.length]);
    }
}

test "C-ABI anonymous ring map and hajr_ring_free unmaps mapping" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;

    const ring_size: usize = 4096;
    const expected_total: usize = sandbox.RingConfig.METADATA_SIZE + ring_size;

    const fd_u64 = __hajr_create_anonymous_ring(ring_size);
    try std.testing.expect(fd_u64 != std.math.maxInt(u64));
    const fd: i32 = @intCast(fd_u64);
    defer _ = std.posix.system.close(fd);

    const raw_ring = __hajr_map_anonymous_ring(fd_u64) orelse return error.MapAnonymousRingFailed;
    const c_ring: *C_HardenedRingBuffer = @ptrCast(@alignCast(raw_ring));

    try std.testing.expect(c_ring.owns_mapping);
    try std.testing.expectEqual(expected_total, c_ring.mapped_len);

    const mapped_addr = @intFromPtr(c_ring.memory_ptr);
    const mapped_len = c_ring.mapped_len;

    // Region is mapped before hajr_ring_free.
    const msync_before = std.os.linux.syscall3(.msync, mapped_addr, mapped_len, 0);
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(msync_before));

    // Verify ring works while mapped.
    const payload = "anon-ring-check";
    try std.testing.expectEqual(@as(i32, 1), hajr_ring_write(c_ring, payload.ptr, payload.len));
    var read_buf: [32]u8 = undefined;
    var bytes_read: usize = 0;
    try std.testing.expectEqual(@as(i32, 1), hajr_ring_read(c_ring, &read_buf, read_buf.len, &bytes_read));
    try std.testing.expectEqual(payload.len, bytes_read);
    try std.testing.expectEqualSlices(u8, payload, read_buf[0..bytes_read]);

    // Freeing must unmap the anonymous ring mapping.
    hajr_ring_free(c_ring);

    const msync_after = std.os.linux.syscall3(.msync, mapped_addr, mapped_len, 0);
    try std.testing.expectEqual(std.os.linux.E.NOMEM, std.os.linux.errno(msync_after));

    // Caller-owned buffers passed to hajr_ring_init must NOT be unmapped.
    const raw_mem = try std.heap.c_allocator.alignedAlloc(u8, .fromByteUnits(64), expected_total);
    defer std.heap.c_allocator.free(raw_mem);
    @memset(raw_mem, 0);
    const caller_ring = hajr_ring_init(raw_mem.ptr, raw_mem.len, ring_size, 0, 0) orelse return error.RingInitFailed;
    try std.testing.expect(!caller_ring.owns_mapping);
    try std.testing.expectEqual(@as(usize, 0), caller_ring.mapped_len);
    hajr_ring_free(caller_ring);
    raw_mem[0] = 0x42;
    try std.testing.expectEqual(@as(u8, 0x42), raw_mem[0]);
}

test "C-ABI hajr_ring_wait blocks until hajr_ring_signal wakes it" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;

    const ring_size: usize = 4096;
    const total_size = sandbox.RingConfig.METADATA_SIZE + ring_size;
    const raw_mem = try std.heap.c_allocator.alignedAlloc(u8, .fromByteUnits(64), total_size);
    defer std.heap.c_allocator.free(raw_mem);
    @memset(raw_mem, 0);

    const c_ring = hajr_ring_init(raw_mem.ptr, raw_mem.len, ring_size, 0, 0) orelse return error.RingInitFailed;
    defer hajr_ring_free(c_ring);
    try std.testing.expect(c_ring.signal_fd >= 0);

    const WaitCtx = struct {
        ring: *C_HardenedRingBuffer,
        entered: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        woke: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        rc: std.atomic.Value(i32) = std.atomic.Value(i32).init(0),

        fn run(self: *@This()) void {
            self.entered.store(true, .release);
            const res = hajr_ring_wait(self.ring);
            self.rc.store(res, .release);
            self.woke.store(true, .release);
        }
    };

    var ctx = WaitCtx{ .ring = c_ring };
    const thread = try std.Thread.spawn(.{}, WaitCtx.run, .{&ctx});

    while (!ctx.entered.load(.acquire)) {
        std.atomic.spinLoopHint();
    }

    // Sleep 30ms to confirm hajr_ring_wait is genuinely blocking on poll().
    var ts = std.os.linux.timespec{ .sec = 0, .nsec = 30 * std.time.ns_per_ms };
    _ = std.os.linux.nanosleep(&ts, null);
    try std.testing.expect(!ctx.woke.load(.acquire));

    // Signal the ring and verify the waiter wakes cleanly.
    try std.testing.expectEqual(@as(i32, 1), hajr_ring_signal(c_ring));
    thread.join();

    try std.testing.expect(ctx.woke.load(.acquire));
    try std.testing.expectEqual(@as(i32, 1), ctx.rc.load(.acquire));
}

test "C-ABI corrupt ring indices and unsealed memfd return -3" {
    const ring_size: usize = 4096;
    const total_size = sandbox.RingConfig.METADATA_SIZE + ring_size;
    const raw_mem = try std.heap.c_allocator.alignedAlloc(u8, .fromByteUnits(64), total_size);
    defer std.heap.c_allocator.free(raw_mem);
    @memset(raw_mem, 0);

    const c_ring = hajr_ring_init(raw_mem.ptr, raw_mem.len, ring_size, 0, 0) orelse return error.RingInitFailed;
    defer hajr_ring_free(c_ring);

    // Corrupt shared-memory indices so used > ring.size.
    c_ring.metadata_ptr.read_index.store(0, .release);
    c_ring.metadata_ptr.write_index.store(ring_size + 64, .release);

    const payload = "corrupt-test";
    var read_buf: [32]u8 = undefined;
    var bytes_read: usize = 0;
    var out_msg: C_OolMessage = undefined;

    try std.testing.expectEqual(@as(i32, -3), hajr_ring_write(c_ring, payload.ptr, payload.len));
    try std.testing.expectEqual(@as(i32, -3), hajr_ring_read(c_ring, &read_buf, read_buf.len, &bytes_read));
    try std.testing.expectEqual(@as(i32, -3), hajr_ipc_send_with_ool(c_ring, -1, payload.ptr, payload.len));
    try std.testing.expectEqual(@as(i32, -3), hajr_ipc_recv_with_ool(c_ring, -1, &out_msg));

    // Reset indices and verify unsealed memfd maps to -3 on Linux.
    c_ring.metadata_ptr.read_index.store(0, .release);
    c_ring.metadata_ptr.write_index.store(0, .release);

    if (comptime builtin.os.tag == .linux) {
        const linux = std.os.linux;
        var sv: [2]i32 = .{ -1, -1 };
        const sp_rc = linux.socketpair(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0, &sv);
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(sp_rc));
        defer _ = std.posix.system.close(sv[0]);
        defer _ = std.posix.system.close(sv[1]);

        const fd_rc = linux.syscall2(.memfd_create, @intFromPtr("hajr-unsealed"), linux.MFD.CLOEXEC | linux.MFD.ALLOW_SEALING);
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(fd_rc));
        const unsealed_fd: i32 = @intCast(fd_rc);
        defer _ = std.posix.system.close(unsealed_fd);

        const body = "unsealed-body-16";
        _ = linux.syscall2(.ftruncate, @as(usize, @intCast(unsealed_fd)), body.len);
        _ = std.posix.system.pwrite(unsealed_fd, body.ptr, body.len, 0);

        // Send unsealed_fd via SCM_RIGHTS.
        var sentinel: [1]u8 = .{'O'};
        var iov = [_]std.posix.iovec_const{.{ .base = &sentinel, .len = 1 }};
        const align_mask: usize = @sizeOf(usize) - 1;
        const cmsg_hdr_aligned: usize = (@sizeOf(linux.cmsghdr) + align_mask) & ~align_mask;
        const cmsg_len_fd: usize = cmsg_hdr_aligned + @sizeOf(i32);
        const cmsg_space_fd: usize = cmsg_hdr_aligned + ((@sizeOf(i32) + align_mask) & ~align_mask);
        var ctrl_buf: [cmsg_space_fd]u8 align(@alignOf(linux.cmsghdr)) = @splat(0);
        const cmsg: *linux.cmsghdr = @ptrCast(&ctrl_buf[0]);
        cmsg.* = .{
            .len = cmsg_len_fd,
            .level = linux.SOL.SOCKET,
            .type = linux.SCM.RIGHTS,
        };
        @memcpy(ctrl_buf[cmsg_hdr_aligned .. cmsg_hdr_aligned + @sizeOf(i32)], std.mem.asBytes(&unsealed_fd));
        const msg_hdr = linux.msghdr_const{
            .name = null,
            .namelen = 0,
            .iov = &iov,
            .iovlen = 1,
            .control = &ctrl_buf[0],
            .controllen = cmsg_space_fd,
            .flags = 0,
        };
        const send_rc = linux.sendmsg(sv[0], &msg_hdr, linux.MSG.NOSIGNAL);
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(send_rc));

        // Write corresponding OOL frame header to the ring.
        const hdr = ool.OolFrameHeader{
            .magic = ool.FRAME_MAGIC,
            .flags = ool.FRAME_FLAG_OOL_MEMFD,
            .payload_len = body.len,
        };
        try std.testing.expectEqual(@as(i32, 1), hajr_ring_write(c_ring, std.mem.asBytes(&hdr).ptr, @sizeOf(ool.OolFrameHeader)));

        try std.testing.expectEqual(@as(i32, -3), hajr_ipc_recv_with_ool(c_ring, sv[1], &out_msg));
    }
}

/// Zig 0.17 removed `std.fmt.bufPrintZ`; format with a trailing NUL.
fn bufPrintZ(buf: []u8, comptime fmt: []const u8, args: anytype) ![:0]u8 {
    const s = try std.fmt.bufPrint(buf, fmt, args);
    if (s.len >= buf.len) return error.NoSpaceLeft;
    buf[s.len] = 0;
    return buf[0..s.len :0]; // RULE-06-OK: s.len < buf.len checked above
}
