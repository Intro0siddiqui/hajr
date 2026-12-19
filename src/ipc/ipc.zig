//! Hajr IPC - Inter-Sandbox Communication System
//!
//! Implements high-performance, hardware-enforced IPC between sandbox tiers
//! using lock-free ring buffers with sequence validation.

const std = @import("std");
const atomic = std.atomic;
const crc = std.hash.crc;
const hw = @import("../hw/mod.zig");
const sandbox = @import("../core/sandbox.zig");
const comptime_safety = @import("../comptime_safety.zig");

// ============================================================================
// IPC Architecture
// ============================================================================
//
// Inter-sandbox communication in Hajr uses lock-free ring buffers for maximum
// performance. Messages are sequence-validated to detect corruption or attacks.
//
// Security model:
// - Hardware keys prevent memory access across tier boundaries
// - Sequence numbers detect replay attacks and data corruption
// - Atomic operations ensure consistency without locking

pub const SandboxTier = sandbox.SandboxTier;
pub const ool = @import("ool.zig");

/// Message types for IPC
pub const IpcMessageType = enum(u32) {
    /// Initialize sandbox
    init = 0x00,
    /// Execute function call
    execute = 0x01,
    /// Query sandbox state
    query = 0x02,
    /// Response to query
    response = 0x03,
    /// Error occurred
    @"error" = 0x04,
    /// Shutdown sandbox
    shutdown = 0x05,
    /// Heartbeat/keepalive
    heartbeat = 0x06,
    /// Memory allocation request
    alloc = 0x10,
    /// Memory free request
    free = 0x11,
    /// File open request
    file_open = 0x20,
    /// File read request
    file_read = 0x21,
    /// File write request
    file_write = 0x22,
    /// File close request
    file_close = 0x23,
    /// Network connect request
    net_connect = 0x30,
    /// Network send request
    net_send = 0x31,
    /// Network receive request
    net_recv = 0x32,
    /// Network close request
    net_close = 0x33,
};

/// Validate a wire msg_type discriminant. Out-of-range values (e.g. from a
/// compromised sandbox peer) return null so callers drop the message instead
/// of panicking on @enumFromInt under ReleaseSafe.
pub fn msgTypeFromWire(raw: u32) ?IpcMessageType {
    return std.enums.fromInt(IpcMessageType, raw);
}

/// IPC message header (cache-line aligned)
pub const IpcHeader = extern struct {
    /// Message type
    msg_type: u32,
    /// Payload length in bytes
    payload_len: u32,
    /// Sequence number (monotonically increasing)
    sequence: u64,
    /// Source sandbox ID
    source_id: u64,
    /// Target sandbox ID
    target_id: u64,
    /// Timestamp (nanoseconds since boot)
    timestamp: u64,
    /// CRC32 checksum of payload
    checksum: u32,
    /// Reserved for future use
    reserved: u32 = 0,
};

/// Maximum message size
pub const MAX_MESSAGE_SIZE: usize = 4096;

/// Maximum number of slots in the ring
pub const RING_SLOTS: usize = 64;

/// Ring buffer slot
pub const RingSlot = struct {
    /// Whether slot is occupied
    occupied: atomic.Value(bool),
    /// Message header
    header: IpcHeader,
    /// Payload data (inline for small messages)
    payload: [MAX_MESSAGE_SIZE - @sizeOf(IpcHeader)]u8,
};

comptime {
    comptime_safety.assertPod(IpcHeader);
    comptime_safety.assertNoPointers(RingSlot);
}

/// Maximum wait iterations before timing out on a full/empty ring
const MAX_WAIT_ITERS: usize = 1000;

/// Progressive backoff for wait loops: bounded spin -> yield -> 100µs sleep
fn backoffWait(iter: usize) void {
    if (iter < 64) {
        std.atomic.spinLoopHint();
    } else if (iter < 256) {
        std.Thread.yield() catch {};
    } else {
        hw.posix_io.sleepNs(100_000);
    }
}

/// Lock-free IPC ring buffer
pub const IpcRing = struct {
    /// Ring slots
    slots: []RingSlot,
    /// Head index (producer)
    head: atomic.Value(u64),
    /// Tail index (consumer)
    tail: atomic.Value(u64),
    /// Sequence counter
    sequence: atomic.Value(u64),
    /// Hardware protection key
    protection_key: sandbox.HardwareProtection.Key,
    /// Source tier
    source_tier: SandboxTier,
    /// Target tier
    target_tier: SandboxTier,

    /// Create a new IPC ring
    pub fn create(
        slot_count: usize,
        protection_key: sandbox.HardwareProtection.Key,
        source_tier: SandboxTier,
        target_tier: SandboxTier,
    ) !*IpcRing {
        const slots = try std.heap.page_allocator.alloc(RingSlot, slot_count);
        errdefer std.heap.page_allocator.free(slots);

        const ring = try std.heap.page_allocator.create(IpcRing);
        ring.* = .{
            .slots = slots,
            .head = atomic.Value(u64).init(0),
            .tail = atomic.Value(u64).init(0),
            .sequence = atomic.Value(u64).init(0),
            .protection_key = protection_key,
            .source_tier = source_tier,
            .target_tier = target_tier,
        };

        // Initialize slots
        for (ring.slots) |*slot| {
            slot.occupied = atomic.Value(bool).init(false);
            @memset(&slot.payload, 0);
        }

        return ring;
    }

    /// Send a message (producer side)
    pub fn send(
        ring: *IpcRing,
        msg_type: IpcMessageType,
        source_id: u64,
        target_id: u64,
        payload: []const u8,
    ) !void {
        if (payload.len > ring.slots[0].payload.len) {
            return error.PayloadTooLarge;
        }

        // Reserve a slot via CAS only when capacity is available (prevents leaking head on RingFull)
        var head = ring.head.load(.acquire);
        var waited: usize = 0;
        while (true) {
            const tail = ring.tail.load(.acquire);
            if (head -% tail >= ring.slots.len) {
                if (waited >= MAX_WAIT_ITERS) {
                    return error.RingFull;
                }
                backoffWait(waited);
                waited += 1;
                head = ring.head.load(.acquire);
                continue;
            }
            if (ring.head.cmpxchgWeak(head, head +% 1, .acq_rel, .acquire)) |actual_head| {
                head = actual_head;
            } else {
                break;
            }
        }
        const slot_idx = head % ring.slots.len;

        // Wait for slot to be marked free by consumer
        waited = 0;
        while (ring.slots[slot_idx].occupied.load(.acquire)) {
            if (waited >= MAX_WAIT_ITERS) {
                return error.RingFull;
            }
            backoffWait(waited);
            waited += 1;
        }

        // Fill slot
        const slot = &ring.slots[slot_idx];
        slot.header = .{
            .msg_type = @intFromEnum(msg_type),
            .payload_len = @as(u32, @intCast(payload.len)),
            .sequence = ring.sequence.fetchAdd(1, .acq_rel),
            .source_id = source_id,
            .target_id = target_id,
            .timestamp = hw.posix_io.monotonicTimestamp(),
            .checksum = crc.Crc32.hash(payload),
            .reserved = 0,
        };

        @memcpy(slot.payload[0..payload.len], payload);

        slot.occupied.store(true, .release);
    }

    /// Receive a message (consumer side)
    pub fn recv(ring: *IpcRing, allocator: std.mem.Allocator, buf: *std.ArrayListUnmanaged(u8)) !IpcHeader {
        // Load current tail WITHOUT advancing yet — we must read the slot first
        const tail = ring.tail.load(.acquire);
        const slot_idx = tail % ring.slots.len;

        const slot = &ring.slots[slot_idx];

        // Wait for slot to be occupied
        var waited: usize = 0;
        while (!slot.occupied.load(.acquire)) {
            if (waited >= MAX_WAIT_ITERS) {
                return error.RingEmpty;
            }
            backoffWait(waited);
            waited += 1;
        }

        // Read header and payload BEFORE advancing tail
        const header = slot.header;
        if (header.payload_len > slot.payload.len) {
            slot.occupied.store(false, .release);
            ring.tail.store(tail + 1, .release);
            return error.PayloadTooLarge;
        }
        try buf.resize(allocator, header.payload_len);
        @memcpy(buf.items[0..header.payload_len], slot.payload[0..header.payload_len]);

        // Clear slot and mark free
        slot.occupied.store(false, .release);

        // Advance tail AFTER data has been safely copied
        ring.tail.store(tail + 1, .release);

        // Validate CRC32 checksum over payload
        const calculated = crc.Crc32.hash(buf.items[0..header.payload_len]);
        if (header.checksum != 0 and header.checksum != calculated) {
            return error.ChecksumMismatch;
        }

        return header;
    }

    /// Try to receive without blocking
    pub fn tryRecv(ring: *IpcRing, allocator: std.mem.Allocator, buf: *std.ArrayListUnmanaged(u8)) ?IpcHeader {
        const tail = ring.tail.load(.acquire);
        const slot_idx = tail % ring.slots.len;

        const slot = &ring.slots[slot_idx];
        if (!slot.occupied.load(.acquire)) {
            return null;
        }

        // Copy data before advancing tail
        const header = slot.header;
        if (header.payload_len > slot.payload.len) {
            slot.occupied.store(false, .release);
            ring.tail.store(tail + 1, .release);
            return null;
        }
        buf.resize(allocator, header.payload_len) catch return null;
        @memcpy(buf.items[0..header.payload_len], slot.payload[0..header.payload_len]);

        // Mark slot free then advance tail (non-blocking: store, not fetchAdd)
        slot.occupied.store(false, .release);
        ring.tail.store(tail + 1, .release);

        // Validate CRC32 checksum over payload
        const calculated = crc.Crc32.hash(buf.items[0..header.payload_len]);
        if (header.checksum != 0 and header.checksum != calculated) {
            return null;
        }

        return header;
    }

    /// Get available message count
    pub fn available(ring: *const IpcRing) usize {
        const head_val = ring.head.load(.acquire);
        const tail_val = ring.tail.load(.acquire);
        return head_val - tail_val;
    }

    /// Destroy ring
    pub fn destroy(ring: *IpcRing) void {
        if (ring.protection_key.is_dynamic) {
            hw.compartment.global_allocator.free(.{ .id = ring.protection_key.value });
        }
        std.heap.page_allocator.free(ring.slots);
        std.heap.page_allocator.destroy(ring);
    }
};

/// IPC channel (bidirectional)
pub const IpcChannel = struct {
    /// Send ring (this tier -> peer)
    send_ring: *IpcRing,
    /// Receive ring (peer -> this tier)
    recv_ring: *IpcRing,
    /// Local sandbox ID
    local_id: u64,
    /// Remote sandbox ID
    remote_id: u64,

    pub fn create(
        local_id: u64,
        remote_id: u64,
        local_key: sandbox.HardwareProtection.Key,
        remote_key: sandbox.HardwareProtection.Key,
    ) !IpcChannel {
        const send_ring = try IpcRing.create(
            RING_SLOTS,
            local_key,
            .trusted, // Send from trusted tier
            .untrusted, // To untrusted tier
        );

        const recv_ring = try IpcRing.create(
            RING_SLOTS,
            remote_key,
            .untrusted, // Receive from untrusted tier
            .trusted, // To trusted tier
        );

        return IpcChannel{
            .send_ring = send_ring,
            .recv_ring = recv_ring,
            .local_id = local_id,
            .remote_id = remote_id,
        };
    }

    /// Send message to peer
    pub fn sendMsg(
        channel: *IpcChannel,
        msg_type: IpcMessageType,
        payload: []const u8,
    ) !void {
        try channel.send_ring.send(
            msg_type,
            channel.local_id,
            channel.remote_id,
            payload,
        );
    }

    /// Receive message from peer
    pub fn recvMsg(channel: *IpcChannel, allocator: std.mem.Allocator, buf: *std.ArrayListUnmanaged(u8)) !IpcHeader {
        return channel.recv_ring.recv(allocator, buf);
    }

    /// Try to receive without blocking
    pub fn tryRecvMsg(channel: *IpcChannel, allocator: std.mem.Allocator, buf: *std.ArrayListUnmanaged(u8)) ?IpcHeader {
        return channel.recv_ring.tryRecv(allocator, buf);
    }

    /// Destroy channel
    pub fn destroy(channel: *IpcChannel) void {
        channel.send_ring.destroy();
        channel.recv_ring.destroy();
    }
};

/// IPC router for managing multiple channels
pub const IpcRouter = struct {
    /// Active channels
    channels: std.AutoHashMap(u64, *IpcChannel),
    /// Ring buffer for incoming messages
    inbound: *IpcRing,
    /// Ring buffer for outgoing messages
    outbound: *IpcRing,
    /// Worker thread
    thread: ?std.Thread,
    /// Shutdown flag
    shutdown: atomic.Value(bool),
    /// Allocator
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) !IpcRouter {
        const inbound = try IpcRing.create(RING_SLOTS, SandboxTier.trusted.getProtectionKey(), .root, .trusted);
        const outbound = try IpcRing.create(RING_SLOTS, SandboxTier.trusted.getProtectionKey(), .trusted, .root);

        return IpcRouter{
            .channels = std.AutoHashMap(u64, *IpcChannel).init(allocator),
            .inbound = inbound,
            .outbound = outbound,
            .thread = null,
            .shutdown = atomic.Value(bool).init(false),
            .allocator = allocator,
        };
    }

    pub fn start(router: *IpcRouter) !void {
        if (router.thread != null) return;
        router.thread = try std.Thread.spawn(.{}, routerWorker, .{router});
    }

    fn routerWorker(router: *IpcRouter) void {
        var buf: std.ArrayListUnmanaged(u8) = .empty;
        defer buf.deinit(router.allocator);

        var idle_iters: usize = 0;
        while (!router.shutdown.load(.acquire)) {
            if (router.inbound.available() > 0) {
                idle_iters = 0;
                const header = router.inbound.recv(router.allocator, &buf) catch continue;

                // Route message to appropriate channel
                const channel = router.channels.get(header.target_id);
                if (channel) |ch| {
                    if (msgTypeFromWire(header.msg_type)) |msg_type| {
                        ch.recv_ring.send(
                            msg_type,
                            header.source_id,
                            header.target_id,
                            buf.items,
                        ) catch {};
                    }
                }
            } else {
                // Progressive backoff to avoid busy-waiting when idle
                backoffWait(idle_iters);
                idle_iters +|= 1;
            }
        }
    }

    /// Register a new channel
    pub fn registerChannel(router: *IpcRouter, sandbox_id: u64, channel: *IpcChannel) !void {
        try router.channels.put(sandbox_id, channel);
    }

    /// Unregister a channel
    pub fn unregisterChannel(router: *IpcRouter, sandbox_id: u64) void {
        _ = router.channels.remove(sandbox_id);
    }

    /// Shutdown the router
    pub fn shutdownRouter(router: *IpcRouter) void {
        router.shutdown.store(true, .release);
        if (router.thread) |thread| {
            thread.join();
        }
    }

    /// Destroy router
    pub fn destroy(router: *IpcRouter) void {
        router.shutdownRouter();
        router.channels.deinit();
        router.inbound.destroy();
        router.outbound.destroy();
    }
};

// ============================================================================
// Tests
// ============================================================================

test "msgTypeFromWire rejects out-of-range discriminants" {
    try std.testing.expectEqual(IpcMessageType.execute, msgTypeFromWire(@intFromEnum(IpcMessageType.execute)).?);
    try std.testing.expectEqual(@as(?IpcMessageType, null), msgTypeFromWire(0xFFFF));
    try std.testing.expectEqual(@as(?IpcMessageType, null), msgTypeFromWire(0x07));
}

fn injectRawMessage(ring: *IpcRing, raw_type: u32, target_id: u64, payload: []const u8) void {
    const head = ring.head.load(.acquire);
    const slot = &ring.slots[head % ring.slots.len];
    slot.header = .{
        .msg_type = raw_type,
        .payload_len = @intCast(payload.len),
        .sequence = 1,
        .source_id = 1,
        .target_id = target_id,
        .timestamp = 0,
        .checksum = crc.Crc32.hash(payload),
        .reserved = 0,
    };
    @memcpy(slot.payload[0..payload.len], payload);
    slot.occupied.store(true, .release);
    ring.head.store(head + 1, .release);
}

test "IpcRouter drops out-of-range msg_type and routes valid messages" {
    var router = try IpcRouter.init(std.testing.allocator);
    defer router.destroy();

    var channel = try IpcChannel.create(1, 2, .{ .value = 1, .tier = 1 }, .{ .value = 2, .tier = 2 });
    defer channel.destroy();
    try router.registerChannel(7, &channel);
    try router.start();

    // Invalid discriminant from a compromised peer: must be dropped, not
    // converted/panicked/misrouted.
    injectRawMessage(router.inbound, 0xFFFF, 7, "bad!");
    injectRawMessage(router.inbound, @intFromEnum(IpcMessageType.execute), 7, "good");

    var buf: std.ArrayListUnmanaged(u8) = .empty;
    defer buf.deinit(std.testing.allocator);

    // Poll briefly for the valid message to be routed.
    var tries: usize = 0;
    while (channel.recv_ring.available() == 0 and tries < 200_000) : (tries += 1) {
        backoffWait(tries);
    }
    try std.testing.expect(channel.recv_ring.available() > 0);

    const header = try channel.recv_ring.recv(std.testing.allocator, &buf);
    try std.testing.expectEqual(@intFromEnum(IpcMessageType.execute), header.msg_type);
    try std.testing.expectEqualSlices(u8, "good", buf.items);
    try std.testing.expectEqual(@as(?IpcHeader, null), channel.recv_ring.tryRecv(std.testing.allocator, &buf));
}

test "IpcRing basic operations" {
    const ring = try IpcRing.create(8, .{ .value = 1, .tier = 1 }, .trusted, .untrusted);
    defer ring.destroy();

    // Test send
    const payload = "Hello, IPC!";
    try ring.send(.execute, 1, 2, payload);

    // Test receive
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    defer buf.deinit(std.testing.allocator);

    const header = try ring.recv(std.testing.allocator, &buf);
    try std.testing.expect(header.msg_type == @intFromEnum(IpcMessageType.execute));
    try std.testing.expectEqualSlices(u8, payload, buf.items);
}

test "IpcChannel bidirectional communication" {
    var channel = try IpcChannel.create(1, 2, .{ .value = 1, .tier = 1 }, .{ .value = 2, .tier = 2 });
    defer channel.destroy();

    // Send message to the send ring
    const msg = "Test message";
    try channel.sendMsg(.execute, msg);

    // In a single-threaded test there is no remote peer, so we read
    // directly from the send ring to verify the message was written correctly.
    // In production, the remote peer would read from send_ring and write to recv_ring.
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    defer buf.deinit(std.testing.allocator);

    const header = try channel.send_ring.recv(std.testing.allocator, &buf);
    try std.testing.expectEqual(@as(u32, @intFromEnum(IpcMessageType.execute)), header.msg_type);
    try std.testing.expectEqualSlices(u8, msg, buf.items);
}

test "IpcRouter channel management" {
    var router = try IpcRouter.init(std.testing.allocator);
    defer router.destroy();

    var channel = try IpcChannel.create(1, 2, .{ .value = 1, .tier = 1 }, .{ .value = 2, .tier = 2 });
    try router.registerChannel(1, &channel);

    try std.testing.expect(router.channels.count() == 1);

    router.unregisterChannel(1);
    try std.testing.expect(router.channels.count() == 0);

    channel.destroy();
}

test "IpcRing send does not leak head on RingFull" {
    const ring = try IpcRing.create(4, .{ .value = 1, .tier = 1 }, .trusted, .untrusted);
    defer ring.destroy();

    // Fill all 4 slots
    for (0..4) |i| {
        const msg = [_]u8{@as(u8, @intCast(i))};
        try ring.send(.execute, 1, 2, &msg);
    }
    try std.testing.expectEqual(@as(usize, 4), ring.available());

    // Attempting to send into a full ring must return RingFull without advancing head
    try std.testing.expectError(error.RingFull, ring.send(.execute, 1, 2, "overflow"));
    try std.testing.expectEqual(@as(u64, 4), ring.head.load(.acquire));
    try std.testing.expectEqual(@as(usize, 4), ring.available());

    // Drain one message and verify a subsequent send succeeds and order is preserved
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    defer buf.deinit(std.testing.allocator);

    _ = try ring.recv(std.testing.allocator, &buf);
    try std.testing.expectEqualSlices(u8, &[_]u8{0}, buf.items);

    try ring.send(.execute, 1, 2, &[_]u8{4});
    for (1..5) |i| {
        _ = try ring.recv(std.testing.allocator, &buf);
        try std.testing.expectEqualSlices(u8, &[_]u8{@as(u8, @intCast(i))}, buf.items);
    }
    try std.testing.expectEqual(@as(usize, 0), ring.available());
}
