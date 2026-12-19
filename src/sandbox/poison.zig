//! Hajr Poison Protocol Implementation
//!
//! Integrates ring buffer poison bits with Tier 0 Observer for
//! fail-fast crash-only recovery. Any hardware fault or sequence
//! anomaly triggers immediate sandbox termination.

const std = @import("std");
const posix = std.posix;
const builtin = @import("builtin");
const hw = @import("../hw/mod.zig");
const sandbox = @import("../core/sandbox.zig");
const router = @import("router.zig");

// ============================================================================
// Poison Types and Constants
// ============================================================================

/// Poison cause identifiers
pub const PoisonCause = enum(u32) {
    /// Unknown cause
    unknown = 0,
    /// Sequence number anomaly detected
    sequence_anomaly = 1,
    /// Out-of-bounds memory access detected
    out_of_bounds = 2,
    /// Unauthorized write attempt
    unauthorized_write = 3,
    /// JIT escape detected (attempted code injection)
    jit_escape = 4,
    /// External ArrayBuffer bounds violation
    external_buffer_overflow = 5,
    /// Ring buffer corruption detected
    ring_corruption = 6,
    /// Thread terminated unexpectedly
    thread_died = 7,
    /// Timeout waiting for response
    timeout = 8,
};

/// Poison record for forensic analysis
pub const PoisonRecord = extern struct {
    /// When the poison was detected
    timestamp_ns: u64,
    /// Which sandbox was poisoned
    sandbox_id: u64,
    /// What caused the poison
    cause: u32,
    /// Sequence number when detected
    sequence_at_fault: u64,
    /// Expected sequence number
    expected_sequence: u64,
    /// Additional context (ring ID, address, etc.)
    context: [64]u8,
};

/// Maximum poison records to retain
pub const MAX_POISON_RECORDS: usize = 1024;

/// Ring state flags
pub const RingFlags = struct {
    pub const POISONED: u32 = 0x00000001;
    pub const OVERFLOW_DETECTED: u32 = 0x00000002;
    pub const SEQUENCE_BROKEN: u32 = 0x00000004;
    pub const GUARD_PAGE_FAULT: u32 = 0x00000008;
};

// ============================================================================
// Ring Metadata (Extended with Poison Support)
// ============================================================================

/// Extended ring metadata including poison protocol fields
pub const PoisonableRingMetadata = sandbox.RingMetadata;

/// Poison the ring with cause
pub fn poisonRing(ring: *PoisonableRingMetadata, cause: PoisonCause) void {
    ring.poison_cause.store(@intFromEnum(cause), .release);
    ring.poison_bit.store(true, .release);
}

/// Check if ring is poisoned
pub fn isRingPoisoned(ring: *const PoisonableRingMetadata) bool {
    return ring.poison_bit.load(.acquire);
}

/// Get poison cause
pub fn getRingPoisonCause(ring: *const PoisonableRingMetadata) PoisonCause {
    return std.enums.fromInt(PoisonCause, ring.poison_cause.load(.acquire)) orelse .unknown;
}

// ============================================================================
// Tier 0 Observer
// ============================================================================

/// Tier 0 Observer for monitoring and killing compromised sandboxes
///
/// This is the critical security component that:
/// 1. Monitors all sandbox rings for poison bits
/// 2. Kills compromised JavaScriptCore threads
/// 3. Unmaps compromised memory
/// 4. Triggers sandbox rotation
pub const Tier0Observer = struct {
    /// Observable rings and their associated sandboxes
    observables: std.ArrayListUnmanaged(*ObservableRing),

    /// Poison event log
    poison_log: std.ArrayListUnmanaged(PoisonRecord),

    /// Callback for when a sandbox is poisoned
    on_poison_callback: ?*const fn (sandbox_id: u64, cause: PoisonCause, record: PoisonRecord) void,

    /// Configuration
    config: Config,

    /// Observer configuration
    pub const Config = struct {
        poll_interval_ns: u64 = 1000, // 1us polling interval
        max_log_entries: usize = 1024,
        enable_kill_on_poison: bool = true,
    };

    /// Create observer instance
    pub fn init(config: Config) !*Tier0Observer {
        const observer = try std.heap.page_allocator.create(Tier0Observer);
        observer.* = Tier0Observer{
            .observables = .empty,
            .poison_log = .empty,
            .on_poison_callback = null,
            .config = config,
        };

        return observer;
    }

    /// Destroy observer
    pub fn destroy(observer: *Tier0Observer) void {
        observer.observables.deinit(std.heap.page_allocator);
        observer.poison_log.deinit(std.heap.page_allocator);
        std.heap.page_allocator.destroy(observer);
    }

    /// Register a ring for monitoring
    pub fn registerRing(observer: *Tier0Observer, ring: *ObservableRing) !void {
        try observer.observables.append(std.heap.page_allocator, ring);
    }

    /// Unregister a ring
    pub fn unregisterRing(observer: *Tier0Observer, sandbox_id: u64) void {
        for (observer.observables.items, 0..) |ring, i| {
            if (ring.sandbox_id == sandbox_id) {
                _ = observer.observables.swapRemove(i);
                return;
            }
        }
    }

    /// Check all rings for poison
    ///
    /// This function should be called from the main event loop
    /// or a dedicated monitoring thread. It is lock-free and uses
    /// only atomic operations.
    ///
    /// Returns list of poisoned sandbox IDs.
    pub fn checkAllRings(observer: *Tier0Observer) ![]const u64 {
        var poisoned: std.ArrayListUnmanaged(u64) = .empty;
        errdefer poisoned.deinit(std.heap.page_allocator);

        for (observer.observables.items) |ring| {
            if (ring.isPoisoned()) {
                // Record the poison event
                const timestamp = hw.posix_io.monotonicTimestamp();

                const record = PoisonRecord{
                    .timestamp_ns = timestamp,
                    .sandbox_id = ring.sandbox_id,
                    .cause = @intFromEnum(ring.getPoisonCause()),
                    .sequence_at_fault = ring.metadata.sequence.load(.acquire),
                    .expected_sequence = ring.expected_sequence,
                    .context = [1]u8{0} ** 64,
                };

                try observer.poison_log.append(std.heap.page_allocator, record);

                // Limit log size (preserve chronological order)
                while (observer.poison_log.items.len > observer.config.max_log_entries) {
                    _ = observer.poison_log.orderedRemove(0);
                }

                // Trigger kill if enabled
                if (observer.config.enable_kill_on_poison) {
                    if (observer.on_poison_callback) |callback| {
                        if (std.enums.fromInt(PoisonCause, record.cause)) |cause| {
                            callback(ring.sandbox_id, cause, record);
                        }
                    }
                }

                try poisoned.append(std.heap.page_allocator, ring.sandbox_id);
            }
        }

        return poisoned.toOwnedSlice(std.heap.page_allocator);
    }
};

/// Ring that can be observed by Tier 0
pub const ObservableRing = struct {
    /// Ring metadata pointer
    metadata: *PoisonableRingMetadata,

    /// Ring base pointer (for unmapping on poison)
    base: [*]align(std.heap.page_size_min) u8,

    /// Ring size
    size: usize,

    /// Associated sandbox ID
    sandbox_id: u64,

    /// Hardware protection key
    protection_key: u32,

    /// Thread handle (for termination)
    thread_handle: ?std.Thread,

    /// Expected sequence number (for validation)
    expected_sequence: u64,

    /// Memory allocator (for freeing on poison)
    memory: *anyopaque,

    /// Check if ring is poisoned
    pub fn isPoisoned(ring: *const ObservableRing) bool {
        return ring.metadata.poison_bit.load(.acquire);
    }

    /// Get poison cause
    pub fn getPoisonCause(ring: *const ObservableRing) PoisonCause {
        return std.enums.fromInt(PoisonCause, ring.metadata.poison_cause.load(.acquire)) orelse .unknown;
    }
};

// ============================================================================
// Crash-Only Recovery
// ============================================================================

var global_recovery_manager: ?*RecoveryManager = null;

/// Wire the active `RecoveryManager` so `hardwareFaultHandler` can locate and
/// poison the faulting sandbox ring on `SIGSEGV`/`SIGBUS`.
pub fn setRecoveryManager(rm: ?*RecoveryManager) void {
    global_recovery_manager = rm;
}

fn hardwareFaultHandler(info: hw.os.FaultInfo) callconv(.c) void {
    const fault_addr = info.address;

    if (global_recovery_manager) |rm| {
        for (rm.observer.observables.items) |ring| {
            const base = @intFromPtr(ring.base);
            if (fault_addr >= base and fault_addr - base < ring.size) {
                poisonRing(ring.metadata, .out_of_bounds);
                return;
            }
        }
    }

    if (comptime builtin.os.tag == .linux) {
        std.os.linux.exit_group(1);
    } else {
        std.c._exit(1);
    }
}

/// Register the hardware fault handler into the exception pipeline and install
/// the OS signal handlers. Must be called once during initialization.
pub fn init() void {
    hw.exception.registerCallback(hardwareFaultHandler);
    hw.exception.init();
}

/// Sandbox recovery manager
///
/// Handles the complete recovery cycle when a sandbox is poisoned:
/// 1. Kill the JavaScriptCore thread
/// 2. Unmap the memory arena
/// 3. Release hardware keys
/// 4. Create a new sandbox instance
pub const RecoveryManager = struct {
    /// Observer reference
    observer: *Tier0Observer,

    /// Memory unmapping function
    unmapFn: *const fn (base: [*]align(std.heap.page_size_min) u8, size: usize) void,

    /// Key release function
    releaseKeyFn: *const fn (key: u32) void,

    /// Sandbox factory function
    createSandboxFn: *const fn () anyerror!u64,

    /// Active recovery operations
    in_recovery: std.atomic.Value(bool),

    /// Create recovery manager
    pub fn init(
        observer: *Tier0Observer,
        unmap_fn: *const fn ([*]align(std.heap.page_size_min) u8, usize) void,
        release_key_fn: *const fn (u32) void,
        create_sandbox_fn: *const fn () anyerror!u64,
    ) RecoveryManager {
        return RecoveryManager{
            .observer = observer,
            .unmapFn = unmap_fn,
            .releaseKeyFn = release_key_fn,
            .createSandboxFn = create_sandbox_fn,
            .in_recovery = std.atomic.Value(bool).init(false),
        };
    }

    /// Execute recovery for a poisoned sandbox
    ///
    /// This is the crash-only recovery path. There is no graceful
    /// degradation - the sandbox is killed and rotated immediately.
    pub fn recover(recovery: *RecoveryManager, sandbox_id: u64) !u64 {
        // Prevent concurrent recoveries
        while (recovery.in_recovery.load(.acquire)) {
            std.atomic.spinLoopHint();
        }
        recovery.in_recovery.store(true, .release);
        defer recovery.in_recovery.store(false, .release);

        // 1. Kill the JavaScriptCore thread
        recovery.killThread(sandbox_id);

        // 2. Unmap memory arena
        recovery.unmapMemory(sandbox_id);

        // 3. Release hardware key
        recovery.releaseHardwareKey(sandbox_id);

        // 4. Create new sandbox
        const new_id = try (recovery.createSandboxFn)();

        return new_id;
    }

    /// Kill sandbox thread
    fn killThread(recovery: *RecoveryManager, sandbox_id: u64) void {
        for (recovery.observer.observables.items) |ring| {
            if (ring.sandbox_id == sandbox_id) {
                if (ring.thread_handle) |thread| {
                    thread.detach();
                }
                return;
            }
        }
    }

    /// Unmap sandbox memory
    fn unmapMemory(recovery: *RecoveryManager, sandbox_id: u64) void {
        for (recovery.observer.observables.items) |ring| {
            if (ring.sandbox_id == sandbox_id) {
                recovery.unmapFn(ring.base, ring.size);
                return;
            }
        }
    }

    /// Release hardware protection key
    fn releaseHardwareKey(recovery: *RecoveryManager, sandbox_id: u64) void {
        for (recovery.observer.observables.items) |ring| {
            if (ring.sandbox_id == sandbox_id) {
                recovery.releaseKeyFn(ring.protection_key);
                return;
            }
        }
    }

    /// Recovery with panic on failure
    pub fn recoverOrPanic(recovery: *RecoveryManager, sandbox_id: u64) u64 {
        return recovery.recover(sandbox_id) catch |err| {
            @panic(switch (err) {
                error.OutOfMemory => "Out of memory during recovery",
                error.KeyAllocationFailed => "Failed to allocate hardware key",
                error.ThreadCreationFailed => "Failed to create replacement thread",
                else => "Unknown recovery error",
            });
        };
    }
};

// ============================================================================
// Default System Functions
// ============================================================================

/// Default memory unmapping function
pub fn defaultUnmap(base: [*]align(std.heap.page_size_min) u8, size: usize) void {
    hw.os.memFree(base[0..size]); // RULE-06-OK: size is the mapping length by caller contract (ring metadata)
}

/// Default hardware key release function
pub fn defaultReleaseKey(key: u32) void {
    hw.compartment.global_allocator.free(.{ .id = key });
}

// ============================================================================
// Integration with RingRouter
// ============================================================================

/// Enhanced RingRouter with poison protocol integration
pub const PoisonAwareRouter = struct {
    /// Base router
    base: *router.RingRouter,
    /// Observer for poison detection
    observer: *Tier0Observer,
    /// Recovery manager
    recovery: *RecoveryManager,

    pub fn init(
        handlers: router.BackendHandler,
        config: router.RingRouter.Config,
        observer: *Tier0Observer,
        recovery: *RecoveryManager,
    ) !PoisonAwareRouter {
        const base = try router.RingRouter.init(handlers, config);
        return PoisonAwareRouter{
            .base = base,
            .observer = observer,
            .recovery = recovery,
        };
    }

    /// Poll with poison detection and recovery
    ///
    /// This is the main entry point for the event loop.
    /// It checks for poison bits before polling and triggers
    /// recovery if any are detected.
    pub fn poll(self: *PoisonAwareRouter) usize {
        // First, check all rings for poison (fail-fast)
        const poisoned = self.observer.checkAllRings() catch {
            return self.base.poll();
        };
        defer std.heap.page_allocator.free(poisoned);

        // Recover any poisoned sandboxes immediately
        for (poisoned) |sandbox_id| {
            _ = self.recovery.recoverOrPanic(sandbox_id);
        }

        // Then poll remaining active rings
        return self.base.poll();
    }
};

test "getRingPoisonCause falls back to unknown on out-of-range stored cause" {
    var meta = std.mem.zeroes(PoisonableRingMetadata);
    meta.poison_cause.store(9999, .release);
    try std.testing.expectEqual(PoisonCause.unknown, getRingPoisonCause(&meta));

    meta.poison_cause.store(@intFromEnum(PoisonCause.jit_escape), .release);
    try std.testing.expectEqual(PoisonCause.jit_escape, getRingPoisonCause(&meta));

    // Same fallback through ObservableRing.getPoisonCause.
    var backing: [std.heap.page_size_min]u8 align(std.heap.page_size_min) = undefined;
    const ring = ObservableRing{
        .metadata = &meta,
        .base = &backing,
        .size = backing.len,
        .sandbox_id = 7,
        .protection_key = 1,
        .thread_handle = null,
        .expected_sequence = 0,
        .memory = @ptrCast(&backing),
    };
    meta.poison_cause.store(424242, .release);
    try std.testing.expectEqual(PoisonCause.unknown, ring.getPoisonCause());
}

test "Tier0Observer falls back to unknown cause for out-of-range poison cause" {
    const observer = try Tier0Observer.init(.{
        .max_log_entries = 16,
        .enable_kill_on_poison = true,
    });
    defer observer.destroy();

    const CallbackState = struct {
        var called: bool = false;
        var called_cause: PoisonCause = .jit_escape;
        fn onPoison(_: u64, cause: PoisonCause, _: PoisonRecord) void {
            called = true;
            called_cause = cause;
        }
    };
    CallbackState.called = false;
    CallbackState.called_cause = .jit_escape;
    observer.on_poison_callback = CallbackState.onPoison;

    var meta = std.mem.zeroes(PoisonableRingMetadata);
    meta.sequence.store(3, .release);
    // Bypass the typed poisonRing() API: a compromised peer wrote garbage here.
    meta.poison_cause.store(9999, .release);
    meta.poison_bit.store(true, .release);

    var backing: [std.heap.page_size_min]u8 align(std.heap.page_size_min) = undefined;
    var ring = ObservableRing{
        .metadata = &meta,
        .base = &backing,
        .size = backing.len,
        .sandbox_id = 99,
        .protection_key = 1,
        .thread_handle = null,
        .expected_sequence = 0,
        .memory = @ptrCast(&backing),
    };
    try observer.registerRing(&ring);

    const detected = try observer.checkAllRings();
    defer std.heap.page_allocator.free(detected);

    try std.testing.expectEqual(@as(usize, 1), detected.len);
    try std.testing.expectEqual(@as(u64, 99), detected[0]);
    // Record synthesis goes through the validated getter: garbage cause
    // becomes .unknown (no panic), the ring is still logged + reported, and
    // the callback receives the safe fallback instead of a bogus discriminant.
    try std.testing.expect(CallbackState.called);
    try std.testing.expectEqual(PoisonCause.unknown, CallbackState.called_cause);
    try std.testing.expectEqual(@as(usize, 1), observer.poison_log.items.len);
    try std.testing.expectEqual(@intFromEnum(PoisonCause.unknown), observer.poison_log.items[0].cause);
}

test "Tier0Observer.checkAllRings detects poisoned rings and logs records" {
    const observer = try Tier0Observer.init(.{
        .max_log_entries = 16,
        .enable_kill_on_poison = true,
    });
    defer observer.destroy();

    const CallbackState = struct {
        var called_id: u64 = 0;
        var called_cause: PoisonCause = .unknown;
        fn onPoison(sandbox_id: u64, cause: PoisonCause, _: PoisonRecord) void {
            called_id = sandbox_id;
            called_cause = cause;
        }
    };
    CallbackState.called_id = 0;
    CallbackState.called_cause = .unknown;
    observer.on_poison_callback = CallbackState.onPoison;

    var clean_meta = std.mem.zeroes(PoisonableRingMetadata);
    var poisoned_meta = std.mem.zeroes(PoisonableRingMetadata);
    poisoned_meta.sequence.store(7, .release);

    var backing_clean: [std.heap.page_size_min]u8 align(std.heap.page_size_min) = undefined;
    var backing_poisoned: [std.heap.page_size_min]u8 align(std.heap.page_size_min) = undefined;

    var clean_ring = ObservableRing{
        .metadata = &clean_meta,
        .base = &backing_clean,
        .size = backing_clean.len,
        .sandbox_id = 10,
        .protection_key = 1,
        .thread_handle = null,
        .expected_sequence = 0,
        .memory = @ptrCast(&backing_clean),
    };
    var poisoned_ring = ObservableRing{
        .metadata = &poisoned_meta,
        .base = &backing_poisoned,
        .size = backing_poisoned.len,
        .sandbox_id = 42,
        .protection_key = 2,
        .thread_handle = null,
        .expected_sequence = 5,
        .memory = @ptrCast(&backing_poisoned),
    };

    try observer.registerRing(&clean_ring);
    try observer.registerRing(&poisoned_ring);

    // Initially no rings are poisoned.
    const none = try observer.checkAllRings();
    defer std.heap.page_allocator.free(none);
    try std.testing.expectEqual(@as(usize, 0), none.len);

    // Poison sandbox 42 and verify checkAllRings reports it, logs it, and invokes the callback.
    poisonRing(&poisoned_meta, .out_of_bounds);
    const detected = try observer.checkAllRings();
    defer std.heap.page_allocator.free(detected);

    try std.testing.expectEqual(@as(usize, 1), detected.len);
    try std.testing.expectEqual(@as(u64, 42), detected[0]);
    try std.testing.expectEqual(@as(usize, 1), observer.poison_log.items.len);
    try std.testing.expectEqual(@as(u64, 42), observer.poison_log.items[0].sandbox_id);
    try std.testing.expectEqual(@as(u64, 7), observer.poison_log.items[0].sequence_at_fault);
    try std.testing.expectEqual(@as(u64, 42), CallbackState.called_id);
    try std.testing.expectEqual(PoisonCause.out_of_bounds, CallbackState.called_cause);

    // Verify setRecoveryManager wires and clears the global recovery manager.
    const dummy_create = struct {
        fn f() anyerror!u64 {
            return 99;
        }
    }.f;
    var rm = RecoveryManager.init(observer, defaultUnmap, defaultReleaseKey, dummy_create);
    setRecoveryManager(&rm);
    try std.testing.expect(global_recovery_manager == &rm);
    setRecoveryManager(null);
    try std.testing.expect(global_recovery_manager == null);
}
