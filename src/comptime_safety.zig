//! Hajr Comptime Memory-Safety & Typestate Verification
//!
//! Zero-cost compile-time invariants and nominal typestates for Hajr's IPC,
//! scratch allocation, handle pools, and Linux `memfd` spillover boundaries:
//!
//! - `assertNoPointers(T)` / `hasPointers(T)`: recursively verifies no raw
//!   pointers, slices, optional pointers, or `std.mem.Allocator` values are
//!   reachable from `T`.
//! - `assertPod(T)` / `isPod(T)`: verifies plain-old-data wire/IPC layout
//!   (`extern`/`packed` struct or union, or primitive/array/vector, no pointers,
//!   `@sizeOf(T) > 0`).
//! - `assertNoEscapeReturn(Fn)` & `withScratch(arena, workFn, args)`:
//!   escape-proof scratch arena wrapper that statically forbids returning
//!   pointers or slices referencing arena-allocated memory before reset.
//! - `Handle(Tag)`: nominal generational handle (`index: u32`, `generation: u32`)
//!   preventing cross-pool mixups and raw-pointer dangling.
//! - `UnsealedMemfd` / `SealedMemfd`: distinct zero-cost nominal typestates
//!   requiring Linux `F_SEAL_SHRINK | F_SEAL_WRITE` verification before a
//!   descriptor can be treated as safe to `mmap`.

const std = @import("std");
const builtin = @import("builtin");

// ============================================================================
// Pointer-Reachability & POD Wire-Layout Verification
// ============================================================================

/// Recursively inspects `T` at comptime and returns an error diagnostic string
/// if any pointer (`*T`, `[*]T`, `[*c]T`, `[]T`, `?*anyopaque`), opaque/frame
/// type, or `std.mem.Allocator` is reachable from `T`. Returns `null` if `T`
/// is completely pointer-free.
fn pointerDiagnostic(comptime T: type) ?[]const u8 {
    if (T == std.mem.Allocator) {
        return "type 'std.mem.Allocator' is forbidden";
    }

    return switch (@typeInfo(T)) {
        .pointer => "pointer type '" ++ @typeName(T) ++ "' is forbidden",
        .optional => |opt| pointerDiagnostic(opt.child),
        .array => |arr| pointerDiagnostic(arr.child),
        .vector => |vec| pointerDiagnostic(vec.child),
        .error_union => |eu| pointerDiagnostic(eu.payload),
        .@"struct" => |st| {
            inline for (st.fields) |field| {
                if (comptime pointerDiagnostic(field.type)) |msg| {
                    return "field '" ++ field.name ++ "' in '" ++ @typeName(T) ++ "': " ++ msg;
                }
            }
            return null;
        },
        .@"union" => |un| {
            inline for (un.fields) |field| {
                if (comptime pointerDiagnostic(field.type)) |msg| {
                    return "union field '" ++ field.name ++ "' in '" ++ @typeName(T) ++ "': " ++ msg;
                }
            }
            return null;
        },
        .@"opaque" => "opaque type '" ++ @typeName(T) ++ "' is forbidden",
        .frame, .@"anyframe" => "async frame type '" ++ @typeName(T) ++ "' is forbidden",
        .void,
        .bool,
        .noreturn,
        .int,
        .float,
        .comptime_int,
        .comptime_float,
        .null,
        .undefined,
        .enum_literal,
        .@"enum",
        .error_set,
        .type,
        .@"fn",
        => null,
    };
}

/// Returns `true` at comptime if any pointer or `std.mem.Allocator` is
/// reachable from `T`.
pub fn hasPointers(comptime T: type) bool {
    return comptime pointerDiagnostic(T) != null;
}

/// Emits a `@compileError` if any pointer (`*T`, `[*]T`, `[*c]T`, `[]T`,
/// `?*anyopaque`) or `std.mem.Allocator` is reachable from `T`.
pub fn assertNoPointers(comptime T: type) void {
    if (comptime pointerDiagnostic(T)) |msg| {
        @compileError("comptime_safety.assertNoPointers failed: " ++ msg);
    }
}

/// Recursively inspects `T` at comptime and returns an error diagnostic string
/// if `T` is not a valid plain-old-data IPC/wire type.
fn podDiagnostic(comptime T: type) ?[]const u8 {
    if (comptime pointerDiagnostic(T)) |msg| {
        return msg;
    }

    if (@sizeOf(T) == 0) {
        return "type '" ++ @typeName(T) ++ "' is zero-sized (must have @sizeOf(T) > 0)";
    }

    return switch (@typeInfo(T)) {
        .bool, .int, .float, .@"enum" => null,
        .array => |arr| podDiagnostic(arr.child),
        .vector => |vec| podDiagnostic(vec.child),
        .@"struct" => |st| {
            if (st.layout != .@"extern" and st.layout != .@"packed") {
                return "struct '" ++ @typeName(T) ++ "' must have extern or packed layout for POD/wire use";
            }
            inline for (st.fields) |field| {
                if (comptime podDiagnostic(field.type)) |msg| {
                    return "field '" ++ field.name ++ "' in '" ++ @typeName(T) ++ "': " ++ msg;
                }
            }
            return null;
        },
        .@"union" => |un| {
            if (un.layout != .@"extern" and un.layout != .@"packed") {
                return "union '" ++ @typeName(T) ++ "' must have extern or packed layout for POD/wire use";
            }
            inline for (un.fields) |field| {
                if (comptime podDiagnostic(field.type)) |msg| {
                    return "union field '" ++ field.name ++ "' in '" ++ @typeName(T) ++ "': " ++ msg;
                }
            }
            return null;
        },
        else => "type '" ++ @typeName(T) ++ "' is not a valid POD/wire type",
    };
}

/// Returns `true` at comptime if `T` is a valid plain-old-data IPC/wire type
/// (`extern`/`packed` struct or union, or primitive/array/vector, no pointers,
/// `@sizeOf(T) > 0`).
pub fn isPod(comptime T: type) bool {
    return comptime podDiagnostic(T) == null;
}

/// Emits a `@compileError` if `T` is not a plain-old-data IPC/wire type
/// (`extern`/`packed` or primitive, no pointers, `@sizeOf(T) > 0`).
pub fn assertPod(comptime T: type) void {
    if (comptime podDiagnostic(T)) |msg| {
        @compileError("comptime_safety.assertPod failed: " ++ msg);
    }
}

// ============================================================================
// Escape-Proof Scratch Arena Wrapper
// ============================================================================

fn fnReturnType(comptime Fn: anytype) type {
    const FnType = if (@TypeOf(Fn) == type) Fn else @TypeOf(Fn);
    const info = @typeInfo(FnType);
    if (info != .@"fn") {
        @compileError("comptime_safety: expected a function or function type, got '" ++ @typeName(FnType) ++ "'");
    }
    return info.@"fn".return_type orelse
        @compileError("comptime_safety: function '" ++ @typeName(FnType) ++ "' has no concrete return type");
}

/// Returns `true` at comptime if the return type of `Fn` (unwrapping any error
/// union) contains a pointer or `std.mem.Allocator` that could escape a scratch
/// arena.
pub fn hasEscapeReturn(comptime Fn: anytype) bool {
    const Ret = fnReturnType(Fn);
    const Payload = switch (@typeInfo(Ret)) {
        .error_union => |eu| eu.payload,
        else => Ret,
    };
    return hasPointers(Payload);
}

/// Statically verifies that `Fn`'s return type (unwrapping any error union)
/// contains no pointers or `std.mem.Allocator`, guaranteeing no arena-backed
/// memory can escape a scratch scope.
pub fn assertNoEscapeReturn(comptime Fn: anytype) void {
    const Ret = fnReturnType(Fn);
    const Payload = switch (@typeInfo(Ret)) {
        .error_union => |eu| eu.payload,
        else => Ret,
    };
    assertNoPointers(Payload);
}

/// Executes `workFn(arena.allocator(), args...)` and resets `arena` with
/// `.retain_capacity` on return (including error paths).
///
/// Compile-time enforces `assertNoEscapeReturn(workFn)` so no pointer or slice
/// into scratch arena memory can escape past the reset boundary.
pub fn withScratch(
    arena: *std.heap.ArenaAllocator,
    comptime workFn: anytype,
    args: anytype,
) fnReturnType(workFn) {
    comptime assertNoEscapeReturn(workFn);
    defer _ = arena.reset(.retain_capacity);
    return @call(.auto, workFn, .{arena.allocator()} ++ args);
}

// ============================================================================
// Nominal Generational Handle
// ============================================================================

/// Nominal generational handle parameterized by a marker `Tag` type.
///
/// Distinct `Tag` types produce distinct nominal handle types (`Handle(A) != Handle(B)`),
/// preventing cross-pool mixups at compile time and ABA/use-after-free bugs via
/// the `generation` counter without exposing raw pointers.
pub fn Handle(comptime Tag: type) type {
    return extern struct {
        pub const TagType = Tag;
        pub const INVALID_INDEX: u32 = std.math.maxInt(u32);
        pub const INVALID: @This() = .{ .index = INVALID_INDEX, .generation = 0 };

        index: u32,
        generation: u32,

        pub fn init(index: u32, generation: u32) @This() {
            return .{ .index = index, .generation = generation };
        }

        pub fn isValid(self: @This()) bool {
            return self.index != INVALID_INDEX and self.generation != 0;
        }

        pub fn eql(self: @This(), other: @This()) bool {
            return self.index == other.index and self.generation == other.generation;
        }

        pub fn toU64(self: @This()) u64 {
            return (@as(u64, self.generation) << 32) | @as(u64, self.index);
        }

        pub fn fromU64(raw: u64) @This() {
            return .{
                .index = @truncate(raw),
                .generation = @truncate(raw >> 32),
            };
        }
    };
}

// ============================================================================
// Memfd Seal Typestate Wrappers
// ============================================================================

/// Linux `fcntl` commands and seal bitmasks for `memfd` verification.
pub const F_ADD_SEALS: usize = 1033;
pub const F_GET_SEALS: usize = 1034;
pub const F_SEAL_SEAL: usize = 0x0001;
pub const F_SEAL_SHRINK: usize = 0x0002;
pub const F_SEAL_GROW: usize = 0x0004;
pub const F_SEAL_WRITE: usize = 0x0008;
pub const REQUIRED_MEMFD_SEALS: usize = F_SEAL_SHRINK | F_SEAL_WRITE;

pub const MemfdSealError = error{
    InvalidFd,
    SealQueryFailed,
    Unsealed,
    UnsupportedPlatform,
};

/// Zero-cost typestate wrapper representing an unverified / unsealed `memfd`.
/// Cannot be passed to APIs requiring `SealedMemfd` without passing through
/// `SealedMemfd.verifySealed` (or `verifySealed`).
pub const UnsealedMemfd = struct {
    fd: i32,

    pub fn init(fd: i32) UnsealedMemfd {
        return .{ .fd = fd };
    }

    pub fn rawFd(self: UnsealedMemfd) i32 {
        return self.fd;
    }
};

/// Zero-cost typestate wrapper representing a `memfd` verified to carry at
/// least `F_SEAL_SHRINK | F_SEAL_WRITE` (preventing SIGBUS truncation DoS and
/// concurrent write TOCTOU when mapped read-only).
pub const SealedMemfd = struct {
    fd: i32,

    /// Verifies that `unsealed` carries `F_SEAL_SHRINK | F_SEAL_WRITE` via
    /// Linux `fcntl(fd, F_GET_SEALS)` and promotes it to `SealedMemfd`.
    pub fn verifySealed(unsealed: UnsealedMemfd) MemfdSealError!SealedMemfd {
        return fromVerifiedFd(unsealed.fd);
    }

    /// Verifies that a raw descriptor carries `F_SEAL_SHRINK | F_SEAL_WRITE`
    /// via Linux `fcntl(fd, F_GET_SEALS)` before wrapping it as `SealedMemfd`.
    pub fn fromVerifiedFd(fd: i32) MemfdSealError!SealedMemfd {
        if (fd < 0) return error.InvalidFd;
        if (comptime builtin.os.tag != .linux) {
            return error.UnsupportedPlatform;
        }
        const linux = std.os.linux;
        const rc = linux.syscall3(.fcntl, @as(usize, @intCast(fd)), F_GET_SEALS, 0);
        if (linux.errno(rc) != .SUCCESS) {
            return error.SealQueryFailed;
        }
        if ((rc & REQUIRED_MEMFD_SEALS) != REQUIRED_MEMFD_SEALS) {
            return error.Unsealed;
        }
        return .{ .fd = fd };
    }

    pub fn rawFd(self: SealedMemfd) i32 {
        return self.fd;
    }
};

/// Convenience top-level promoter from `UnsealedMemfd` to `SealedMemfd`.
pub fn verifySealed(unsealed: UnsealedMemfd) MemfdSealError!SealedMemfd {
    return SealedMemfd.verifySealed(unsealed);
}

comptime {
    assertNoPointers(UnsealedMemfd);
    assertNoPointers(SealedMemfd);
    if (@sizeOf(UnsealedMemfd) != @sizeOf(i32)) {
        @compileError("UnsealedMemfd must be zero-cost (same size as i32)");
    }
    if (@sizeOf(SealedMemfd) != @sizeOf(i32)) {
        @compileError("SealedMemfd must be zero-cost (same size as i32)");
    }
    if (UnsealedMemfd == SealedMemfd) {
        @compileError("UnsealedMemfd and SealedMemfd must be distinct nominal types");
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

test "assertNoPointers and hasPointers across composite types" {
    const PureStruct = struct {
        a: u32,
        b: [4]u64,
        c: ?u16,
        d: @Vector(4, f32),
        e: enum(u8) { x, y },
    };
    const PureUnion = union(enum) {
        int: u64,
        bytes: [8]u8,
    };
    const PureErrorUnion = error{Fail}!PureStruct;

    comptime {
        assertNoPointers(void);
        assertNoPointers(bool);
        assertNoPointers(u64);
        assertNoPointers(PureStruct);
        assertNoPointers(PureUnion);
        assertNoPointers(PureErrorUnion);
    }

    try std.testing.expect(!hasPointers(PureStruct));
    try std.testing.expect(!hasPointers(PureUnion));
    try std.testing.expect(!hasPointers(PureErrorUnion));

    // Direct pointers, slices, C pointers, optional opaque pointers, Allocator
    try std.testing.expect(hasPointers(*u8));
    try std.testing.expect(hasPointers([*]u8));
    try std.testing.expect(hasPointers([*c]u8));
    try std.testing.expect(hasPointers([]const u8));
    try std.testing.expect(hasPointers(?*anyopaque));
    try std.testing.expect(hasPointers(std.mem.Allocator));

    // Nested pointer reachability across structs, unions, optionals, arrays, error unions
    const NestedStructPtr = struct { inner: struct { slice: []const u8 } };
    const NestedUnionPtr = union(enum) { ok: u32, ptr: *u32 };
    const NestedArrayOptPtr = [2]?*const u8;
    const NestedErrPtr = error{Oops}![]u8;
    const NestedAllocStruct = struct { id: u64, alloc: std.mem.Allocator };

    try std.testing.expect(hasPointers(NestedStructPtr));
    try std.testing.expect(hasPointers(NestedUnionPtr));
    try std.testing.expect(hasPointers(NestedArrayOptPtr));
    try std.testing.expect(hasPointers(NestedErrPtr));
    try std.testing.expect(hasPointers(NestedAllocStruct));
}

test "assertPod and isPod for wire/IPC structs" {
    const WireHeader = extern struct {
        magic: u32,
        flags: u32,
        len: u64,
        tag: [8]u8,
    };
    const PackedFlags = packed struct(u32) {
        readable: bool,
        writable: bool,
        reserved: u30 = 0,
    };
    const ExternUnion = extern union {
        raw: u64,
        parts: [2]u32,
    };
    const AutoStruct = struct {
        a: u32,
        b: u64,
    };
    const ZeroSizedExtern = extern struct {};
    const ExternWithPtr = extern struct {
        len: u32,
        ptr: [*]const u8,
    };

    comptime {
        assertPod(u32);
        assertPod(WireHeader);
        assertPod(PackedFlags);
        assertPod(ExternUnion);
        assertPod([16]u8);
        assertPod(@Vector(4, u32));
    }

    try std.testing.expect(isPod(WireHeader));
    try std.testing.expect(isPod(PackedFlags));
    try std.testing.expect(isPod(ExternUnion));
    try std.testing.expect(!isPod(AutoStruct));
    try std.testing.expect(!isPod(ZeroSizedExtern));
    try std.testing.expect(!isPod(ExternWithPtr));
    try std.testing.expect(!isPod(?u32));
    try std.testing.expect(!isPod(void));
}

test "assertNoEscapeReturn and withScratch arena reset" {
    const helpers = struct {
        const Summary = struct {
            count: usize,
            checksum: u64,
        };

        fn sumScratch(alloc: std.mem.Allocator, n: usize) !Summary {
            const buf = try alloc.alloc(u64, n);
            var sum: u64 = 0;
            for (buf, 0..) |*slot, i| {
                slot.* = @as(u64, @intCast(i + 1));
                sum += slot.*;
            }
            return .{ .count = buf.len, .checksum = sum };
        }

        fn failingScratch(alloc: std.mem.Allocator, should_fail: bool) !u32 {
            _ = try alloc.alloc(u8, 128);
            if (should_fail) return error.OutOfMemory;
            return 42;
        }

        fn badEscapingSlice(alloc: std.mem.Allocator) ![]u8 {
            return alloc.alloc(u8, 16);
        }

        fn badEscapingPtr(alloc: std.mem.Allocator) *u8 {
            return alloc.create(u8) catch unreachable;
        }
    };

    comptime {
        assertNoEscapeReturn(helpers.sumScratch);
        assertNoEscapeReturn(helpers.failingScratch);
    }
    try std.testing.expect(!hasEscapeReturn(helpers.sumScratch));
    try std.testing.expect(hasEscapeReturn(helpers.badEscapingSlice));
    try std.testing.expect(hasEscapeReturn(helpers.badEscapingPtr));

    // Back the arena with a bounded 4 KiB fixed buffer: 32 iterations of 800-byte
    // scratch allocations (25.6 KiB cumulative) can only succeed if withScratch
    // resets the arena and retains capacity after every call (including errors).
    var backing: [4096]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&backing);
    var arena = std.heap.ArenaAllocator.init(fba.allocator());
    defer arena.deinit();

    for (0..32) |_| {
        const res = try withScratch(&arena, helpers.sumScratch, .{100});
        try std.testing.expectEqual(@as(usize, 100), res.count);
        try std.testing.expectEqual(@as(u64, 5050), res.checksum);
    }

    // Error path must also reset the arena cleanly without leaking backing memory.
    for (0..32) |_| {
        try std.testing.expectError(error.OutOfMemory, withScratch(&arena, helpers.failingScratch, .{true}));
    }

    // Subsequent reuse succeeds with retained capacity.
    const second = try withScratch(&arena, helpers.failingScratch, .{false});
    try std.testing.expectEqual(@as(u32, 42), second);
}

test "Handle nominal distinctness, POD layout, and generational semantics" {
    const SandboxTag = struct {};
    const RingTag = struct {};

    const SandboxHandle = Handle(SandboxTag);
    const RingHandle = Handle(RingTag);

    comptime {
        if (SandboxHandle == RingHandle) {
            @compileError("Handle(SandboxTag) and Handle(RingTag) must be distinct types");
        }
        if (@sizeOf(SandboxHandle) != 8) {
            @compileError("Handle must be 8 bytes");
        }
        assertPod(SandboxHandle);
        assertPod(RingHandle);
    }

    try std.testing.expect(!SandboxHandle.INVALID.isValid());
    const h1 = SandboxHandle.init(7, 1);
    const h2 = SandboxHandle.init(7, 2);
    const h1_copy = SandboxHandle.fromU64(h1.toU64());

    try std.testing.expect(h1.isValid());
    try std.testing.expect(h1.eql(h1_copy));
    try std.testing.expect(!h1.eql(h2));
    try std.testing.expectEqual(@as(u32, 7), h1_copy.index);
    try std.testing.expectEqual(@as(u32, 1), h1_copy.generation);
}

test "UnsealedMemfd and SealedMemfd typestate enforcement" {
    try std.testing.expectError(error.InvalidFd, SealedMemfd.verifySealed(UnsealedMemfd.init(-1)));
    try std.testing.expectError(error.InvalidFd, SealedMemfd.fromVerifiedFd(-42));

    if (comptime builtin.os.tag != .linux) return;

    const linux = std.os.linux;
    const name: [*:0]const u8 = "hajr-typestate-test";
    const flags: usize = linux.MFD.CLOEXEC | linux.MFD.ALLOW_SEALING;
    const fd_rc = linux.syscall2(.memfd_create, @intFromPtr(name), flags);
    if (linux.errno(fd_rc) != .SUCCESS) return error.SkipZigTest;
    const fd: i32 = @intCast(fd_rc);
    defer _ = std.posix.system.close(fd);

    const unsealed = UnsealedMemfd.init(fd);
    try std.testing.expectEqual(fd, unsealed.rawFd());

    // Unsealed memfd must be rejected.
    try std.testing.expectError(error.Unsealed, verifySealed(unsealed));

    // Partial seal (only F_SEAL_SHRINK, missing F_SEAL_WRITE) must still be rejected.
    const partial_rc = linux.syscall3(.fcntl, @as(usize, @intCast(fd)), F_ADD_SEALS, F_SEAL_SHRINK);
    if (linux.errno(partial_rc) != .SUCCESS) return error.SkipZigTest;
    try std.testing.expectError(error.Unsealed, SealedMemfd.verifySealed(unsealed));

    // Adding F_SEAL_WRITE satisfies REQUIRED_MEMFD_SEALS and promotes to SealedMemfd.
    const full_rc = linux.syscall3(.fcntl, @as(usize, @intCast(fd)), F_ADD_SEALS, F_SEAL_WRITE);
    if (linux.errno(full_rc) != .SUCCESS) return error.SkipZigTest;

    const sealed = try verifySealed(unsealed);
    try std.testing.expectEqual(fd, sealed.rawFd());

    const sealed2 = try SealedMemfd.fromVerifiedFd(fd);
    try std.testing.expectEqual(fd, sealed2.rawFd());
}
