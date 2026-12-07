pub const sandbox = @import("core/sandbox.zig");
pub const hw = @import("hw/mod.zig");
pub const ipc = @import("ipc/ipc.zig");
pub const ool = @import("ipc/ool.zig");
pub const comptime_safety = @import("comptime_safety.zig");
pub const sandbox_rt = struct {
    pub const memory = @import("sandbox/memory.zig");
    pub const router = @import("sandbox/router.zig");
    pub const poison = @import("sandbox/poison.zig");
    pub const system = @import("sandbox/system.zig");
};
pub const bindings = @import("sandbox/bindings.zig");
pub const lockdown = @import("sandbox/lockdown.zig");

test {
    _ = @import("comptime_safety.zig");
    _ = @import("sandbox/system.zig");
    _ = @import("ipc/ipc.zig");
    _ = @import("ipc/ool.zig");
    _ = @import("sandbox/bindings.zig");
    _ = @import("tests/integration.zig");
    _ = @import("tests/hardening.zig");
    _ = @import("tests/guard_pages.zig");
    @import("std").testing.refAllDecls(@This());
}
