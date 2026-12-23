const std = @import("std");
const builtin = @import("builtin");

comptime {
    if (builtin.os.tag != .windows) @compileError("mitigations is Windows-specific");
}

const windows = std.os.windows;

const ProcessDEPPolicy = extern struct {
    Enable: windows.BOOL,
    Permanent: windows.BOOL,
};

const ProcessASLRPolicy = extern struct {
    EnableForceRelocateImages: windows.BOOL,
    RequireRelocateImages: windows.BOOL,
    EnableBottomUpRandomization: windows.BOOL,
    EnableHighEntropy: windows.BOOL,
    DisallowStrippedImages: windows.BOOL,
};

const ProcessStrictHandleCheckPolicy = extern struct {
    HandleExceptionsPermanently: windows.BOOL,
    RaiseExceptionOnInvalidHandle: windows.BOOL,
};

const ProcessSystemCallDisablePolicy = extern struct {
    DisallowWin32kSystemCalls: windows.BOOL,
};

const ProcessExtensionPointDisablePolicy = extern struct {
    DisableExtensionPoints: windows.BOOL,
};

const ProcessSignaturePolicy = extern struct {
    MicrosoftSignedOnly: windows.BOOL,
};

const ProcessImageLoadPolicy = extern struct {
    NoRemoteImages: windows.BOOL,
    NoLowMandatoryLabelImages: windows.BOOL,
    PreferSystem32Images: windows.BOOL,
};

const ProcessMitigationPolicy = u32;

const ProcessDEPPolicyId: ProcessMitigationPolicy = 0;
const ProcessASLRPolicyId: ProcessMitigationPolicy = 1;
const ProcessStrictHandleCheckPolicyId: ProcessMitigationPolicy = 2;
const ProcessSystemCallDisablePolicyId: ProcessMitigationPolicy = 3;
const ProcessExtensionPointDisablePolicyId: ProcessMitigationPolicy = 4;
const ProcessSignaturePolicyId: ProcessMitigationPolicy = 8;
const ProcessImageLoadPolicyId: ProcessMitigationPolicy = 9;

extern "kernel32" fn SetProcessMitigationPolicy(
    policy: ProcessMitigationPolicy,
    lpBuffer: *const anyopaque,
    dwLength: windows.SIZE_T,
) callconv(.winapi) windows.BOOL;

pub const MitigationFlags = struct {
    dep: bool = true,
    aslr: bool = true,
    high_entropy_aslr: bool = true,
    strict_handles: bool = true,
    no_win32k: bool = true,
    no_extension_points: bool = true,
    block_non_microsoft: bool = false,
    no_remote_images: bool = true,
    no_low_label_images: bool = true,
};

/// Per-process mitigation profiles for Windows.
///
/// Windows doesn't have seccomp/Landlock equivalents for syscall/filesystem
/// filtering. Mitigation policies harden the process against exploitation.
pub const ProcessMitigationProfile = enum {
    web_process,
    network_process,
    gpu_process,

    pub fn flags(self: ProcessMitigationProfile) MitigationFlags {
        return switch (self) {
            // WebProcess (renderer): maximum hardening
            // no_win32k prevents Win32k font exploits (CVE-2021-34484, etc.)
            .web_process => .{
                .dep = true,
                .aslr = true,
                .high_entropy_aslr = true,
                .strict_handles = true,
                .no_win32k = true,
                .no_extension_points = true,
                .block_non_microsoft = false,
                .no_remote_images = true,
                .no_low_label_images = true,
            },
            // NetworkProcess: same hardening, no GUI needed
            .network_process => .{
                .dep = true,
                .aslr = true,
                .high_entropy_aslr = true,
                .strict_handles = true,
                .no_win32k = true,
                .no_extension_points = true,
                .block_non_microsoft = false,
                .no_remote_images = true,
                .no_low_label_images = true,
            },
            // GPUProcess: needs Win32k for GPU rendering/DirectX
            // Relax no_win32k to allow GPU compositing
            .gpu_process => .{
                .dep = true,
                .aslr = true,
                .high_entropy_aslr = true,
                .strict_handles = true,
                .no_win32k = false, // GPU process needs Win32k
                .no_extension_points = true,
                .block_non_microsoft = false,
                .no_remote_images = true,
                .no_low_label_images = true,
            },
        };
    }
};

const STD_ERROR_HANDLE: windows.DWORD = @bitCast(@as(i32, -12));

extern "kernel32" fn GetLastError() callconv(.winapi) windows.DWORD;
extern "kernel32" fn GetStdHandle(nStdHandle: windows.DWORD) callconv(.winapi) windows.HANDLE;
extern "kernel32" fn WriteFile(
    hFile: windows.HANDLE,
    lpBuffer: [*]const u8,
    nNumberOfBytesToWrite: windows.DWORD,
    lpNumberOfBytesWritten: ?*windows.DWORD,
    lpOverlapped: ?*anyopaque,
) callconv(.winapi) windows.BOOL;

fn writeStderr(msg: []const u8) void {
    const handle = GetStdHandle(STD_ERROR_HANDLE);
    if (handle == windows.INVALID_HANDLE_VALUE) return;
    var written: windows.DWORD = 0;
    _ = WriteFile(handle, msg.ptr, @intCast(msg.len), &written, null);
}

fn logWin32Error(context: []const u8, policy_id: ?u32) void {
    const win_err = GetLastError();
    var msg_buf: [192]u8 = undefined;
    const msg = if (policy_id) |pid|
        std.fmt.bufPrint(&msg_buf, "hajr: [MITIGATIONS] {s} failed (policy_id={d}, win32_err={d})\n", .{ context, pid, win_err }) catch "hajr: [MITIGATIONS] policy failed\n"
    else
        std.fmt.bufPrint(&msg_buf, "hajr: [MITIGATIONS] {s} failed (win32_err={d})\n", .{ context, win_err }) catch "hajr: [MITIGATIONS] call failed\n";
    writeStderr(msg);
}

fn applyPolicy(policy_type: ProcessMitigationPolicy, buffer: *const anyopaque, size: windows.SIZE_T) !void {
    const ok = SetProcessMitigationPolicy(policy_type, buffer, size);
    if (ok == .FALSE) {
        logWin32Error("SetProcessMitigationPolicy", policy_type);
        return error.MitigationPolicyFailed;
    }
}

pub fn apply(flags: MitigationFlags) !void {
    if (builtin.os.tag != .windows) return error.UnsupportedPlatform;

    if (flags.dep) {
        const policy = ProcessDEPPolicy{
            .Enable = .TRUE,
            .Permanent = .TRUE,
        };
        try applyPolicy(ProcessDEPPolicyId, &policy, @sizeOf(@TypeOf(policy)));
    }
    if (flags.aslr) {
        const policy = ProcessASLRPolicy{
            .EnableForceRelocateImages = .TRUE,
            .RequireRelocateImages = .FALSE,
            .EnableBottomUpRandomization = .TRUE,
            .EnableHighEntropy = if (flags.high_entropy_aslr) .TRUE else .FALSE,
            .DisallowStrippedImages = .FALSE,
        };
        try applyPolicy(ProcessASLRPolicyId, &policy, @sizeOf(@TypeOf(policy)));
    }
    if (flags.strict_handles) {
        const policy = ProcessStrictHandleCheckPolicy{
            .HandleExceptionsPermanently = .TRUE,
            .RaiseExceptionOnInvalidHandle = .TRUE,
        };
        try applyPolicy(ProcessStrictHandleCheckPolicyId, &policy, @sizeOf(@TypeOf(policy)));
    }
    if (flags.no_win32k) {
        const policy = ProcessSystemCallDisablePolicy{
            .DisallowWin32kSystemCalls = .TRUE,
        };
        try applyPolicy(ProcessSystemCallDisablePolicyId, &policy, @sizeOf(@TypeOf(policy)));
    }
    if (flags.no_extension_points) {
        const policy = ProcessExtensionPointDisablePolicy{
            .DisableExtensionPoints = .TRUE,
        };
        try applyPolicy(ProcessExtensionPointDisablePolicyId, &policy, @sizeOf(@TypeOf(policy)));
    }
    if (flags.block_non_microsoft) {
        const policy = ProcessSignaturePolicy{
            .MicrosoftSignedOnly = .TRUE,
        };
        try applyPolicy(ProcessSignaturePolicyId, &policy, @sizeOf(@TypeOf(policy)));
    }
    if (flags.no_remote_images or flags.no_low_label_images) {
        const policy = ProcessImageLoadPolicy{
            .NoRemoteImages = if (flags.no_remote_images) .TRUE else .FALSE,
            .NoLowMandatoryLabelImages = if (flags.no_low_label_images) .TRUE else .FALSE,
            .PreferSystem32Images = .FALSE,
        };
        try applyPolicy(ProcessImageLoadPolicyId, &policy, @sizeOf(@TypeOf(policy)));
    }
}

// advapi32 functions not exposed by std.os.windows in Zig 0.16
const SID = opaque {};
const SID_AND_ATTRIBUTES = extern struct {
    Sid: ?*SID,
    Attributes: windows.DWORD,
};
const TOKEN_MANDATORY_LABEL = extern struct {
    Label: SID_AND_ATTRIBUTES,
};
const TOKEN_INFORMATION_CLASS = u32;

const SID_IDENTIFIER_AUTHORITY = extern struct {
    Value: [6]u8,
};

extern "advapi32" fn AllocateAndInitializeSid(
    pIdentifierAuthority: *const SID_IDENTIFIER_AUTHORITY,
    nSubAuthorityCount: u8,
    nSubAuthority0: windows.DWORD,
    nSubAuthority1: windows.DWORD,
    nSubAuthority2: windows.DWORD,
    nSubAuthority3: windows.DWORD,
    nSubAuthority4: windows.DWORD,
    nSubAuthority5: windows.DWORD,
    nSubAuthority6: windows.DWORD,
    nSubAuthority7: windows.DWORD,
    pSid: **SID,
) callconv(.winapi) windows.BOOL;

extern "advapi32" fn FreeSid(
    pSid: *SID,
) callconv(.winapi) ?*anyopaque;

extern "advapi32" fn OpenProcessToken(
    ProcessHandle: windows.HANDLE,
    DesiredAccess: windows.DWORD,
    TokenHandle: *windows.HANDLE,
) callconv(.winapi) windows.BOOL;

extern "advapi32" fn SetTokenInformation(
    TokenHandle: windows.HANDLE,
    TokenInformationClass: TOKEN_INFORMATION_CLASS,
    TokenInformation: *const anyopaque,
    TokenInformationLength: windows.DWORD,
) callconv(.winapi) windows.BOOL;

pub fn applyLowIntegrity() !void {
    if (builtin.os.tag != .windows) return error.UnsupportedPlatform;

    const TOKEN_QUERY: windows.DWORD = 0x0008;
    const TOKEN_WRITE: windows.DWORD = 0x0020;
    const TokenIntegrityLevel: TOKEN_INFORMATION_CLASS = 0x19;
    const SECURITY_MANDATORY_LOW_RID: windows.DWORD = 0x00001000;
    const SE_GROUP_INTEGRITY: windows.DWORD = 0x00000020;

    var token: windows.HANDLE = undefined;
    if (OpenProcessToken(windows.current_process, TOKEN_QUERY | TOKEN_WRITE, &token) == .FALSE) {
        logWin32Error("OpenProcessToken", null);
        return error.TokenOpenFailed;
    }
    defer windows.CloseHandle(token);

    const mandatory_label_auth = SID_IDENTIFIER_AUTHORITY{
        .Value = [_]u8{ 0, 0, 0, 0, 0, 16 },
    };
    var low_sid: *SID = undefined;
    if (AllocateAndInitializeSid(
        &mandatory_label_auth,
        1,
        SECURITY_MANDATORY_LOW_RID,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        &low_sid,
    ) == .FALSE) {
        logWin32Error("AllocateAndInitializeSid", null);
        return error.MitigationPolicyFailed;
    }
    defer _ = FreeSid(low_sid);

    var tml = TOKEN_MANDATORY_LABEL{
        .Label = .{
            .Sid = low_sid,
            .Attributes = SE_GROUP_INTEGRITY,
        },
    };

    if (SetTokenInformation(token, TokenIntegrityLevel, &tml, @sizeOf(@TypeOf(tml))) == .FALSE) {
        logWin32Error("SetTokenInformation(TokenIntegrityLevel)", null);
        return error.MitigationPolicyFailed;
    }
}

test "mitigation flags have defaults" {
    const flags = MitigationFlags{};
    try std.testing.expect(flags.dep);
    try std.testing.expect(flags.no_win32k);
}

test "process mitigation profiles differentiate gpu from web and network" {
    const web = ProcessMitigationProfile.web_process.flags();
    const net = ProcessMitigationProfile.network_process.flags();
    const gpu = ProcessMitigationProfile.gpu_process.flags();

    try std.testing.expect(web.no_win32k);
    try std.testing.expect(net.no_win32k);
    try std.testing.expect(!gpu.no_win32k);
    try std.testing.expect(gpu.dep and gpu.aslr and gpu.strict_handles);
}
