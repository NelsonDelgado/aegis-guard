#![no_std]

pub const HOOK_PTRACE_ACCESS: u32 = 1;
pub const HOOK_FILE_OPEN_MEM: u32 = 2;
pub const HOOK_FILE_OPEN_MAPS: u32 = 3;
pub const HOOK_TASK_KILL: u32 = 4;
pub const HOOK_BPRM_CHECK: u32 = 5;

pub const ACTION_BLOCKED: u32 = 1;
pub const ACTION_AUDITED: u32 = 2;
pub const ACTION_AUTO_PROTECTED: u32 = 3;

/// Security telemetry event streamed from Ring 0 (eBPF LSM) to Ring 3 (aegis-daemon)
/// over BPF_MAP_TYPE_RINGBUF.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AegisSecurityEvent {
    pub timestamp_ns: u64,
    pub attacker_pid: u32,
    pub attacker_tid: u32,
    pub attacker_uid: u32,
    pub target_pid: u32,
    pub hook_id: u32,
    pub action: u32,
    pub detail_code: u32, // e.g., ptrace mode or signal number
    pub _pad: u32,
    pub comm: [u8; 16],
}

/// Cumulative Ring-0 telemetry counters stored in a BPF Array map (index 0).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct AegisKernelStats {
    pub blocked_ptrace: u64,
    pub blocked_proc_mem: u64,
    pub blocked_proc_maps: u64,
    pub blocked_signals: u64,
    pub audited_signals: u64,
    pub auto_protected: u64,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for AegisKernelStats {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for AegisSecurityEvent {}
