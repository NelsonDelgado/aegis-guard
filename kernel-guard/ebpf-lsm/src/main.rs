#![no_std]
#![no_main]

mod btf_offsets;

use aegis_common::{
    AegisKernelStats, AegisSecurityEvent, ACTION_AUDITED, ACTION_AUTO_PROTECTED, ACTION_BLOCKED,
    HOOK_BPRM_CHECK, HOOK_FILE_OPEN_MAPS, HOOK_FILE_OPEN_MEM, HOOK_PTRACE_ACCESS, HOOK_TASK_KILL,
};
use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_ktime_get_ns, bpf_probe_read_kernel, bpf_probe_read_kernel_str_bytes,
    },
    macros::{lsm, map},
    maps::{HashMap, PerCpuArray, RingBuf},
    programs::LsmContext,
};
use btf_offsets::{
    BPRM_FILE_OFF, DENTRY_D_NAME_PTR_OFF, DENTRY_D_PARENT_OFF, DENTRY_D_SB_OFF, FILE_F_INODE_OFF,
    FILE_F_PATH_DENTRY_OFF, INODE_I_INO_OFF, PROC_SUPER_MAGIC, SUPER_BLOCK_S_MAGIC_OFF,
    TASK_STRUCT_TGID_OFF,
};

const EPERM: i32 = -1;
const SIGTRAP: i32 = 5;
const SIGSTOP: i32 = 19;
const SIGTSTP: i32 = 20;

/// PIDs (TGIDs) protected by AegisGuard Ring-0 LSM hooks.
#[map]
static PROTECTED_PIDS: HashMap<u32, u8> = HashMap::with_max_entries(64, 0);

/// Trusted PIDs (e.g., aegis-daemon) permitted to inspect protected processes.
#[map]
static ALLOWED_PIDS: HashMap<u32, u8> = HashMap::with_max_entries(32, 0);

/// Executable inode numbers auto-registered into PROTECTED_PIDS inside
/// lsm/bprm_check_security at execve() time (closes the Phase 6 startup TOCTOU window).
#[map]
static AUTO_PROTECT_INODES: HashMap<u64, u8> = HashMap::with_max_entries(16, 0);

/// Real-time security alert ring buffer streamed to aegis-daemon.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Cumulative Ring-0 block/audit counters per CPU (index 0, summed in daemon).
#[map]
static STATS: PerCpuArray<AegisKernelStats> = PerCpuArray::with_max_entries(1, 0);

/// Preserve an upstream LSM error code while keeping the return value within
/// the [-4095, -1] range accepted by the Linux eBPF LSM verifier.
#[inline(always)]
fn preserve_prev_ret(prev_ret: i64) -> i32 {
    if prev_ret < 0 && prev_ret >= -4095 {
        prev_ret as i32
    } else {
        EPERM
    }
}

#[inline(always)]
fn is_target_protected(target_pid: u32) -> bool {
    if target_pid == 0 {
        return false;
    }
    unsafe { PROTECTED_PIDS.get(&target_pid).is_some() }
}

#[inline(always)]
fn is_caller_authorized(caller_pid: u32, target_pid: u32) -> bool {
    if caller_pid == target_pid {
        return true;
    }
    unsafe { ALLOWED_PIDS.get(&caller_pid).is_some() }
}

#[inline(always)]
fn emit_event(target_pid: u32, hook_id: u32, action: u32, detail_code: u32) {
    let pid_tgid = bpf_get_current_pid_tgid();
    let caller_tgid = (pid_tgid >> 32) as u32;
    let caller_tid = pid_tgid as u32;
    let caller_uid = bpf_get_current_uid_gid() as u32;
    let ts = unsafe { bpf_ktime_get_ns() };
    let comm = bpf_get_current_comm().unwrap_or([0u8; 16]);

    if let Some(mut entry) = EVENTS.reserve::<AegisSecurityEvent>(0) {
        entry.write(AegisSecurityEvent {
            timestamp_ns: ts,
            attacker_pid: caller_tgid,
            attacker_tid: caller_tid,
            attacker_uid: caller_uid,
            target_pid,
            hook_id,
            action,
            detail_code,
            _pad: 0,
            comm,
        });
        entry.submit(0);
    }

    if let Some(stats_ptr) = STATS.get_ptr_mut(0) {
        unsafe {
            match (hook_id, action) {
                (HOOK_PTRACE_ACCESS, ACTION_BLOCKED) => (*stats_ptr).blocked_ptrace += 1,
                (HOOK_FILE_OPEN_MEM, ACTION_BLOCKED) => (*stats_ptr).blocked_proc_mem += 1,
                (HOOK_FILE_OPEN_MAPS, ACTION_BLOCKED) => (*stats_ptr).blocked_proc_maps += 1,
                (HOOK_TASK_KILL, ACTION_BLOCKED) => (*stats_ptr).blocked_signals += 1,
                (HOOK_TASK_KILL, ACTION_AUDITED) => (*stats_ptr).audited_signals += 1,
                (HOOK_BPRM_CHECK, ACTION_AUTO_PROTECTED) => (*stats_ptr).auto_protected += 1,
                _ => {}
            }
        }
    }
}

/// Blocks unauthorized ptrace(), GDB attach, strace, process_vm_readv(),
/// process_vm_writev(), and mm_access() against any protected PID.
#[lsm(hook = "ptrace_access_check")]
pub fn ptrace_access_check(ctx: LsmContext) -> i32 {
    match try_ptrace_access_check(&ctx) {
        Ok(rc) => rc,
        Err(_) => 0,
    }
}

fn try_ptrace_access_check(ctx: &LsmContext) -> Result<i32, i64> {
    let child_ptr: *const u8 = ctx.arg(0);
    let mode: u32 = ctx.arg(1);
    let prev_ret: i64 = ctx.arg(2);
    if prev_ret != 0 {
        return Ok(preserve_prev_ret(prev_ret));
    }
    if child_ptr.is_null() {
        return Ok(0);
    }

    let target_tgid: i32 =
        unsafe { bpf_probe_read_kernel(child_ptr.add(TASK_STRUCT_TGID_OFF) as *const i32)? };
    if target_tgid <= 0 {
        return Ok(0);
    }
    let target_pid = target_tgid as u32;

    if !is_target_protected(target_pid) {
        return Ok(0);
    }

    let caller_pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if is_caller_authorized(caller_pid, target_pid) {
        return Ok(0);
    }

    emit_event(target_pid, HOOK_PTRACE_ACCESS, ACTION_BLOCKED, mode);
    Ok(EPERM)
}

/// Blocks external processes from opening /proc/<protected_pid>/mem or /proc/<protected_pid>/maps.
#[lsm(hook = "file_open")]
pub fn file_open(ctx: LsmContext) -> i32 {
    match try_file_open(&ctx) {
        Ok(rc) => rc,
        Err(_) => 0,
    }
}

fn try_file_open(ctx: &LsmContext) -> Result<i32, i64> {
    let file_ptr: *const u8 = ctx.arg(0);
    let prev_ret: i64 = ctx.arg(1);
    if prev_ret != 0 {
        return Ok(preserve_prev_ret(prev_ret));
    }
    if file_ptr.is_null() {
        return Ok(0);
    }

    let dentry_ptr: *const u8 =
        unsafe { bpf_probe_read_kernel(file_ptr.add(FILE_F_PATH_DENTRY_OFF) as *const *const u8)? };
    if dentry_ptr.is_null() {
        return Ok(0);
    }

    // Fast path: ignore all non-procfs files immediately
    let sb_ptr: *const u8 =
        unsafe { bpf_probe_read_kernel(dentry_ptr.add(DENTRY_D_SB_OFF) as *const *const u8)? };
    if sb_ptr.is_null() {
        return Ok(0);
    }
    let s_magic: u64 =
        unsafe { bpf_probe_read_kernel(sb_ptr.add(SUPER_BLOCK_S_MAGIC_OFF) as *const u64)? };
    if s_magic != PROC_SUPER_MAGIC {
        return Ok(0);
    }

    // Check leaf dentry name against "mem" and "maps"
    let name_ptr: *const u8 =
        unsafe { bpf_probe_read_kernel(dentry_ptr.add(DENTRY_D_NAME_PTR_OFF) as *const *const u8)? };
    if name_ptr.is_null() {
        return Ok(0);
    }
    let mut name_buf = [0u8; 8];
    let _ = unsafe { bpf_probe_read_kernel_str_bytes(name_ptr, &mut name_buf) };

    let is_mem = name_buf[0] == b'm' && name_buf[1] == b'e' && name_buf[2] == b'm' && name_buf[3] == 0;
    let is_maps = name_buf[0] == b'm'
        && name_buf[1] == b'a'
        && name_buf[2] == b'p'
        && name_buf[3] == b's'
        && name_buf[4] == 0;

    if !is_mem && !is_maps {
        return Ok(0);
    }

    // Parse parent dentry name ("<pid>") in /proc/<pid>/{mem,maps}
    let parent_ptr: *const u8 =
        unsafe { bpf_probe_read_kernel(dentry_ptr.add(DENTRY_D_PARENT_OFF) as *const *const u8)? };
    if parent_ptr.is_null() {
        return Ok(0);
    }
    let parent_name_ptr: *const u8 = unsafe {
        bpf_probe_read_kernel(parent_ptr.add(DENTRY_D_NAME_PTR_OFF) as *const *const u8)?
    };
    if parent_name_ptr.is_null() {
        return Ok(0);
    }

    let mut pid_buf = [0u8; 12];
    let _ = unsafe { bpf_probe_read_kernel_str_bytes(parent_name_ptr, &mut pid_buf) };

    let mut target_pid: u32 = 0;
    let mut saw_digit = false;
    let mut terminated = false;
    for i in 0..10 {
        let b = pid_buf[i];
        if b == 0 {
            terminated = true;
            break;
        }
        if b < b'0' || b > b'9' {
            return Ok(0);
        }
        saw_digit = true;
        target_pid = target_pid.saturating_mul(10).saturating_add((b - b'0') as u32);
    }
    if !terminated && pid_buf[10] != 0 {
        return Ok(0);
    }

    if !saw_digit || !is_target_protected(target_pid) {
        return Ok(0);
    }

    let caller_pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if is_caller_authorized(caller_pid, target_pid) {
        return Ok(0);
    }

    let hook_id = if is_mem {
        HOOK_FILE_OPEN_MEM
    } else {
        HOOK_FILE_OPEN_MAPS
    };
    emit_event(target_pid, hook_id, ACTION_BLOCKED, 0);
    Ok(EPERM)
}

/// Blocks debug/freeze signals (SIGSTOP, SIGTSTP, SIGTRAP) from external processes
/// and audits other external signals targeting a protected PID.
#[lsm(hook = "task_kill")]
pub fn task_kill(ctx: LsmContext) -> i32 {
    match try_task_kill(&ctx) {
        Ok(rc) => rc,
        Err(_) => 0,
    }
}

fn try_task_kill(ctx: &LsmContext) -> Result<i32, i64> {
    let target_ptr: *const u8 = ctx.arg(0);
    let sig: i32 = ctx.arg(2);
    let prev_ret: i64 = ctx.arg(4);
    if prev_ret != 0 {
        return Ok(preserve_prev_ret(prev_ret));
    }
    if target_ptr.is_null() || sig == 0 {
        return Ok(0);
    }

    let target_tgid: i32 =
        unsafe { bpf_probe_read_kernel(target_ptr.add(TASK_STRUCT_TGID_OFF) as *const i32)? };
    if target_tgid <= 0 {
        return Ok(0);
    }
    let target_pid = target_tgid as u32;

    if !is_target_protected(target_pid) {
        return Ok(0);
    }

    let caller_pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if is_caller_authorized(caller_pid, target_pid) {
        return Ok(0);
    }

    if sig == SIGSTOP || sig == SIGTSTP || sig == SIGTRAP {
        emit_event(target_pid, HOOK_TASK_KILL, ACTION_BLOCKED, sig as u32);
        return Ok(EPERM);
    }

    emit_event(target_pid, HOOK_TASK_KILL, ACTION_AUDITED, sig as u32);
    Ok(0)
}

/// Automatically inserts the executing process's TGID into PROTECTED_PIDS at execve()
/// time whenever the target executable's inode is listed in AUTO_PROTECT_INODES.
/// Eliminates the startup TOCTOU race before any Ring-3 instruction runs.
#[lsm(hook = "bprm_check_security")]
pub fn bprm_check_security(ctx: LsmContext) -> i32 {
    match try_bprm_check_security(&ctx) {
        Ok(rc) => rc,
        Err(_) => 0,
    }
}

fn try_bprm_check_security(ctx: &LsmContext) -> Result<i32, i64> {
    let bprm_ptr: *const u8 = ctx.arg(0);
    let prev_ret: i64 = ctx.arg(1);
    if prev_ret != 0 {
        return Ok(preserve_prev_ret(prev_ret));
    }
    if bprm_ptr.is_null() {
        return Ok(0);
    }

    let file_ptr: *const u8 =
        unsafe { bpf_probe_read_kernel(bprm_ptr.add(BPRM_FILE_OFF) as *const *const u8)? };
    if file_ptr.is_null() {
        return Ok(0);
    }

    let inode_ptr: *const u8 =
        unsafe { bpf_probe_read_kernel(file_ptr.add(FILE_F_INODE_OFF) as *const *const u8)? };
    if inode_ptr.is_null() {
        return Ok(0);
    }

    let ino: u64 = unsafe { bpf_probe_read_kernel(inode_ptr.add(INODE_I_INO_OFF) as *const u64)? };
    if ino == 0 {
        return Ok(0);
    }

    if unsafe { AUTO_PROTECT_INODES.get(&ino).is_some() } {
        let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
        if tgid > 0 {
            let _ = PROTECTED_PIDS.insert(&tgid, &1u8, 0);
            emit_event(
                tgid,
                HOOK_BPRM_CHECK,
                ACTION_AUTO_PROTECTED,
                (ino & 0xFFFF_FFFF) as u32,
            );
        }
    }

    Ok(0)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
