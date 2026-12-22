mod lkm;
mod platform;

use std::env;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aegis_common::{
    AegisKernelStats, AegisSecurityEvent, ACTION_AUDITED, ACTION_AUTO_PROTECTED, ACTION_BLOCKED,
    HOOK_BPRM_CHECK, HOOK_FILE_OPEN_MAPS, HOOK_FILE_OPEN_MEM, HOOK_PTRACE_ACCESS, HOOK_TASK_KILL,
};
use aya::{
    maps::{HashMap as BpfHashMap, MapData, PerCpuArray, RingBuf},
    programs::Lsm,
    Btf, Ebpf,
};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;

const MAX_CTRL_LINE_BYTES: usize = 4096;

struct SharedMaps {
    protected_pids: BpfHashMap<MapData, u32, u8>,
    allowed_pids: BpfHashMap<MapData, u32, u8>,
    auto_protect_inodes: BpfHashMap<MapData, u64, u8>,
    stats: PerCpuArray<MapData, AegisKernelStats>,
    daemon_key: u64,
    strict_peercred: bool,
    pci_allowlist: Option<PathBuf>,
}

fn aggregate_stats(stats: &PerCpuArray<MapData, AegisKernelStats>) -> Result<AegisKernelStats, aya::maps::MapError> {
    let per_cpu = stats.get(&0, 0)?;
    let mut total = AegisKernelStats {
        blocked_ptrace: 0,
        blocked_proc_mem: 0,
        blocked_proc_maps: 0,
        blocked_signals: 0,
        audited_signals: 0,
        auto_protected: 0,
    };
    for st in per_cpu.iter() {
        total.blocked_ptrace = total.blocked_ptrace.saturating_add(st.blocked_ptrace);
        total.blocked_proc_mem = total.blocked_proc_mem.saturating_add(st.blocked_proc_mem);
        total.blocked_proc_maps = total.blocked_proc_maps.saturating_add(st.blocked_proc_maps);
        total.blocked_signals = total.blocked_signals.saturating_add(st.blocked_signals);
        total.audited_signals = total.audited_signals.saturating_add(st.audited_signals);
        total.auto_protected = total.auto_protected.saturating_add(st.auto_protected);
    }
    Ok(total)
}

fn pid_is_alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

fn prune_dead_pids(guard: &mut SharedMaps) {
    let self_pid = std::process::id();
    let dead_protected: Vec<u32> = guard
        .protected_pids
        .keys()
        .filter_map(Result::ok)
        .filter(|&pid| !pid_is_alive(pid))
        .collect();
    for pid in dead_protected {
        let _ = guard.protected_pids.remove(&pid);
    }

    let dead_allowed: Vec<u32> = guard
        .allowed_pids
        .keys()
        .filter_map(Result::ok)
        .filter(|&pid| pid != self_pid && !pid_is_alive(pid))
        .collect();
    for pid in dead_allowed {
        let _ = guard.allowed_pids.remove(&pid);
    }
}

async fn read_line_bounded<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    let n = reader
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut buf)
        .await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "control line exceeded limit",
        ));
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

const DEFAULT_DAEMON_ATTEST_KEY: u64 = 0xD4E8_A19C_73F2_506B;
const KERNEL_FLAG_EBPF_ACTIVE: u64 = 1 << 0;
const KERNEL_FLAG_PID_PROTECTED: u64 = 1 << 1;
const KERNEL_FLAG_LKM_ACTIVE: u64 = 1 << 2;
const KERNEL_FLAG_VMA_CLEAN: u64 = 1 << 3;
const KERNEL_FLAG_IOMMU_ACTIVE: u64 = 1 << 4;
const KERNEL_FLAG_PCI_CLEAN: u64 = 1 << 5;

fn hash_mix64(acc: u64, data: u64) -> u64 {
    let mut mixed = (acc ^ data).wrapping_mul(0x0000_0100_0000_01b3);
    mixed ^= mixed >> 29;
    mixed.rotate_left(13)
}

fn compute_kernel_attest_mac(secret: u64, nonce: u64, pid: u32, kernel_flags: u64) -> u64 {
    let mut acc = secret;
    let mut n = nonce;
    let mut f = kernel_flags;
    let pid_word = (pid as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    for _ in 0..4 {
        acc = hash_mix64(acc, n);
        acc = acc.rotate_left(19);
        acc = hash_mix64(acc, pid_word);
        acc ^= f;
        acc = hash_mix64(acc, f);
        acc = acc.wrapping_add(0xC2B2_AE3D_27D4_EB4F);
        n = n.rotate_left(11);
        f ^= acc;
    }
    acc
}

fn parse_u64_hex_or_dec(s: &str) -> Option<u64> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

fn hook_name(id: u32) -> &'static str {
    match id {
        HOOK_PTRACE_ACCESS => "ptrace_access_check",
        HOOK_FILE_OPEN_MEM => "file_open(/proc/mem)",
        HOOK_FILE_OPEN_MAPS => "file_open(/proc/maps)",
        HOOK_TASK_KILL => "task_kill",
        HOOK_BPRM_CHECK => "bprm_check_security",
        _ => "unknown",
    }
}

fn action_name(act: u32) -> &'static str {
    match act {
        ACTION_BLOCKED => "BLOCKED",
        ACTION_AUDITED => "AUDITED",
        ACTION_AUTO_PROTECTED => "AUTO_PROTECTED",
        _ => "UNKNOWN",
    }
}

fn comm_to_string(comm: &[u8; 16]) -> String {
    let end = comm.iter().position(|&b| b == 0).unwrap_or(comm.len());
    String::from_utf8_lossy(&comm[..end]).into_owned()
}

fn format_event(ev: &AegisSecurityEvent) -> String {
    format!(
        "[aegis-daemon][ALERT] action={} hook={} attacker_pid={} attacker_tid={} uid={} comm={} target_pid={} detail={} ts_ns={}",
        action_name(ev.action),
        hook_name(ev.hook_id),
        ev.attacker_pid,
        ev.attacker_tid,
        ev.attacker_uid,
        comm_to_string(&ev.comm),
        ev.target_pid,
        ev.detail_code,
        ev.timestamp_ns,
    )
}

async fn handle_control_client(stream: UnixStream, maps: Arc<Mutex<SharedMaps>>) {
    let (peer_uid, peer_pid) = match stream.peer_cred() {
        Ok(cred) => (cred.uid(), cred.pid().map(|p| p as u32)),
        Err(_) => (u32::MAX, None),
    };
    let (reader, mut writer) = stream.into_split();
    let mut buf_reader = BufReader::new(reader);

    while let Ok(Some(raw)) = read_line_bounded(&mut buf_reader, MAX_CTRL_LINE_BYTES).await {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        let cmd = parts[0].to_ascii_uppercase();

        let strict_peercred = { maps.lock().await.strict_peercred };
        let is_root_peer = peer_uid == 0;

        let reply = match cmd.as_str() {
            "PING" => "PONG".to_string(),
            "PROTECT" => {
                if strict_peercred && !is_root_peer {
                    println!(
                        "[aegis-daemon][AUTH-DENY] cmd=PROTECT peer_uid={} peer_pid={:?}",
                        peer_uid, peer_pid
                    );
                    "ERR UNAUTHORIZED_PEER".to_string()
                } else {
                    match parts.get(1).and_then(|s| s.parse::<u32>().ok()) {
                        Some(pid) if pid > 0 => {
                            let mut guard = maps.lock().await;
                            prune_dead_pids(&mut guard);
                            match guard.protected_pids.insert(&pid, &1, 0) {
                                Ok(()) => {
                                    println!("[aegis-daemon] Protected PID registered: {pid}");
                                    format!("OK PROTECTED {pid}")
                                }
                                Err(e) => format!("ERR INSERT_FAILED {e}"),
                            }
                        }
                        _ => "ERR INVALID_PID".to_string(),
                    }
                }
            }
            "UNPROTECT" => {
                if strict_peercred && !is_root_peer {
                    println!(
                        "[aegis-daemon][AUTH-DENY] cmd=UNPROTECT peer_uid={} peer_pid={:?}",
                        peer_uid, peer_pid
                    );
                    "ERR UNAUTHORIZED_PEER".to_string()
                } else {
                    match parts.get(1).and_then(|s| s.parse::<u32>().ok()) {
                        Some(pid) if pid > 0 => {
                            let mut guard = maps.lock().await;
                            let _ = guard.protected_pids.remove(&pid);
                            println!("[aegis-daemon] Protected PID removed: {pid}");
                            format!("OK UNPROTECTED {pid}")
                        }
                        _ => "ERR INVALID_PID".to_string(),
                    }
                }
            }
            "AUTO_PROTECT_BIN" => {
                if strict_peercred && !is_root_peer {
                    println!(
                        "[aegis-daemon][AUTH-DENY] cmd=AUTO_PROTECT_BIN peer_uid={} peer_pid={:?}",
                        peer_uid, peer_pid
                    );
                    "ERR UNAUTHORIZED_PEER".to_string()
                } else if let Some(bin_path) = parts.get(1) {
                    match fs::metadata(bin_path) {
                        Ok(meta) => {
                            let ino = meta.ino();
                            let mut guard = maps.lock().await;
                            match guard.auto_protect_inodes.insert(&ino, &1, 0) {
                                Ok(()) => {
                                    println!(
                                        "[aegis-daemon] Auto-protect executable registered: {} (ino={})",
                                        bin_path, ino
                                    );
                                    format!("OK AUTO_PROTECT_BIN ino={ino}")
                                }
                                Err(e) => format!("ERR INSERT_FAILED {e}"),
                            }
                        }
                        Err(e) => format!("ERR STAT_FAILED {e}"),
                    }
                } else {
                    "ERR MISSING_PATH".to_string()
                }
            }
            "STATS" => {
                let mut guard = maps.lock().await;
                prune_dead_pids(&mut guard);
                match aggregate_stats(&guard.stats) {
                    Ok(st) => format!(
                        "STATS blocked_ptrace={} blocked_proc_mem={} blocked_proc_maps={} blocked_signals={} audited_signals={} auto_protected={}",
                        st.blocked_ptrace,
                        st.blocked_proc_mem,
                        st.blocked_proc_maps,
                        st.blocked_signals,
                        st.audited_signals,
                        st.auto_protected
                    ),
                    Err(e) => format!("ERR STATS_FAILED {e}"),
                }
            }
            "LKM_STATUS" => match tokio::task::spawn_blocking(lkm::query_lkm_version).await {
                Ok(Ok(ver)) => format!("OK LKM_ACTIVE version=0x{ver:08x}"),
                Ok(Err(e)) => format!("OK LKM_UNLOADED reason={e}"),
                Err(e) => format!("OK LKM_UNLOADED reason={e}"),
            },
            "PLATFORM_AUDIT" => {
                let allowlist = { maps.lock().await.pci_allowlist.clone() };
                match tokio::task::spawn_blocking(move || {
                    platform::audit_platform(allowlist.as_deref())
                })
                .await
                {
                    Ok(rep) => platform::format_platform_audit(&rep),
                    Err(e) => format!("ERR PLATFORM_AUDIT_FAILED {e}"),
                }
            }
            "ATTEST_REPORT" => {
                let pid_opt = parts.get(1).and_then(|s| s.parse::<u32>().ok());
                let nonce_opt = parts.get(2).and_then(|s| parse_u64_hex_or_dec(s));
                match (pid_opt, nonce_opt) {
                    (Some(pid), Some(nonce)) if pid > 0 => {
                        if strict_peercred && !is_root_peer && peer_pid != Some(pid) {
                            println!(
                                "[aegis-daemon][AUTH-DENY] cmd=ATTEST_REPORT claimed_pid={} peer_pid={:?} peer_uid={}",
                                pid, peer_pid, peer_uid
                            );
                            "ERR ATTEST_PID_MISMATCH".to_string()
                        } else {
                            let (is_protected, total_blocked, daemon_key, allowlist) = {
                                let mut guard = maps.lock().await;
                                prune_dead_pids(&mut guard);
                                let prot = guard.protected_pids.get(&pid, 0).is_ok();
                                let blocked = aggregate_stats(&guard.stats)
                                    .map(|st| {
                                        st.blocked_ptrace
                                            .saturating_add(st.blocked_proc_mem)
                                            .saturating_add(st.blocked_proc_maps)
                                            .saturating_add(st.blocked_signals)
                                    })
                                    .unwrap_or(0);
                                (prot, blocked, guard.daemon_key, guard.pci_allowlist.clone())
                            };

                            let mut kflags: u64 = KERNEL_FLAG_EBPF_ACTIVE;
                            if is_protected {
                                kflags |= KERNEL_FLAG_PID_PROTECTED;
                            }

                            let plat_rep = tokio::task::spawn_blocking(move || {
                                platform::audit_platform(allowlist.as_deref())
                            })
                            .await
                            .ok();
                            let iommu_active = plat_rep.as_ref().map(|r| r.iommu_active).unwrap_or(false);
                            let pci_clean = plat_rep.as_ref().map(|r| r.pci_clean).unwrap_or(false);
                            if iommu_active {
                                kflags |= KERNEL_FLAG_IOMMU_ACTIVE;
                            }
                            if pci_clean {
                                kflags |= KERNEL_FLAG_PCI_CLEAN;
                            }

                            let mut lkm_ok = false;
                            let mut vma_clean = false;
                            let scan_res = tokio::task::spawn_blocking(move || {
                                lkm::attest_scan_pid_vmas(pid)
                            })
                            .await
                            .unwrap_or(lkm::AttestLkmResult::Unloaded);

                            match scan_res {
                                lkm::AttestLkmResult::Unloaded => {}
                                lkm::AttestLkmResult::Scanned(rep) => {
                                    lkm_ok = true;
                                    kflags |= KERNEL_FLAG_LKM_ACTIVE;
                                    if rep.status == 0 {
                                        vma_clean = true;
                                        kflags |= KERNEL_FLAG_VMA_CLEAN;
                                    } else {
                                        println!(
                                            "[aegis-daemon][ATTEST-VMA-FAIL] pid={} rwx={} anon_exec={} untrusted={} memfd={} deleted={}",
                                            pid,
                                            rep.rwx_count,
                                            rep.anon_exec_count,
                                            rep.untrusted_count,
                                            rep.memfd_count,
                                            rep.deleted_count
                                        );
                                    }
                                }
                                lkm::AttestLkmResult::ScanError(e) => {
                                    lkm_ok = true;
                                    kflags |= KERNEL_FLAG_LKM_ACTIVE;
                                    println!("[aegis-daemon][ATTEST-VMA-ERR] pid={} err={e}", pid);
                                }
                            }

                            let blocked_packed = (total_blocked.min(0xFFFF) as u64) << 16;
                            kflags |= blocked_packed;
                            let kmac = compute_kernel_attest_mac(daemon_key, nonce, pid, kflags);
                            format!(
                                "ATTEST_REPORT pid={} flags=0x{:016x} kmac=0x{:016x} ebpf=1 protected={} lkm={} vma_clean={} iommu={} pci_clean={}",
                                pid,
                                kflags,
                                kmac,
                                if is_protected { 1 } else { 0 },
                                if lkm_ok { 1 } else { 0 },
                                if vma_clean { 1 } else { 0 },
                                if iommu_active { 1 } else { 0 },
                                if pci_clean { 1 } else { 0 }
                            )
                        }
                    }
                    _ => "ERR INVALID_ATTEST_REPORT_ARGS".to_string(),
                }
            }
            "VMA_SCAN" => {
                if strict_peercred && !is_root_peer {
                    println!(
                        "[aegis-daemon][AUTH-DENY] cmd=VMA_SCAN peer_uid={} peer_pid={:?}",
                        peer_uid, peer_pid
                    );
                    "ERR UNAUTHORIZED_PEER".to_string()
                } else {
                    match parts.get(1).and_then(|s| s.parse::<u32>().ok()) {
                        Some(pid) if pid > 0 => {
                            match tokio::task::spawn_blocking(move || lkm::scan_pid_vmas(pid)).await {
                                Ok(Ok(rep)) => {
                                    let comm = lkm::cstr_slice(&rep.comm);
                                    if rep.status == 0 {
                                        format!(
                                            "VMA_CLEAN pid={} comm={} total={} exec={} rwx=0 anon_exec=0 untrusted=0 memfd=0 deleted=0",
                                            rep.pid, comm, rep.total_vmas, rep.exec_vmas
                                        )
                                    } else {
                                        let count = (rep.finding_count as usize).min(lkm::AEGIS_MAX_FINDINGS);
                                        let mut summaries = Vec::with_capacity(count);
                                        for f in &rep.findings[..count] {
                                            let flags = lkm::format_anomaly_flags(f.anomaly_flags);
                                            let path = lkm::cstr_slice(&f.path);
                                            println!(
                                                "[aegis-daemon][VMA-ALERT] pid={} comm={} range=0x{:x}-0x{:x} flags={} path={}",
                                                rep.pid, comm, f.vm_start, f.vm_end, flags, path
                                            );
                                            summaries.push(format!(
                                                "0x{:x}-0x{:x}:{}:{}",
                                                f.vm_start, f.vm_end, flags, path
                                            ));
                                        }
                                        format!(
                                            "VMA_ANOMALY pid={} comm={} total={} exec={} rwx={} anon_exec={} untrusted={} memfd={} deleted={} findings=[{}]",
                                            rep.pid,
                                            comm,
                                            rep.total_vmas,
                                            rep.exec_vmas,
                                            rep.rwx_count,
                                            rep.anon_exec_count,
                                            rep.untrusted_count,
                                            rep.memfd_count,
                                            rep.deleted_count,
                                            summaries.join(",")
                                        )
                                    }
                                }
                                Ok(Err(e)) => format!("ERR VMA_SCAN_FAILED {e}"),
                                Err(e) => format!("ERR VMA_SCAN_FAILED {e}"),
                            }
                        }
                        _ => "ERR INVALID_PID".to_string(),
                    }
                }
            }
            _ => format!("ERR UNKNOWN_CMD {cmd}"),
        };

        let out = format!("{reply}\n");
        if writer.write_all(out.as_bytes()).await.is_err() {
            break;
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut ebpf_path = "kernel-guard/ebpf-lsm/target/bpfel-unknown-none/release/aegis-ebpf".to_string();
    let mut sock_path = "/tmp/aegis-daemon.sock".to_string();
    let mut initial_protected: Vec<u32> = Vec::new();
    let mut initial_allowed: Vec<u32> = Vec::new();
    let mut initial_protect_execs: Vec<String> = Vec::new();
    let mut strict_peercred = true;
    let mut pci_allowlist: Option<PathBuf> = None;
    let mut audit_platform_only = false;

    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--ebpf" if i + 1 < args.len() => {
                i += 1;
                ebpf_path = args[i].clone();
            }
            "--socket" if i + 1 < args.len() => {
                i += 1;
                sock_path = args[i].clone();
            }
            "--protect-pid" if i + 1 < args.len() => {
                i += 1;
                match args[i].parse::<u32>() {
                    Ok(pid) if pid > 0 => initial_protected.push(pid),
                    _ => {
                        eprintln!("[aegis-daemon] Invalid --protect-pid value: {}", args[i]);
                        std::process::exit(1);
                    }
                }
            }
            "--allow-pid" if i + 1 < args.len() => {
                i += 1;
                match args[i].parse::<u32>() {
                    Ok(pid) if pid > 0 => initial_allowed.push(pid),
                    _ => {
                        eprintln!("[aegis-daemon] Invalid --allow-pid value: {}", args[i]);
                        std::process::exit(1);
                    }
                }
            }
            "--protect-exec" if i + 1 < args.len() => {
                i += 1;
                initial_protect_execs.push(args[i].clone());
            }
            "--pci-allowlist" if i + 1 < args.len() => {
                i += 1;
                pci_allowlist = Some(PathBuf::from(args[i].clone()));
            }
            "--audit-platform-only" => {
                audit_platform_only = true;
            }
            "--insecure-legacy-socket" => {
                strict_peercred = false;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: {} [--ebpf <path>] [--socket <unix-sock>] [--protect-pid <pid>] [--allow-pid <pid>] [--protect-exec <bin-path>] [--pci-allowlist <file>] [--insecure-legacy-socket]",
                    args[0]
                );
                return Ok(());
            }
            other => {
                eprintln!("[aegis-daemon] Unknown argument: {other}");
                std::process::exit(1);
            }
        }
        i += 1;
    }

    if audit_platform_only {
        let rep = platform::audit_platform(pci_allowlist.as_deref());
        println!("{}", platform::format_platform_audit(&rep));
        if rep.iommu_active && rep.pci_clean {
            return Ok(());
        } else {
            std::process::exit(1);
        }
    }

    // Verify BPF LSM is active in the kernel before loading
    let lsm_list = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    if !lsm_list.split(',').any(|s| s.trim() == "bpf") {
        eprintln!(
            "[aegis-daemon] ERROR: 'bpf' is not active in /sys/kernel/security/lsm ({}).",
            lsm_list.trim()
        );
        std::process::exit(1);
    }

    println!("[aegis-daemon] Loading eBPF LSM object: {ebpf_path}");
    let ebpf_bytes = fs::read(&ebpf_path)?;
    let mut bpf = Ebpf::load(&ebpf_bytes)?;
    let btf = Btf::from_sys_fs()?;

    // Attach all 4 LSM hooks (Phases 3 + 6 bprm_check_security TOCTOU mitigation)
    for (prog_name, lsm_hook) in [
        ("ptrace_access_check", "ptrace_access_check"),
        ("file_open", "file_open"),
        ("task_kill", "task_kill"),
        ("bprm_check_security", "bprm_check_security"),
    ] {
        let prog: &mut Lsm = bpf
            .program_mut(prog_name)
            .ok_or_else(|| format!("eBPF program '{prog_name}' not found"))?
            .try_into()?;
        prog.load(lsm_hook, &btf)?;
        prog.attach()?;
        println!("[aegis-daemon] Attached Ring-0 hook: lsm/{lsm_hook}");
    }

    // Take ownership of ALLOWED_PIDS, PROTECTED_PIDS, AUTO_PROTECT_INODES, STATS, and EVENTS maps
    let mut allowed_pids: BpfHashMap<MapData, u32, u8> =
        BpfHashMap::try_from(bpf.take_map("ALLOWED_PIDS").ok_or("ALLOWED_PIDS missing")?)?;
    let self_pid = std::process::id();
    allowed_pids.insert(&self_pid, &1, 0)?;
    for pid in initial_allowed {
        allowed_pids.insert(&pid, &1, 0)?;
        println!("[aegis-daemon] Allowed helper PID: {pid}");
    }

    let mut protected_pids: BpfHashMap<MapData, u32, u8> =
        BpfHashMap::try_from(bpf.take_map("PROTECTED_PIDS").ok_or("PROTECTED_PIDS missing")?)?;
    for pid in initial_protected {
        protected_pids.insert(&pid, &1, 0)?;
        println!("[aegis-daemon] Protected PID registered: {pid}");
    }

    let mut auto_protect_inodes: BpfHashMap<MapData, u64, u8> = BpfHashMap::try_from(
        bpf.take_map("AUTO_PROTECT_INODES")
            .ok_or("AUTO_PROTECT_INODES missing")?,
    )?;
    for bin_path in initial_protect_execs {
        let meta = fs::metadata(&bin_path)
            .map_err(|e| format!("Failed to stat --protect-exec '{bin_path}': {e}"))?;
        let ino = meta.ino();
        auto_protect_inodes.insert(&ino, &1, 0)?;
        println!(
            "[aegis-daemon] Auto-protect executable registered: {} (ino={})",
            bin_path, ino
        );
    }

    let stats: PerCpuArray<MapData, AegisKernelStats> =
        PerCpuArray::try_from(bpf.take_map("STATS").ok_or("STATS missing")?)?;

    let ring_buf = RingBuf::try_from(bpf.take_map("EVENTS").ok_or("EVENTS missing")?)?;
    #[allow(deprecated)]
    let mut async_ring = AsyncFd::new(ring_buf)?;

    let daemon_key = env::var("AEGIS_DAEMON_KEY")
        .ok()
        .and_then(|s| parse_u64_hex_or_dec(s.trim()))
        .unwrap_or(DEFAULT_DAEMON_ATTEST_KEY);

    let shared_maps = Arc::new(Mutex::new(SharedMaps {
        protected_pids,
        allowed_pids,
        auto_protect_inodes,
        stats,
        daemon_key,
        strict_peercred,
        pci_allowlist,
    }));

    // Bind Unix control socket. Clients connect as non-root for self-PID ATTEST_REPORT,
    // while SO_PEERCRED (strict_peercred=true by default) enforces peer_pid==pid on
    // ATTEST_REPORT and peer_uid==0 on PROTECT/UNPROTECT/VMA_SCAN/AUTO_PROTECT_BIN.
    if Path::new(&sock_path).exists() {
        let _ = fs::remove_file(&sock_path);
    }
    let listener = UnixListener::bind(&sock_path)?;
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o666));
    println!(
        "[aegis-daemon] Control & telemetry socket ready: {sock_path} (peercred={})",
        if strict_peercred { "STRICT" } else { "LEGACY_INSECURE" }
    );
    match lkm::query_lkm_version() {
        Ok(ver) => println!(
            "[aegis-daemon] Phase 4 LKM detected at {} (ABI=0x{:08x})",
            lkm::AEGIS_DEV_PATH,
            ver
        ),
        Err(_) => println!(
            "[aegis-daemon] Phase 4 LKM not loaded ({} absent; eBPF LSM still active)",
            lkm::AEGIS_DEV_PATH
        ),
    }
    println!("[aegis-daemon] READY — Ring-0 eBPF LSM protection active.");

    // Periodically prune exited PIDs to prevent BPF map exhaustion / PID-reuse drift
    let prune_maps = Arc::clone(&shared_maps);
    let prune_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
        interval.tick().await;
        loop {
            interval.tick().await;
            let mut guard = prune_maps.lock().await;
            prune_dead_pids(&mut guard);
        }
    });

    // Spawn RingBuf consumer task
    let ring_task = tokio::spawn(async move {
        loop {
            let mut guard = match async_ring.readable_mut().await {
                Ok(g) => g,
                Err(e) => {
                    eprintln!("[aegis-daemon] RingBuf readiness error, stopping consumer: {e}");
                    break;
                }
            };
            let rb = guard.get_inner_mut();
            while let Some(item) = rb.next() {
                if item.len() >= std::mem::size_of::<AegisSecurityEvent>() {
                    let ev = unsafe {
                        std::ptr::read_unaligned(item.as_ptr() as *const AegisSecurityEvent)
                    };
                    println!("{}", format_event(&ev));
                }
            }
            guard.clear_ready();
        }
    });

    // Main accept loop until Ctrl+C / SIGTERM
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _)) => {
                        let m = Arc::clone(&shared_maps);
                        tokio::spawn(async move {
                            handle_control_client(stream, m).await;
                        });
                    }
                    Err(e) => eprintln!("[aegis-daemon] Control socket accept error: {e}"),
                }
            }
            _ = tokio::signal::ctrl_c() => {
                println!("\n[aegis-daemon] Received SIGINT, detaching eBPF LSM hooks...");
                break;
            }
            _ = sigterm.recv() => {
                println!("\n[aegis-daemon] Received SIGTERM, detaching eBPF LSM hooks...");
                break;
            }
        }
    }

    prune_task.abort();
    ring_task.abort();
    let _ = fs::remove_file(&sock_path);
    drop(bpf);
    println!("[aegis-daemon] Shutdown complete.");
    Ok(())
}
