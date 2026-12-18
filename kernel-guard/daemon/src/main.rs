mod lkm;

use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use aegis_common::{
    AegisKernelStats, AegisSecurityEvent, ACTION_AUDITED, ACTION_BLOCKED, HOOK_FILE_OPEN_MAPS,
    HOOK_FILE_OPEN_MEM, HOOK_PTRACE_ACCESS, HOOK_TASK_KILL,
};
use aya::{
    maps::{Array, HashMap as BpfHashMap, MapData, RingBuf},
    programs::Lsm,
    Btf, Ebpf,
};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;

struct SharedMaps {
    protected_pids: BpfHashMap<MapData, u32, u8>,
    stats: Array<MapData, AegisKernelStats>,
    daemon_key: u64,
}

const DEFAULT_DAEMON_ATTEST_KEY: u64 = 0xD4E8_A19C_73F2_506B;
const KERNEL_FLAG_EBPF_ACTIVE: u64 = 1 << 0;
const KERNEL_FLAG_PID_PROTECTED: u64 = 1 << 1;
const KERNEL_FLAG_LKM_ACTIVE: u64 = 1 << 2;
const KERNEL_FLAG_VMA_CLEAN: u64 = 1 << 3;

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
        _ => "unknown",
    }
}

fn action_name(act: u32) -> &'static str {
    match act {
        ACTION_BLOCKED => "BLOCKED",
        ACTION_AUDITED => "AUDITED",
        _ => "UNKNOWN",
    }
}

fn comm_to_string(comm: &[u8; 16]) -> String {
    let end = comm.iter().position(|&b| b == 0).unwrap_or(comm.len());
    String::from_utf8_lossy(&comm[..end]).into_owned()
}

fn format_event(ev: &AegisSecurityEvent) -> String {
    format!(
        "[aegis-daemon][ALERT] action={} hook={} attacker_pid={} uid={} comm={} target_pid={} detail={} ts_ns={}",
        action_name(ev.action),
        hook_name(ev.hook_id),
        ev.attacker_pid,
        ev.attacker_uid,
        comm_to_string(&ev.comm),
        ev.target_pid,
        ev.detail_code,
        ev.timestamp_ns,
    )
}

async fn handle_control_client(stream: UnixStream, maps: Arc<Mutex<SharedMaps>>) {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    while let Ok(Some(raw)) = lines.next_line().await {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        let cmd = parts[0].to_ascii_uppercase();

        let reply = match cmd.as_str() {
            "PING" => "PONG".to_string(),
            "PROTECT" => match parts.get(1).and_then(|s| s.parse::<u32>().ok()) {
                Some(pid) if pid > 0 => {
                    let mut guard = maps.lock().await;
                    match guard.protected_pids.insert(&pid, &1, 0) {
                        Ok(()) => {
                            println!("[aegis-daemon] Protected PID registered: {pid}");
                            format!("OK PROTECTED {pid}")
                        }
                        Err(e) => format!("ERR INSERT_FAILED {e}"),
                    }
                }
                _ => "ERR INVALID_PID".to_string(),
            },
            "UNPROTECT" => match parts.get(1).and_then(|s| s.parse::<u32>().ok()) {
                Some(pid) if pid > 0 => {
                    let mut guard = maps.lock().await;
                    let _ = guard.protected_pids.remove(&pid);
                    println!("[aegis-daemon] Protected PID removed: {pid}");
                    format!("OK UNPROTECTED {pid}")
                }
                _ => "ERR INVALID_PID".to_string(),
            },
            "STATS" => {
                let guard = maps.lock().await;
                match guard.stats.get(&0, 0) {
                    Ok(st) => format!(
                        "STATS blocked_ptrace={} blocked_proc_mem={} blocked_proc_maps={} blocked_signals={} audited_signals={}",
                        st.blocked_ptrace,
                        st.blocked_proc_mem,
                        st.blocked_proc_maps,
                        st.blocked_signals,
                        st.audited_signals
                    ),
                    Err(e) => format!("ERR STATS_FAILED {e}"),
                }
            }
            "LKM_STATUS" => match lkm::query_lkm_version() {
                Ok(ver) => format!("OK LKM_ACTIVE version=0x{ver:08x}"),
                Err(e) => format!("OK LKM_UNLOADED reason={e}"),
            },
            "ATTEST_REPORT" => {
                let pid_opt = parts.get(1).and_then(|s| s.parse::<u32>().ok());
                let nonce_opt = parts.get(2).and_then(|s| parse_u64_hex_or_dec(s));
                match (pid_opt, nonce_opt) {
                    (Some(pid), Some(nonce)) if pid > 0 => {
                        let (is_protected, total_blocked, daemon_key) = {
                            let guard = maps.lock().await;
                            let prot = guard.protected_pids.get(&pid, 0).is_ok();
                            let blocked = guard
                                .stats
                                .get(&0, 0)
                                .map(|st| {
                                    st.blocked_ptrace
                                        + st.blocked_proc_mem
                                        + st.blocked_proc_maps
                                        + st.blocked_signals
                                })
                                .unwrap_or(0);
                            (prot, blocked, guard.daemon_key)
                        };

                        let mut kflags: u64 = KERNEL_FLAG_EBPF_ACTIVE;
                        if is_protected {
                            kflags |= KERNEL_FLAG_PID_PROTECTED;
                        }

                        let mut lkm_ok = false;
                        let mut vma_clean = false;
                        if lkm::query_lkm_version().is_ok() {
                            lkm_ok = true;
                            kflags |= KERNEL_FLAG_LKM_ACTIVE;
                            match lkm::scan_pid_vmas(pid) {
                                Ok(rep) if rep.status == 0 => {
                                    vma_clean = true;
                                    kflags |= KERNEL_FLAG_VMA_CLEAN;
                                }
                                Ok(rep) => {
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
                                Err(e) => {
                                    println!("[aegis-daemon][ATTEST-VMA-ERR] pid={} err={e}", pid);
                                }
                            }
                        }

                        let blocked_packed = (total_blocked.min(0xFFFF) as u64) << 16;
                        kflags |= blocked_packed;
                        let kmac = compute_kernel_attest_mac(daemon_key, nonce, pid, kflags);
                        format!(
                            "ATTEST_REPORT pid={} flags=0x{:016x} kmac=0x{:016x} ebpf=1 protected={} lkm={} vma_clean={}",
                            pid,
                            kflags,
                            kmac,
                            if is_protected { 1 } else { 0 },
                            if lkm_ok { 1 } else { 0 },
                            if vma_clean { 1 } else { 0 }
                        )
                    }
                    _ => "ERR INVALID_ATTEST_REPORT_ARGS".to_string(),
                }
            }
            "VMA_SCAN" => match parts.get(1).and_then(|s| s.parse::<u32>().ok()) {
                Some(pid) if pid > 0 => match lkm::scan_pid_vmas(pid) {
                    Ok(rep) => {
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
                    Err(e) => format!("ERR VMA_SCAN_FAILED {e}"),
                },
                _ => "ERR INVALID_PID".to_string(),
            },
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
                if let Ok(pid) = args[i].parse::<u32>() {
                    initial_protected.push(pid);
                }
            }
            "--allow-pid" if i + 1 < args.len() => {
                i += 1;
                if let Ok(pid) = args[i].parse::<u32>() {
                    initial_allowed.push(pid);
                }
            }
            "--help" | "-h" => {
                println!(
                    "Usage: {} [--ebpf <path>] [--socket <unix-sock>] [--protect-pid <pid>] [--allow-pid <pid>]",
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

    // Attach all 3 LSM hooks
    for (prog_name, lsm_hook) in [
        ("ptrace_access_check", "ptrace_access_check"),
        ("file_open", "file_open"),
        ("task_kill", "task_kill"),
    ] {
        let prog: &mut Lsm = bpf
            .program_mut(prog_name)
            .ok_or_else(|| format!("eBPF program '{prog_name}' not found"))?
            .try_into()?;
        prog.load(lsm_hook, &btf)?;
        prog.attach()?;
        println!("[aegis-daemon] Attached Ring-0 hook: lsm/{lsm_hook}");
    }

    // Populate ALLOWED_PIDS (always allow the daemon itself)
    {
        let mut allowed: BpfHashMap<_, u32, u8> =
            BpfHashMap::try_from(bpf.map_mut("ALLOWED_PIDS").ok_or("ALLOWED_PIDS missing")?)?;
        let self_pid = std::process::id();
        allowed.insert(&self_pid, &1, 0)?;
        for pid in initial_allowed {
            allowed.insert(&pid, &1, 0)?;
            println!("[aegis-daemon] Allowed helper PID: {pid}");
        }
    }

    // Take ownership of PROTECTED_PIDS, STATS, and EVENTS maps for async tasks
    let mut protected_pids: BpfHashMap<MapData, u32, u8> =
        BpfHashMap::try_from(bpf.take_map("PROTECTED_PIDS").ok_or("PROTECTED_PIDS missing")?)?;
    for pid in initial_protected {
        protected_pids.insert(&pid, &1, 0)?;
        println!("[aegis-daemon] Protected PID registered: {pid}");
    }

    let stats: Array<MapData, AegisKernelStats> =
        Array::try_from(bpf.take_map("STATS").ok_or("STATS missing")?)?;

    let ring_buf = RingBuf::try_from(bpf.take_map("EVENTS").ok_or("EVENTS missing")?)?;
    #[allow(deprecated)]
    let mut async_ring = AsyncFd::new(ring_buf)?;

    let daemon_key = env::var("AEGIS_DAEMON_KEY")
        .ok()
        .and_then(|s| parse_u64_hex_or_dec(s.trim()))
        .unwrap_or(DEFAULT_DAEMON_ATTEST_KEY);

    let shared_maps = Arc::new(Mutex::new(SharedMaps {
        protected_pids,
        stats,
        daemon_key,
    }));

    // Bind Unix control socket for dynamic PID registration and telemetry queries
    if Path::new(&sock_path).exists() {
        let _ = fs::remove_file(&sock_path);
    }
    let listener = UnixListener::bind(&sock_path)?;
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o666));
    println!("[aegis-daemon] Control & telemetry socket ready: {sock_path}");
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

    // Spawn RingBuf consumer task
    let ring_task = tokio::spawn(async move {
        loop {
            let mut guard = match async_ring.readable_mut().await {
                Ok(g) => g,
                Err(_) => break,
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

    ring_task.abort();
    let _ = fs::remove_file(&sock_path);
    drop(bpf);
    println!("[aegis-daemon] Shutdown complete.");
    Ok(())
}
