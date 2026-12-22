use std::collections::{HashMap, HashSet, VecDeque};
use std::env;
use std::fs::File;
use std::io::Read;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

const MAX_TCP_LINE_BYTES: usize = 4096;
const MAX_USED_NONCES_PER_SESSION: usize = 1024;

const VM_SESSION_SECRET: u64 = 0x7A3E_91C4_D5B2_08F1;
const DEFAULT_DAEMON_ATTEST_KEY: u64 = 0xD4E8_A19C_73F2_506B;

const KERNEL_FLAG_EBPF_ACTIVE: u64 = 1 << 0;
const KERNEL_FLAG_PID_PROTECTED: u64 = 1 << 1;
const KERNEL_FLAG_LKM_ACTIVE: u64 = 1 << 2;
const KERNEL_FLAG_VMA_CLEAN: u64 = 1 << 3;
const KERNEL_FLAG_IOMMU_ACTIVE: u64 = 1 << 4;
const KERNEL_FLAG_PCI_CLEAN: u64 = 1 << 5;
const GUARD_FLAG_HYPERVISOR: u64 = 1 << 7;

fn hash_mix64(acc: u64, data: u64) -> u64 {
    let mut mixed = (acc ^ data).wrapping_mul(0x0000_0100_0000_01b3);
    mixed ^= mixed >> 29;
    mixed.rotate_left(13)
}

/// Exact reference computation matching protector/bytecode-vm/tools/vm_compiler.py
fn compute_vm_token_ref(
    nonce: u64,
    text_hash_lo: u64,
    text_hash_hi: u64,
    integrity_flags: u64,
) -> u64 {
    let mut r0 = VM_SESSION_SECRET;
    let mut r1 = nonce;
    let mut r2 = text_hash_lo;
    let r3 = text_hash_hi;
    let r4 = integrity_flags;
    let r8: u64 = 0xA24B_AED4_963E_E407;

    for _ in 0..4 {
        r0 = hash_mix64(r0, r1);
        r0 = r0.rotate_left(17);
        r0 = hash_mix64(r0, r2);
        r0 ^= r3;
        r0 = hash_mix64(r0, r4);
        r0 = r0.wrapping_add(r8);
        r1 = r1.rotate_left(11);
        r2 ^= r0;
    }
    r0
}

/// Exact reference computation matching kernel-guard/daemon/src/main.rs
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

fn parse_sha256_hex_words(hex_str: &str) -> Option<(String, u64, u64)> {
    let trimmed = hex_str.trim().to_ascii_lowercase();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0u8; 32];
    for i in 0..32 {
        bytes[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).ok()?;
    }
    let w0 = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
    let w1 = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
    let w2 = u64::from_le_bytes(bytes[16..24].try_into().ok()?);
    let w3 = u64::from_le_bytes(bytes[24..32].try_into().ok()?);
    let h0 = w0 ^ w2.rotate_left(13);
    let h1 = w1 ^ w3.rotate_left(29);
    Some((trimmed, h0, h1))
}

static NONCE_FALLBACK_SEQ: AtomicU64 = AtomicU64::new(1);

fn generate_random_nonce() -> u64 {
    let mut buf = [0u8; 8];
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            let val = u64::from_le_bytes(buf);
            if val != 0 {
                return val;
            }
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x1337_BEEF);
    let seq = NONCE_FALLBACK_SEQ.fetch_add(1, Ordering::Relaxed);
    hash_mix64(nanos, seq).max(1)
}

#[derive(Debug, Clone)]
struct SessionState {
    session_id: u32,
    player_name: String,
    hp: i32,
    ammo: i32,
    score: i32,
    kills: u32,
    pos_x: i32,
    pos_y: i32,
    is_verified: bool,
    vip_unlocked: bool,
    attested: bool,
    revoked: bool,
    invariant_violations: u32,
    last_shot_at: Option<Instant>,
    attest_count: u32,
    pending_nonce: Option<u64>,
    last_attested_at: Option<Instant>,
    used_nonces: HashSet<u64>,
    used_nonces_order: VecDeque<u64>,
}

impl SessionState {
    fn new(session_id: u32, player_name: String, require_attestation: bool) -> Self {
        Self {
            session_id,
            player_name,
            hp: 100,
            ammo: 10,
            score: 0,
            kills: 0,
            pos_x: 0,
            pos_y: 0,
            is_verified: !require_attestation,
            vip_unlocked: false,
            attested: false,
            revoked: false,
            invariant_violations: 0,
            last_shot_at: None,
            attest_count: 0,
            pending_nonce: None,
            last_attested_at: None,
            used_nonces: HashSet::new(),
            used_nonces_order: VecDeque::new(),
        }
    }

    fn record_used_nonce(&mut self, nonce: u64) {
        if self.used_nonces.insert(nonce) {
            self.used_nonces_order.push_back(nonce);
            while self.used_nonces_order.len() > MAX_USED_NONCES_PER_SESSION {
                if let Some(old) = self.used_nonces_order.pop_front() {
                    self.used_nonces.remove(&old);
                }
            }
        }
    }

    fn refresh_attestation_expiry(&mut self, cfg: &AttestConfig) {
        if self.attested {
            if let Some(ts) = self.last_attested_at {
                if ts.elapsed() > cfg.ttl {
                    self.attested = false;
                    self.is_verified = false;
                }
            } else {
                self.attested = false;
                self.is_verified = false;
            }
        }
    }

    fn check_attestation_gate(&mut self, cfg: &AttestConfig) -> Result<(), &'static str> {
        if self.revoked {
            return Err("ERR SESSION_REVOKED");
        }
        if !cfg.require_attestation {
            return Ok(());
        }
        if !self.attested {
            return Err("ERR ATTESTATION_REQUIRED");
        }
        if let Some(ts) = self.last_attested_at {
            if ts.elapsed() > cfg.ttl {
                self.attested = false;
                self.is_verified = false;
                return Err("ERR ATTESTATION_EXPIRED");
            }
        } else {
            self.attested = false;
            self.is_verified = false;
            return Err("ERR ATTESTATION_REQUIRED");
        }
        Ok(())
    }

    fn format_state(&self) -> String {
        format!(
            "STATE SESSION={} HP={} AMMO={} SCORE={} KILLS={} VERIFIED={} VIP={} ATTESTED={}",
            self.session_id,
            self.hp,
            self.ammo,
            self.score,
            self.kills,
            if self.is_verified { 1 } else { 0 },
            if self.vip_unlocked { 1 } else { 0 },
            if self.attested { 1 } else { 0 }
        )
    }
}

struct AttestConfig {
    require_attestation: bool,
    require_platform_clean: bool,
    reject_hypervisor: bool,
    strict_invariants: bool,
    min_shot_interval: Duration,
    max_move_step: i32,
    allowed_text_hashes: HashSet<String>,
    daemon_key: u64,
    ttl: Duration,
}

struct ServerState {
    next_session_id: AtomicU32,
    sessions: Mutex<HashMap<u32, SessionState>>,
    attest: AttestConfig,
}

impl ServerState {
    fn from_env() -> Self {
        let require_attestation = env::var("AEGIS_REQUIRE_ATTESTATION")
            .map(|v| v.trim() == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let require_platform_clean = env::var("AEGIS_REQUIRE_PLATFORM_CLEAN")
            .map(|v| v.trim() == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let reject_hypervisor = env::var("AEGIS_REJECT_HYPERVISOR")
            .map(|v| v.trim() == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let strict_invariants = env::var("AEGIS_STRICT_INVARIANTS")
            .map(|v| v.trim() == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let min_shot_interval_ms = env::var("AEGIS_MIN_SHOT_INTERVAL_MS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(150);
        let max_move_step = env::var("AEGIS_MAX_MOVE_STEP")
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(10);

        let mut allowed_text_hashes = HashSet::new();
        if let Ok(raw) = env::var("AEGIS_ALLOWED_TEXT_HASHES") {
            let trimmed_raw = raw.trim();
            if !trimmed_raw.is_empty() {
                let mut invalid_entries = Vec::new();
                for item in trimmed_raw.split(',') {
                    let h = item.trim().to_ascii_lowercase();
                    if h.is_empty() {
                        continue;
                    }
                    if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
                        allowed_text_hashes.insert(h);
                    } else {
                        invalid_entries.push(h);
                    }
                }
                if !invalid_entries.is_empty() || allowed_text_hashes.is_empty() {
                    eprintln!(
                        "[server] FATAL: invalid AEGIS_ALLOWED_TEXT_HASHES entries ({:?}); refusing fail-open startup.",
                        invalid_entries
                    );
                    std::process::exit(1);
                }
            }
        }

        let daemon_key = match env::var("AEGIS_DAEMON_KEY") {
            Ok(s) if !s.trim().is_empty() => match parse_u64_hex_or_dec(s.trim()) {
                Some(v) => v,
                None => {
                    eprintln!("[server] FATAL: invalid AEGIS_DAEMON_KEY '{}'", s.trim());
                    std::process::exit(1);
                }
            },
            _ => DEFAULT_DAEMON_ATTEST_KEY,
        };

        let ttl_secs = match env::var("AEGIS_ATTEST_TTL_SECS") {
            Ok(s) if !s.trim().is_empty() => match s.trim().parse::<u64>() {
                Ok(v) if v > 0 => v,
                _ => {
                    eprintln!("[server] FATAL: invalid AEGIS_ATTEST_TTL_SECS '{}'", s.trim());
                    std::process::exit(1);
                }
            },
            _ => 300,
        };

        Self {
            next_session_id: AtomicU32::new(1000),
            sessions: Mutex::new(HashMap::new()),
            attest: AttestConfig {
                require_attestation,
                require_platform_clean,
                reject_hypervisor,
                strict_invariants,
                min_shot_interval: Duration::from_millis(min_shot_interval_ms),
                max_move_step,
                allowed_text_hashes,
                daemon_key,
                ttl: Duration::from_secs(ttl_secs),
            },
        }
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
            "TCP line exceeded limit",
        ));
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

async fn handle_client(stream: TcpStream, state: Arc<ServerState>) {
    let peer = match stream.peer_addr() {
        Ok(addr) => addr.to_string(),
        Err(_) => "unknown".to_string(),
    };
    println!("[server] Client connected: {peer}");

    let (reader, mut writer) = stream.into_split();
    let mut buf_reader = BufReader::new(reader);
    let mut current_session_id: Option<u32> = None;

    let _ = writer
        .write_all(b"BANNER AegisGuard-Arena-Server v0.7 (Remote Attestation + Platform/Invariant Guard)\n")
        .await;

    while let Ok(Some(raw_line)) = read_line_bounded(&mut buf_reader, MAX_TCP_LINE_BYTES).await {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        let parts: Vec<&str> = line.split_whitespace().collect();
        let cmd = parts[0].to_ascii_uppercase();

        let response = match cmd.as_str() {
            "HELLO" => {
                let name = parts
                    .get(1)
                    .copied()
                    .unwrap_or("anonymous")
                    .chars()
                    .take(24)
                    .collect::<String>();
                let sid = state.next_session_id.fetch_add(1, Ordering::Relaxed);
                let session = SessionState::new(sid, name.clone(), state.attest.require_attestation);
                let resp = format!(
                    "WELCOME SESSION={} PLAYER={} HP={} AMMO={} SCORE={} VERIFIED={} ATTEST_REQUIRED={}",
                    session.session_id,
                    session.player_name,
                    session.hp,
                    session.ammo,
                    session.score,
                    if session.is_verified { 1 } else { 0 },
                    if state.attest.require_attestation { 1 } else { 0 }
                );
                {
                    let mut guard = state.sessions.lock().await;
                    if let Some(old_sid) = current_session_id {
                        guard.remove(&old_sid);
                    }
                    guard.insert(sid, session);
                }
                current_session_id = Some(sid);
                println!("[server] Session #{sid} started for '{name}' ({peer})");
                resp
            }
            "PING" => "PONG".to_string(),
            "CHALLENGE" => match current_session_id {
                Some(sid) => {
                    // Generate randomness outside the sessions mutex lock
                    let candidate = generate_random_nonce();
                    let mut guard = state.sessions.lock().await;
                    if let Some(s) = guard.get_mut(&sid) {
                        let mut nonce = candidate;
                        while s.used_nonces.contains(&nonce) {
                            nonce = hash_mix64(nonce, NONCE_FALLBACK_SEQ.fetch_add(1, Ordering::Relaxed)).max(1);
                        }
                        s.pending_nonce = Some(nonce);
                        println!("[server] Session #{sid} issued CHALLENGE nonce=0x{nonce:016x}");
                        format!("CHALLENGE NONCE=0x{nonce:016x}")
                    } else {
                        "ERR NO_SESSION".to_string()
                    }
                }
                None => "ERR NOT_AUTHENTICATED".to_string(),
            },
            "ATTEST" => {
                // Format: ATTEST <nonce_hex> <pid> <text_sha256_hex> <combined_flags_hex> <vm_mac_hex> <kernel_mac_hex>
                match current_session_id {
                    Some(sid) => {
                        let mut guard = state.sessions.lock().await;
                        if let Some(s) = guard.get_mut(&sid) {
                            let parsed = (|| {
                                if parts.len() < 7 {
                                    return None;
                                }
                                let nonce = parse_u64_hex_or_dec(parts[1])?;
                                let pid = parts[2].parse::<u32>().ok()?;
                                let (hash_hex, h0, h1) = parse_sha256_hex_words(parts[3])?;
                                let combined_flags = parse_u64_hex_or_dec(parts[4])?;
                                let vm_mac = parse_u64_hex_or_dec(parts[5])?;
                                let kernel_mac = parse_u64_hex_or_dec(parts[6])?;
                                Some((nonce, pid, hash_hex, h0, h1, combined_flags, vm_mac, kernel_mac))
                            })();

                            match parsed {
                                None => {
                                    s.pending_nonce = None;
                                    s.attested = false;
                                    s.is_verified = false;
                                    "ERR ATTEST_MALFORMED".to_string()
                                }
                                Some((
                                    nonce,
                                    pid,
                                    hash_hex,
                                    h0,
                                    h1,
                                    combined_flags,
                                    vm_mac,
                                    kernel_mac,
                                )) => {
                                    // 1. Single-use nonce verification (blocks replay)
                                    let expected_nonce = s.pending_nonce.take();
                                    if expected_nonce != Some(nonce) || s.used_nonces.contains(&nonce) {
                                        s.attested = false;
                                        s.is_verified = false;
                                        println!(
                                            "[server][ATTEST-FAIL] Session #{sid} replay or missing challenge (nonce=0x{nonce:016x})"
                                        );
                                        "ERR ATTEST_REPLAY_OR_NO_CHALLENGE".to_string()
                                    } else {
                                        s.record_used_nonce(nonce);

                                        // Separate kernel flags (bits 0..7 and 16..31) from userspace guard flags (bits 8..15)
                                        // Guard bit 7 (0x80) carries non-fatal Ring -1 hypervisor telemetry unless policy rejects it.
                                        let raw_guard_flags = (combined_flags >> 8) & 0xFF;
                                        let tamper_guard_flags = raw_guard_flags & !GUARD_FLAG_HYPERVISOR;
                                        let hv_detected = (raw_guard_flags & GUARD_FLAG_HYPERVISOR) != 0;
                                        let kernel_flags = combined_flags & !0xFF00;
                                        let expected_kmac = compute_kernel_attest_mac(
                                            state.attest.daemon_key,
                                            nonce,
                                            pid,
                                            kernel_flags,
                                        );
                                        let expected_vm_mac = compute_vm_token_ref(
                                            nonce,
                                            h0,
                                            h1,
                                            combined_flags,
                                        );

                                        let failure: Option<&'static str> = if kernel_mac != expected_kmac {
                                            Some("ERR ATTEST_INVALID_KERNEL_MAC")
                                        } else if tamper_guard_flags != 0 {
                                            Some("ERR ATTEST_GUARD_TAMPER")
                                        } else if (kernel_flags & KERNEL_FLAG_EBPF_ACTIVE) == 0 {
                                            Some("ERR ATTEST_EBPF_MISSING")
                                        } else if (kernel_flags & KERNEL_FLAG_PID_PROTECTED) == 0 {
                                            Some("ERR ATTEST_PID_UNPROTECTED")
                                        } else if (kernel_flags & KERNEL_FLAG_LKM_ACTIVE) == 0 {
                                            Some("ERR ATTEST_LKM_MISSING")
                                        } else if (kernel_flags & KERNEL_FLAG_VMA_CLEAN) == 0 {
                                            Some("ERR ATTEST_VMA_ANOMALY")
                                        } else if state.attest.require_platform_clean
                                            && ((kernel_flags & KERNEL_FLAG_IOMMU_ACTIVE) == 0
                                                || (kernel_flags & KERNEL_FLAG_PCI_CLEAN) == 0)
                                        {
                                            Some("ERR ATTEST_PLATFORM_UNSAFE")
                                        } else if state.attest.reject_hypervisor && hv_detected {
                                            Some("ERR ATTEST_HYPERVISOR_DETECTED")
                                        } else if !state.attest.allowed_text_hashes.is_empty()
                                            && !state.attest.allowed_text_hashes.contains(&hash_hex)
                                        {
                                            Some("ERR ATTEST_UNTRUSTED_TEXT_HASH")
                                        } else if vm_mac != expected_vm_mac {
                                            Some("ERR ATTEST_INVALID_VM_MAC")
                                        } else {
                                            None
                                        };

                                        if let Some(err_code) = failure {
                                            s.attested = false;
                                            s.is_verified = false;
                                            println!(
                                                "[server][ATTEST-FAIL] Session #{sid} pid={pid} reason={err_code} flags=0x{combined_flags:x} text={}...",
                                                &hash_hex[..16]
                                            );
                                            err_code.to_string()
                                        } else {
                                            s.attested = true;
                                            s.is_verified = true;
                                            s.revoked = false;
                                            s.attest_count = s.attest_count.saturating_add(1);
                                            s.last_attested_at = Some(Instant::now());
                                            let blocked_ring0 = (kernel_flags >> 16) & 0xFFFF;
                                            println!(
                                                "[server][ATTEST-OK] Session #{sid} pid={pid} count={} text={}... ring0_blocks={blocked_ring0}",
                                                s.attest_count,
                                                &hash_hex[..16]
                                            );
                                            format!(
                                                "OK ATTESTED SESSION={} COUNT={} TEXT_HASH={}",
                                                sid,
                                                s.attest_count,
                                                &hash_hex[..16]
                                            )
                                        }
                                    }
                                }
                            }
                        } else {
                            "ERR NO_SESSION".to_string()
                        }
                    }
                    None => "ERR NOT_AUTHENTICATED".to_string(),
                }
            }
            "STATUS" => match current_session_id {
                Some(sid) => {
                    let mut guard = state.sessions.lock().await;
                    match guard.get_mut(&sid) {
                        Some(s) => {
                            s.refresh_attestation_expiry(&state.attest);
                            s.format_state()
                        }
                        None => "ERR NO_SESSION".to_string(),
                    }
                }
                None => "ERR NOT_AUTHENTICATED".to_string(),
            },
            "SHOOT" => {
                // Format: SHOOT [client_hp] [client_ammo] [client_score] [client_verified]
                match current_session_id {
                    Some(sid) => {
                        let mut guard = state.sessions.lock().await;
                        if let Some(s) = guard.get_mut(&sid) {
                            if let Err(gate_err) = s.check_attestation_gate(&state.attest) {
                                println!("[server][ALERT] Session #{sid} SHOOT blocked: {gate_err}");
                                gate_err.to_string()
                            } else {
                                let client_hp = parts.get(1).and_then(|v| v.parse::<i32>().ok());
                                let client_ammo = parts.get(2).and_then(|v| v.parse::<i32>().ok());
                                let client_score = parts.get(3).and_then(|v| v.parse::<i32>().ok());
                                let client_verified = parts.get(4).and_then(|v| v.parse::<i32>().ok());

                                let mut desync_note = String::new();
                                let mut state_desync = false;
                                if let Some(chp) = client_hp {
                                    if chp != s.hp {
                                        println!(
                                            "[server][ALERT] Session #{sid} HP mismatch: client={chp} vs server={}",
                                            s.hp
                                        );
                                        desync_note = format!(" DESYNC_HP={chp}");
                                        state_desync = true;
                                    }
                                }
                                if let Some(cammo) = client_ammo {
                                    if cammo != s.ammo {
                                        println!(
                                            "[server][ALERT] Session #{sid} AMMO mismatch: client={cammo} vs server={}",
                                            s.ammo
                                        );
                                        desync_note.push_str(&format!(" DESYNC_AMMO={cammo}"));
                                        state_desync = true;
                                    }
                                }
                                if let Some(cscore) = client_score {
                                    if cscore != s.score {
                                        println!(
                                            "[server][ALERT] Session #{sid} SCORE mismatch: client={cscore} vs server={}",
                                            s.score
                                        );
                                        desync_note.push_str(&format!(" DESYNC_SCORE={cscore}"));
                                        state_desync = true;
                                    }
                                }
                                if let Some(cver) = client_verified {
                                    let expected_ver = if s.is_verified { 1 } else { 0 };
                                    if cver != expected_ver {
                                        println!(
                                            "[server][ALERT] Session #{sid} VERIFIED mismatch: client={cver} vs server={expected_ver}"
                                        );
                                        desync_note.push_str(&format!(" DESYNC_VERIFIED={cver}"));
                                        state_desync = true;
                                    }
                                }

                                if state.attest.strict_invariants && state_desync {
                                    s.invariant_violations = s.invariant_violations.saturating_add(1);
                                    s.revoked = true;
                                    s.attested = false;
                                    s.is_verified = false;
                                    println!(
                                        "[server][INVARIANT-FAIL] Session #{sid} rejected SHOOT (out-of-band/state tamper:{desync_note}) -> SESSION_REVOKED"
                                    );
                                    format!("ERR INVARIANT_STATE_DESYNC{desync_note}")
                                } else if state.attest.strict_invariants
                                    && s.last_shot_at
                                        .map(|ts| ts.elapsed() < state.attest.min_shot_interval)
                                        .unwrap_or(false)
                                {
                                    let dt_ms = s
                                        .last_shot_at
                                        .map(|ts| ts.elapsed().as_millis())
                                        .unwrap_or(0);
                                    s.invariant_violations = s.invariant_violations.saturating_add(1);
                                    println!(
                                        "[server][INVARIANT-FAIL] Session #{sid} rapid-fire violation (dt={dt_ms}ms < {}ms)",
                                        state.attest.min_shot_interval.as_millis()
                                    );
                                    format!(
                                        "ERR INVARIANT_RATE_LIMIT DT_MS={dt_ms} MIN_MS={}",
                                        state.attest.min_shot_interval.as_millis()
                                    )
                                } else if s.hp <= 0 {
                                    "ERR PLAYER_DEAD".to_string()
                                } else if s.ammo <= 0 {
                                    "ERR OUT_OF_AMMO".to_string()
                                } else {
                                    s.last_shot_at = Some(Instant::now());
                                    s.ammo = s.ammo.saturating_sub(1);
                                    s.score = s.score.saturating_add(25);
                                    s.kills = s.kills.saturating_add(1);
                                    s.hp = s.hp.saturating_sub(15).max(0);
                                    println!(
                                        "[server] Session #{sid} SHOOT -> hp={} ammo={} score={}",
                                        s.hp, s.ammo, s.score
                                    );
                                    format!("OK HIT {}", s.format_state()) + &desync_note
                                }
                            }
                        } else {
                            "ERR NO_SESSION".to_string()
                        }
                    }
                    None => "ERR NOT_AUTHENTICATED".to_string(),
                }
            }
            "RELOAD" => match current_session_id {
                Some(sid) => {
                    let mut guard = state.sessions.lock().await;
                    if let Some(s) = guard.get_mut(&sid) {
                        if let Err(gate_err) = s.check_attestation_gate(&state.attest) {
                            gate_err.to_string()
                        } else {
                            s.ammo = 10;
                            format!("OK RELOADED {}", s.format_state())
                        }
                    } else {
                        "ERR NO_SESSION".to_string()
                    }
                }
                None => "ERR NOT_AUTHENTICATED".to_string(),
            },
            "HEAL" => match current_session_id {
                Some(sid) => {
                    let mut guard = state.sessions.lock().await;
                    if let Some(s) = guard.get_mut(&sid) {
                        if let Err(gate_err) = s.check_attestation_gate(&state.attest) {
                            gate_err.to_string()
                        } else {
                            s.hp = (s.hp + 20).min(100);
                            format!("OK HEALED {}", s.format_state())
                        }
                    } else {
                        "ERR NO_SESSION".to_string()
                    }
                }
                None => "ERR NOT_AUTHENTICATED".to_string(),
            },
            "MOVE" => match current_session_id {
                Some(sid) => {
                    let mut guard = state.sessions.lock().await;
                    if let Some(s) = guard.get_mut(&sid) {
                        if let Err(gate_err) = s.check_attestation_gate(&state.attest) {
                            gate_err.to_string()
                        } else {
                            let dx = parts.get(1).and_then(|v| v.parse::<i32>().ok()).unwrap_or(0);
                            let dy = parts.get(2).and_then(|v| v.parse::<i32>().ok()).unwrap_or(0);
                            let dist = dx.saturating_abs().saturating_add(dy.saturating_abs());
                            if state.attest.strict_invariants && dist > state.attest.max_move_step {
                                s.invariant_violations = s.invariant_violations.saturating_add(1);
                                s.revoked = true;
                                s.attested = false;
                                s.is_verified = false;
                                println!(
                                    "[server][INVARIANT-FAIL] Session #{sid} speed/teleport violation (dx={dx} dy={dy} dist={dist} > max={}) -> SESSION_REVOKED",
                                    state.attest.max_move_step
                                );
                                format!(
                                    "ERR INVARIANT_SPEED_HACK DIST={dist} MAX={}",
                                    state.attest.max_move_step
                                )
                            } else {
                                s.pos_x = s.pos_x.saturating_add(dx);
                                s.pos_y = s.pos_y.saturating_add(dy);
                                format!("OK MOVED POS=({},{})", s.pos_x, s.pos_y)
                            }
                        }
                    } else {
                        "ERR NO_SESSION".to_string()
                    }
                }
                None => "ERR NOT_AUTHENTICATED".to_string(),
            },
            "CLAIM_BONUS" => match current_session_id {
                Some(sid) => {
                    let mut guard = state.sessions.lock().await;
                    if let Some(s) = guard.get_mut(&sid) {
                        if let Err(gate_err) = s.check_attestation_gate(&state.attest) {
                            println!(
                                "[server][ALERT] Session #{sid} CLAIM_BONUS blocked: {gate_err}"
                            );
                            gate_err.to_string()
                        } else if s.vip_unlocked {
                            "ERR BONUS_ALREADY_CLAIMED".to_string()
                        } else {
                            s.vip_unlocked = true;
                            s.score = s.score.saturating_add(500);
                            println!(
                                "[server] Session #{sid} CLAIM_BONUS accepted (attested={}) -> score={}",
                                s.attested, s.score
                            );
                            format!("OK BONUS_GRANTED {}", s.format_state())
                        }
                    } else {
                        "ERR NO_SESSION".to_string()
                    }
                }
                None => "ERR NOT_AUTHENTICATED".to_string(),
            },
            "QUIT" => {
                let _ = writer.write_all(b"BYE\n").await;
                break;
            }
            _ => format!("ERR UNKNOWN_CMD {cmd}"),
        };

        let out = format!("{response}\n");
        if writer.write_all(out.as_bytes()).await.is_err() {
            break;
        }
    }

    if let Some(sid) = current_session_id {
        state.sessions.lock().await.remove(&sid);
        println!("[server] Session #{sid} closed ({peer})");
    } else {
        println!("[server] Client disconnected: {peer}");
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind_addr = env::var("AEGIS_BIND").unwrap_or_else(|_| "127.0.0.1:7777".to_string());
    let listener = TcpListener::bind(&bind_addr).await?;
    let state = Arc::new(ServerState::from_env());
    println!(
        "[server] AegisGuard authoritative server listening on {bind_addr} (require_attestation={} require_platform={} reject_hv={} strict_invariants={} allowlist_entries={} ttl={}s)",
        state.attest.require_attestation,
        state.attest.require_platform_clean,
        state.attest.reject_hypervisor,
        state.attest.strict_invariants,
        state.attest.allowed_text_hashes.len(),
        state.attest.ttl.as_secs()
    );

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _)) => {
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            handle_client(stream, st).await;
                        });
                    }
                    Err(e) => eprintln!("[server] Accept error: {e}"),
                }
            }
            _ = tokio::signal::ctrl_c() => {
                println!("\n[server] Shutting down.");
                break;
            }
        }
    }

    Ok(())
}
