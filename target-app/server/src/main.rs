use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::File;
use std::io::Read;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

const VM_SESSION_SECRET: u64 = 0x7A3E_91C4_D5B2_08F1;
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
    let h0 = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
    let h1 = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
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
    is_verified: bool,
    vip_unlocked: bool,
    attested: bool,
    attest_count: u32,
    pending_nonce: Option<u64>,
    last_attested_at: Option<Instant>,
    used_nonces: HashSet<u64>,
    last_text_hash: Option<String>,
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
            is_verified: !require_attestation,
            vip_unlocked: false,
            attested: false,
            attest_count: 0,
            pending_nonce: None,
            last_attested_at: None,
            used_nonces: HashSet::new(),
            last_text_hash: None,
        }
    }

    fn check_attestation_gate(&mut self, cfg: &AttestConfig) -> Result<(), &'static str> {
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

        let mut allowed_text_hashes = HashSet::new();
        if let Ok(raw) = env::var("AEGIS_ALLOWED_TEXT_HASHES") {
            for item in raw.split(',') {
                let h = item.trim().to_ascii_lowercase();
                if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
                    allowed_text_hashes.insert(h);
                }
            }
        }

        let daemon_key = env::var("AEGIS_DAEMON_KEY")
            .ok()
            .and_then(|s| parse_u64_hex_or_dec(s.trim()))
            .unwrap_or(DEFAULT_DAEMON_ATTEST_KEY);

        let ttl_secs = env::var("AEGIS_ATTEST_TTL_SECS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(300);

        Self {
            next_session_id: AtomicU32::new(1000),
            sessions: Mutex::new(HashMap::new()),
            attest: AttestConfig {
                require_attestation,
                allowed_text_hashes,
                daemon_key,
                ttl: Duration::from_secs(ttl_secs),
            },
        }
    }
}

async fn handle_client(stream: TcpStream, state: Arc<ServerState>) {
    let peer = match stream.peer_addr() {
        Ok(addr) => addr.to_string(),
        Err(_) => "unknown".to_string(),
    };
    println!("[server] Client connected: {peer}");

    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();
    let mut current_session_id: Option<u32> = None;

    let _ = writer
        .write_all(b"BANNER AegisGuard-Arena-Server v0.5 (Remote Attestation Ready)\n")
        .await;

    while let Ok(Some(raw_line)) = lines.next_line().await {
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
                state.sessions.lock().await.insert(sid, session);
                current_session_id = Some(sid);
                println!("[server] Session #{sid} started for '{name}' ({peer})");
                resp
            }
            "PING" => "PONG".to_string(),
            "CHALLENGE" => match current_session_id {
                Some(sid) => {
                    let mut guard = state.sessions.lock().await;
                    if let Some(s) = guard.get_mut(&sid) {
                        let mut nonce = generate_random_nonce();
                        while s.used_nonces.contains(&nonce) {
                            nonce = generate_random_nonce();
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
                                        s.used_nonces.insert(nonce);

                                        // Separate kernel flags (bits 0..7 and 16..31) from userspace guard flags (bits 8..15)
                                        let guard_flags = (combined_flags >> 8) & 0xFF;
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
                                        } else if guard_flags != 0 {
                                            Some("ERR ATTEST_GUARD_TAMPER")
                                        } else if (kernel_flags & KERNEL_FLAG_EBPF_ACTIVE) == 0 {
                                            Some("ERR ATTEST_EBPF_MISSING")
                                        } else if (kernel_flags & KERNEL_FLAG_PID_PROTECTED) == 0 {
                                            Some("ERR ATTEST_PID_UNPROTECTED")
                                        } else if (kernel_flags & KERNEL_FLAG_LKM_ACTIVE) == 0 {
                                            Some("ERR ATTEST_LKM_MISSING")
                                        } else if (kernel_flags & KERNEL_FLAG_VMA_CLEAN) == 0 {
                                            Some("ERR ATTEST_VMA_ANOMALY")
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
                                            s.attest_count += 1;
                                            s.last_attested_at = Some(Instant::now());
                                            s.last_text_hash = Some(hash_hex.clone());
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
                    let guard = state.sessions.lock().await;
                    match guard.get(&sid) {
                        Some(s) => s.format_state(),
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
                                let client_score = parts.get(3).and_then(|v| v.parse::<i32>().ok());

                                let mut desync_note = String::new();
                                if let Some(chp) = client_hp {
                                    if chp != s.hp {
                                        println!(
                                            "[server][ALERT] Session #{sid} HP mismatch: client={chp} vs server={}",
                                            s.hp
                                        );
                                        desync_note = format!(" DESYNC_HP={chp}");
                                    }
                                }
                                if let Some(cscore) = client_score {
                                    if cscore != s.score {
                                        println!(
                                            "[server][ALERT] Session #{sid} SCORE mismatch: client={cscore} vs server={}",
                                            s.score
                                        );
                                        desync_note.push_str(&format!(" DESYNC_SCORE={cscore}"));
                                    }
                                }

                                if s.hp <= 0 {
                                    "ERR PLAYER_DEAD".to_string()
                                } else if s.ammo <= 0 {
                                    "ERR OUT_OF_AMMO".to_string()
                                } else {
                                    s.ammo -= 1;
                                    s.score += 25;
                                    s.kills += 1;
                                    s.hp = (s.hp - 15).max(0);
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
                            s.score += 500;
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
        "[server] AegisGuard authoritative server listening on {bind_addr} (require_attestation={} allowlist_entries={} ttl={}s)",
        state.attest.require_attestation,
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
