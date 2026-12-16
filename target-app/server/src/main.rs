use std::collections::HashMap;
use std::env;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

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
}

impl SessionState {
    fn new(session_id: u32, player_name: String) -> Self {
        Self {
            session_id,
            player_name,
            hp: 100,
            ammo: 10,
            score: 0,
            kills: 0,
            is_verified: true,
            vip_unlocked: false,
        }
    }

    fn format_state(&self) -> String {
        format!(
            "STATE SESSION={} HP={} AMMO={} SCORE={} KILLS={} VERIFIED={} VIP={}",
            self.session_id,
            self.hp,
            self.ammo,
            self.score,
            self.kills,
            if self.is_verified { 1 } else { 0 },
            if self.vip_unlocked { 1 } else { 0 }
        )
    }
}

struct ServerState {
    next_session_id: AtomicU32,
    sessions: Mutex<HashMap<u32, SessionState>>,
}

impl ServerState {
    fn new() -> Self {
        Self {
            next_session_id: AtomicU32::new(1000),
            sessions: Mutex::new(HashMap::new()),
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
        .write_all(b"BANNER AegisGuard-Arena-Server v0.1 (Phase 0 Baseline)\n")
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
                let session = SessionState::new(sid, name.clone());
                let resp = format!(
                    "WELCOME SESSION={} PLAYER={} HP={} AMMO={} SCORE={} VERIFIED=1",
                    session.session_id, session.player_name, session.hp, session.ammo, session.score
                );
                state.sessions.lock().await.insert(sid, session);
                current_session_id = Some(sid);
                println!("[server] Session #{sid} started for '{name}' ({peer})");
                resp
            }
            "PING" => "PONG".to_string(),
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
                        s.ammo = 10;
                        format!("OK RELOADED {}", s.format_state())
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
                        s.hp = (s.hp + 20).min(100);
                        format!("OK HEALED {}", s.format_state())
                    } else {
                        "ERR NO_SESSION".to_string()
                    }
                }
                None => "ERR NOT_AUTHENTICATED".to_string(),
            },
            "CLAIM_BONUS" => {
                // Intentionally naive in Phase 0: trusts the client's local license check!
                // Phase 5 will replace this with VM-computed cryptographic remote attestation.
                match current_session_id {
                    Some(sid) => {
                        let mut guard = state.sessions.lock().await;
                        if let Some(s) = guard.get_mut(&sid) {
                            if s.vip_unlocked {
                                "ERR BONUS_ALREADY_CLAIMED".to_string()
                            } else {
                                s.vip_unlocked = true;
                                s.score += 500;
                                println!(
                                    "[server] Session #{sid} CLAIM_BONUS accepted (Phase 0 client-trusted check) -> score={}",
                                    s.score
                                );
                                format!("OK BONUS_GRANTED {}", s.format_state())
                            }
                        } else {
                            "ERR NO_SESSION".to_string()
                        }
                    }
                    None => "ERR NOT_AUTHENTICATED".to_string(),
                }
            }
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
    println!("[server] AegisGuard authoritative server listening on {bind_addr}");

    let state = Arc::new(ServerState::new());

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
