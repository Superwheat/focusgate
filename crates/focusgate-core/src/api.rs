use crate::engine::{ManagedProcessStatus, TickSummary};
use anyhow::{bail, Context, Result};
use focusgate_shared::{AppRule, EnforceMode, GfxGateMode, PolicyConfig};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
pub struct ApiStatusResponse {
    pub mode: EnforceMode,
    pub enable_gfx_hook: bool,
    pub compress_live_tabs: bool,
    pub release_empty_pages: bool,
    pub empty_released_mb: f64,
    pub empty_release_rounds: u64,
    pub gfx_dll_available: bool,
    pub foreground_pid: Option<u32>,
    pub api_port: u16,
    pub total_managed: usize,
    pub active: usize,
    pub audio_only: usize,
    pub throttled: usize,
    pub trimmed: usize,
    pub frozen: usize,
    pub hooked: usize,
    pub cpu_capped: usize,
    pub parked_threads: usize,
    pub cig_blocked: usize,
    pub baseline_mb: f64,
    pub current_mb: f64,
    pub commit_mb: f64,
    pub saved_mb: f64,
    pub saved_pct: f64,
    pub cryo_store_bytes: u64,
    pub cryo_store_mb: f64,
    pub live_cryo_attached: usize,
    pub live_cryo_compressed_bytes: u64,
    pub live_cryo_compressed_mb: f64,
    pub live_cryo_store_bytes: u64,
    pub live_cryo_store_mb: f64,
    pub presents_blocked: u64,
    pub vram_trims: u64,
    pub mem_pressure_pulses: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiProcessEntry {
    pub pid: u32,
    pub app_root_pid: u32,
    pub exe_name: String,
    pub role: &'static str,
    pub state: &'static str,
    pub desired_state: &'static str,
    pub gfx_mode: GfxGateMode,
    pub baseline_mb: f64,
    pub current_mb: f64,
    pub commit_mb: f64,
    pub saved_mb: f64,
    pub live_cryo_attached: bool,
    pub live_cryo_compressed_bytes: u64,
    pub live_cryo_compressed_mb: f64,
    pub live_cryo_store_bytes: u64,
    pub live_cryo_store_mb: f64,
    pub audio_active: bool,
    pub audio_peak: f32,
    pub is_work_active: bool,
    pub is_clipboard_owner: bool,
    pub hooked: bool,
    pub cpu_capped: bool,
    pub parked_threads: usize,
    pub cig_blocked: bool,
    pub presents_blocked: u64,
    pub vram_trims: u64,
    pub mem_pressure_pulses: u64,
}

#[derive(Debug, Clone)]
pub struct ApiSnapshot {
    pub mode: EnforceMode,
    pub config: PolicyConfig,
    pub summary: TickSummary,
    pub foreground_pid: Option<u32>,
    pub gfx_dll_available: bool,
}

impl Default for ApiSnapshot {
    fn default() -> Self {
        Self {
            mode: EnforceMode::Observe,
            config: PolicyConfig::default(),
            summary: TickSummary::default(),
            foreground_pid: None,
            gfx_dll_available: false,
        }
    }
}

#[derive(Debug, Clone)]
pub enum ApiCommand {
    SetMode(EnforceMode),
    SetGfxHook(bool),
    UpsertRule(AppRule),
    RemoveRule(String),
    UpdateConfig(PolicyConfig),
    ThawAll,
    UnloadHooks,
}

#[derive(Deserialize)]
struct ModePayload {
    mode: EnforceMode,
}

#[derive(Deserialize)]
struct GfxHookPayload {
    enabled: bool,
}

pub struct ApiServer {
    shutdown: Arc<AtomicBool>,
    bound_addr: SocketAddr,
    thread: Option<JoinHandle<()>>,
}

impl ApiServer {
    /// Starts a lightweight loopback-only HTTP/1.1 + JSON API server on `127.0.0.1:<port>`.
    pub fn start<F>(
        port: u16,
        snapshot_source: Arc<Mutex<Arc<ApiSnapshot>>>,
        on_command: F,
    ) -> Result<Self>
    where
        F: Fn(ApiCommand) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind(("127.0.0.1", port))
            .with_context(|| format!("binding FocusGate API on 127.0.0.1:{port}"))?;
        let bound_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = shutdown.clone();
        let handler = Arc::new(on_command);

        let thread = thread::Builder::new()
            .name("focusgate-api".into())
            .spawn(move || {
                while !shutdown_bg.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                            handle_connection(
                                stream,
                                bound_addr.port(),
                                &snapshot_source,
                                &*handler,
                            );
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(25));
                        }
                        Err(_) => {
                            thread::sleep(Duration::from_millis(50));
                        }
                    }
                }
            })
            .context("spawning FocusGate API thread")?;

        Ok(Self {
            shutdown,
            bound_addr,
            thread: Some(thread),
        })
    }

    pub fn port(&self) -> u16 {
        self.bound_addr.port()
    }
}

impl Drop for ApiServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

fn handle_connection<F>(
    mut stream: TcpStream,
    port: u16,
    snapshot_source: &Arc<Mutex<Arc<ApiSnapshot>>>,
    on_command: &F,
) where
    F: Fn(ApiCommand),
{
    let Ok((method, path, body)) = read_http_request(&mut stream) else {
        return;
    };

    let path_clean = path.split('?').next().unwrap_or(&path);
    let snap = snapshot_source
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|e| e.into_inner().clone());

    let (status, json_body) = match (method.as_str(), path_clean) {
        ("GET", "/" | "/status" | "/api/v1/status") => {
            let resp = build_status_response(&snap, port);
            (
                "200 OK",
                serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".into()),
            )
        }
        ("GET", "/api/v1/processes") => {
            let list: Vec<ApiProcessEntry> = snap
                .summary
                .processes
                .iter()
                .map(|p| to_api_process(p, snap.mode))
                .collect();
            (
                "200 OK",
                serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".into()),
            )
        }
        ("GET", "/api/v1/config") => (
            "200 OK",
            serde_json::to_string_pretty(&snap.config).unwrap_or_else(|_| "{}".into()),
        ),
        ("POST", "/api/v1/mode") => match serde_json::from_str::<ModePayload>(&body) {
            Ok(p) => {
                on_command(ApiCommand::SetMode(p.mode));
                (
                    "200 OK",
                    serde_json::json!({ "ok": true, "mode": p.mode }).to_string(),
                )
            }
            Err(e) => (
                "400 Bad Request",
                serde_json::json!({ "ok": false, "error": format!("invalid mode JSON: {e}") })
                    .to_string(),
            ),
        },
        ("POST", "/api/v1/gfx-hook") => match serde_json::from_str::<GfxHookPayload>(&body) {
            Ok(p) => {
                on_command(ApiCommand::SetGfxHook(p.enabled));
                (
                    "200 OK",
                    serde_json::json!({ "ok": true, "enabled": p.enabled }).to_string(),
                )
            }
            Err(e) => (
                "400 Bad Request",
                serde_json::json!({ "ok": false, "error": format!("invalid gfx-hook JSON: {e}") })
                    .to_string(),
            ),
        },
        ("POST", "/api/v1/rules") => match serde_json::from_str::<AppRule>(&body) {
            Ok(rule) if !rule.exe.trim().is_empty() => {
                let exe = rule.exe.clone();
                on_command(ApiCommand::UpsertRule(rule));
                (
                    "200 OK",
                    serde_json::json!({ "ok": true, "exe": exe }).to_string(),
                )
            }
            Ok(_) => (
                "400 Bad Request",
                serde_json::json!({ "ok": false, "error": "exe must not be empty" }).to_string(),
            ),
            Err(e) => (
                "400 Bad Request",
                serde_json::json!({ "ok": false, "error": format!("invalid rule JSON: {e}") })
                    .to_string(),
            ),
        },
        ("POST", "/api/v1/config") => match serde_json::from_str::<PolicyConfig>(&body) {
            Ok(cfg) => {
                on_command(ApiCommand::UpdateConfig(cfg));
                ("200 OK", serde_json::json!({ "ok": true }).to_string())
            }
            Err(e) => (
                "400 Bad Request",
                serde_json::json!({ "ok": false, "error": format!("invalid config JSON: {e}") })
                    .to_string(),
            ),
        },
        ("POST", "/api/v1/thaw-all") => {
            on_command(ApiCommand::ThawAll);
            ("200 OK", serde_json::json!({ "ok": true }).to_string())
        }
        ("POST", "/api/v1/unload-hooks") => {
            on_command(ApiCommand::UnloadHooks);
            ("200 OK", serde_json::json!({ "ok": true }).to_string())
        }
        ("DELETE", p) if p.starts_with("/api/v1/rules/") => {
            let exe = p.trim_start_matches("/api/v1/rules/").trim();
            if exe.is_empty() {
                (
                    "400 Bad Request",
                    serde_json::json!({ "ok": false, "error": "missing exe name" }).to_string(),
                )
            } else {
                on_command(ApiCommand::RemoveRule(exe.to_string()));
                (
                    "200 OK",
                    serde_json::json!({ "ok": true, "removed": exe }).to_string(),
                )
            }
        }
        _ => (
            "404 Not Found",
            serde_json::json!({
                "ok": false,
                "error": "unknown endpoint",
                "endpoints": [
                    "GET /api/v1/status",
                    "GET /api/v1/processes",
                    "GET /api/v1/config",
                    "POST /api/v1/mode",
                    "POST /api/v1/gfx-hook",
                    "POST /api/v1/rules",
                    "DELETE /api/v1/rules/<exe>",
                    "POST /api/v1/config",
                    "POST /api/v1/thaw-all",
                    "POST /api/v1/unload-hooks"
                ]
            })
            .to_string(),
        ),
    };

    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
        json_body.len()
    );
    let _ = stream.write_all(response.as_bytes());
}

fn read_http_request(stream: &mut TcpStream) -> Result<(String, String, String)> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        bail!("empty request");
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let path = parts.next().unwrap_or("/").to_string();

    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0).min(1_048_576);
            }
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }
    let body_str = String::from_utf8_lossy(&body).into_owned();
    Ok((method, path, body_str))
}

fn bytes_to_mb(b: u64) -> f64 {
    (b as f64 / (1024.0 * 1024.0) * 10.0).round() / 10.0
}

fn build_status_response(snap: &ApiSnapshot, port: u16) -> ApiStatusResponse {
    let s = &snap.summary;
    let saved_pct = if s.total_baseline_bytes > 0 {
        ((s.total_saved_bytes as f64 / s.total_baseline_bytes as f64) * 1000.0).round() / 10.0
    } else {
        0.0
    };
    ApiStatusResponse {
        mode: snap.mode,
        enable_gfx_hook: snap.config.enable_gfx_hook,
        compress_live_tabs: snap.config.compress_live_tabs,
        release_empty_pages: snap.config.release_empty_pages,
        empty_released_mb: bytes_to_mb(s.empty_released_bytes),
        empty_release_rounds: s.empty_release_rounds,
        gfx_dll_available: snap.gfx_dll_available,
        foreground_pid: snap.foreground_pid,
        api_port: port,
        total_managed: s.total_managed,
        active: s.active_count,
        audio_only: s.audio_only_count,
        throttled: s.throttled_count,
        trimmed: s.trimmed_count,
        frozen: s.frozen_count,
        hooked: s.hooked_count,
        cpu_capped: s.cpu_capped_count,
        parked_threads: s.total_parked_threads,
        cig_blocked: s.cig_blocked_count,
        baseline_mb: bytes_to_mb(s.total_baseline_bytes),
        current_mb: bytes_to_mb(s.total_current_bytes),
        commit_mb: bytes_to_mb(s.total_commit_bytes),
        saved_mb: bytes_to_mb(s.total_saved_bytes),
        saved_pct,
        cryo_store_bytes: s.total_cryo_stored_bytes,
        cryo_store_mb: bytes_to_mb(s.total_cryo_stored_bytes),
        live_cryo_attached: s.total_live_cryo_attached,
        live_cryo_compressed_bytes: s.total_live_cryo_compressed_bytes,
        live_cryo_compressed_mb: bytes_to_mb(s.total_live_cryo_compressed_bytes),
        live_cryo_store_bytes: s.total_live_cryo_store_bytes,
        live_cryo_store_mb: bytes_to_mb(s.total_live_cryo_store_bytes),
        presents_blocked: s.total_presents_blocked,
        vram_trims: s.total_vram_trims,
        mem_pressure_pulses: s.total_mem_pressure_pulses,
    }
}

fn to_api_process(p: &ManagedProcessStatus, mode: EnforceMode) -> ApiProcessEntry {
    let shown = if mode == EnforceMode::Observe {
        p.desired_state
    } else {
        p.state
    };
    let h = p.hook.unwrap_or_default();
    ApiProcessEntry {
        pid: p.pid,
        app_root_pid: p.app_root_pid,
        exe_name: p.exe_name.clone(),
        role: p.role.short_label(),
        state: shown.short_label(),
        desired_state: p.desired_state.short_label(),
        gfx_mode: p.gfx_mode,
        baseline_mb: bytes_to_mb(p.baseline_ws_bytes),
        current_mb: bytes_to_mb(p.working_set_bytes),
        commit_mb: bytes_to_mb(p.commit_bytes),
        saved_mb: bytes_to_mb(p.saved_bytes()),
        live_cryo_attached: p.live_cryo_attached,
        live_cryo_compressed_bytes: p.live_cryo_compressed_bytes,
        live_cryo_compressed_mb: bytes_to_mb(p.live_cryo_compressed_bytes),
        live_cryo_store_bytes: p.live_cryo_store_bytes,
        live_cryo_store_mb: bytes_to_mb(p.live_cryo_store_bytes),
        audio_active: p.audio_active,
        audio_peak: p.audio_peak,
        is_work_active: p.is_work_active,
        is_clipboard_owner: p.is_clipboard_owner,
        hooked: h.attached,
        cpu_capped: h.cpu_capped,
        parked_threads: p.parked_threads,
        cig_blocked: h.cig_blocked,
        presents_blocked: h.presents_blocked,
        vram_trims: h.vram_trims,
        mem_pressure_pulses: h.mem_pressure_pulses,
    }
}

/// Minimal loopback HTTP/1.1 client for `focusgate api ...` CLI commands and tests.
pub fn send_api_request(
    port: u16,
    method: &str,
    path: &str,
    json_body: Option<&str>,
) -> Result<(u16, String)> {
    let mut stream = TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_secs(2),
    )
    .with_context(|| {
        format!("could not connect to FocusGate API on 127.0.0.1:{port} — is focusgate-ui or focusgate run active?")
    })?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;

    let body = json_body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes())?;

    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(500);
    Ok((code, resp_body.to_string()))
}
