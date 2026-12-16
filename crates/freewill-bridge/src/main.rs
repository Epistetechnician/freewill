#![forbid(unsafe_code)]

mod policy;
mod redact;
mod vpp;

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use base64::Engine as _;
use policy::{evaluate_action, GateReceipt, GateVerdict, ProposedAction, TaintLevel};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::info;

#[derive(Clone)]
struct AppState {
    http: reqwest::Client,
    llm_base_url: String,
    llm_api_key: String,
    abzu_broker_url: String,
    recent_receipts: Arc<tokio::sync::RwLock<Vec<serde_json::Value>>>,
    vpp: Arc<tokio::sync::Mutex<vpp::VppAuditor>>,
}

#[derive(Serialize)]
struct HealthResponse {
    ok: bool,
    service: &'static str,
    llm_base_url: String,
    abzu_broker_url: String,
    abzu_broker_reachable: bool,
    abzu_pqai_floor: Option<String>,
    pixel_policy: String,
}

#[derive(Deserialize)]
struct PlanRequest {
    model: String,
    prompt: String,
    #[serde(default)]
    target_app: Option<String>,
    #[serde(default = "default_untrusted")]
    taint: TaintLevel,
    #[serde(default)]
    screen_jpeg_b64: Option<String>,
}

fn default_untrusted() -> TaintLevel {
    TaintLevel::UntrustedScreen
}

#[derive(Serialize)]
struct PlanResponse {
    model: String,
    raw_commands: Vec<String>,
    gated_actions: Vec<GateReceipt>,
}

async fn healthz(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    let broker_resp = state
        .http
        .get(format!("{}/api/health", state.abzu_broker_url))
        .send()
        .await
        .ok();
    let (broker_ok, pqai_floor) = match broker_resp {
        Some(r) if r.status().is_success() => {
            let floor = r
                .json::<serde_json::Value>()
                .await
                .ok()
                .and_then(|j| j.get("pqai_floor").and_then(|v| v.as_str()).map(String::from));
            (true, floor)
        }
        _ => (false, None),
    };
    let pixel_policy = std::env::var("FREEWILL_SEND_PIXELS").unwrap_or_else(|_| "0".to_string());

    Json(HealthResponse {
        ok: true,
        service: "freewill-bridge",
        llm_base_url: state.llm_base_url.clone(),
        abzu_broker_url: state.abzu_broker_url.clone(),
        abzu_broker_reachable: broker_ok,
        abzu_pqai_floor: pqai_floor,
        pixel_policy,
    })
}

async fn journal_to_abzu(state: &AppState, action: &ProposedAction, receipt: &GateReceipt) {
    let ts_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let payload = serde_json::json!({
        "source": "freewill-bridge",
        "ts_ms": ts_ms,
        "command": action.command,
        "target_app": action.target_app,
        "taint": receipt.taint,
        "verdict": receipt.verdict,
        "action_tier": receipt.action_tier,
        "reason": receipt.reason,
        "receipt_blake3": receipt.receipt_blake3,
    });
    {
        let mut log = state.recent_receipts.write().await;
        log.push(payload.clone());
        if log.len() > 100 {
            let drain = log.len() - 100;
            log.drain(..drain);
        }
    }
    let _ = state
        .http
        .post(format!("{}/api/ingest", state.abzu_broker_url))
        .json(&payload)
        .send()
        .await;
}

async fn list_receipts(State(state): State<Arc<AppState>>) -> impl axum::response::IntoResponse {
    let log = state.recent_receipts.read().await.clone();
    let vpp_snap = state.vpp.lock().await.snapshot();
    (
        [(axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
        Json(serde_json::json!({ "receipts": log, "vpp": vpp_snap })),
    )
}

async fn get_vpp_status(State(state): State<Arc<AppState>>) -> impl axum::response::IntoResponse {
    let snap = state.vpp.lock().await.snapshot();
    (
        [(axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
        Json(snap),
    )
}

async fn gate_action(
    State(state): State<Arc<AppState>>,
    Json(action): Json<ProposedAction>,
) -> (StatusCode, Json<GateReceipt>) {
    let receipt = evaluate_action(&action);
    journal_to_abzu(&state, &action, &receipt).await;
    let code = match receipt.verdict {
        GateVerdict::Allow => StatusCode::OK,
        GateVerdict::RequireCiba => StatusCode::ACCEPTED,
        GateVerdict::Deny => StatusCode::FORBIDDEN,
    };
    (code, Json(receipt))
}

async fn plan_and_gate(
    State(state): State<Arc<AppState>>,
    Json(req): Json<PlanRequest>,
) -> Result<Json<PlanResponse>, (StatusCode, String)> {
    let mut redactor = redact::RedactionMap::with_local_env();
    let redacted_prompt = redactor.redact(&req.prompt);
    let pixel_mode = std::env::var("FREEWILL_SEND_PIXELS").unwrap_or_else(|_| "0".to_string());
    let has_ax_tree = req.prompt.contains("Visible UI elements:");
    let send_pixels = match pixel_mode.to_ascii_lowercase().as_str() {
        "1" | "true" => true,
        "auto" => !has_ax_tree,
        _ => false,
    };

    let user_content = match (&req.screen_jpeg_b64, send_pixels) {
        (Some(b64), true) if !b64.is_empty() => serde_json::json!([
            { "type": "text", "text": redacted_prompt },
            { "type": "image_url", "image_url": { "url": format!("data:image/jpeg;base64,{b64}") } }
        ]),
        _ => serde_json::json!(redacted_prompt),
    };

    let vpp_enabled = std::env::var("FREEWILL_VPP_AUDIT")
        .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
        .unwrap_or(true);
    let mut body = serde_json::json!({
        "model": req.model,
        "stream": false,
        "messages": [
            {
                "role": "system",
                "content": "You are Freewill, a fast, precise macOS computer-use agent. Output ONLY Freefall v1 commands, one per line, no markdown or commentary.\n\nCommands:\n- `say <text>` — reply to the user or summarize completion.\n- `done` — stop the multi-step loop once the user's goal is achieved.\n- `open \"AppName\"` — launch or focus a macOS app (e.g. `open \"Safari\"`).\n- `press #N` — click/activate numbered Accessibility element #N (PREFERRED over coordinates).\n- `type #N \"text\"` — type text directly into element #N (PREFERRED over coordinates).\n- `focus #N` — focus element #N.\n- `click x y` / `doubleclick x y` / `rightclick x y` — normalized 0..1 coordinates when no #N exists.\n- `type \"text\"` — type into the currently focused field.\n- `press <combo>` — keyboard shortcut or key (e.g. `press cmd+l`, `press return`, `press cmd+t`).\n- `scroll up|down|left|right <lines>` — scroll (e.g. `scroll down 5`).\n- `wait <seconds>` — brief pause for UI load (max 2).\n\nRules: For conversation/questions, emit ONLY `say <text>`. For screen tasks, emit the next 1-2 concrete steps using `#N` elements whenever available; you will receive `computer.command.results` and updated UI elements after each turn. Emit `say <short confirmation>` followed by `done` once the goal is complete."
            },
            {
                "role": "user",
                "content": user_content
            }
        ]
    });
    if vpp_enabled {
        body["logprobs"] = serde_json::json!(true);
        body["top_logprobs"] = serde_json::json!(5);
    }

    let send_chat = |payload_body: &serde_json::Value| {
        let mut builder = state
            .http
            .post(format!("{}/chat/completions", state.llm_base_url))
            .json(payload_body);
        if !state.llm_api_key.is_empty() {
            builder = builder.bearer_auth(&state.llm_api_key);
        }
        builder.send()
    };

    let mut resp = send_chat(&body)
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("LLM proxy error: {e}")))?;
    if vpp_enabled && resp.status() == StatusCode::BAD_REQUEST {
        if let Some(obj) = body.as_object_mut() {
            obj.remove("logprobs");
            obj.remove("top_logprobs");
        }
        resp = send_chat(&body)
            .await
            .map_err(|e| (StatusCode::BAD_GATEWAY, format!("LLM proxy error: {e}")))?;
    }
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err((
            StatusCode::BAD_GATEWAY,
            format!("LLM proxy returned {status}: {text}"),
        ));
    }

    let payload: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("Invalid JSON: {e}")))?;

    if let Some(lp_arr) = payload["choices"][0]["logprobs"]["content"].as_array() {
        let mut auditor = state.vpp.lock().await;
        if let Some(snap) = auditor.ingest_openai_logprobs(lp_arr) {
            info!(
                "VPP audit: tokens={} mean_nll_lb={:.3} e_value={:.3} status={} root={}",
                snap.tokens_audited,
                snap.mean_nll_lb,
                snap.e_value,
                snap.status,
                &snap.merkle_sum_root[..12]
            );
        }
    }

    let content = payload["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or("");
    let raw_commands: Vec<String> = content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| redactor.restore(l))
        .collect();

    let mut gated_actions = Vec::with_capacity(raw_commands.len());
    for cmd in &raw_commands {
        let action = ProposedAction {
            command: cmd.clone(),
            target_app: req.target_app.clone(),
            taint: req.taint,
            user_confirmed: false,
        };
        let receipt = evaluate_action(&action);
        journal_to_abzu(&state, &action, &receipt).await;
        gated_actions.push(receipt);
    }

    Ok(Json(PlanResponse {
        model: req.model,
        raw_commands,
        gated_actions,
    }))
}

static MSG_SEQ: AtomicU64 = AtomicU64::new(1);

fn now_ts() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn make_envelope(event_type: &str, session: &str, data: serde_json::Value) -> String {
    let id = format!("fw-{}", MSG_SEQ.fetch_add(1, Ordering::Relaxed));
    serde_json::json!({
        "type": event_type,
        "id": id,
        "session": session,
        "ts": now_ts(),
        "data": data,
    })
    .to_string()
}

async fn ws_session(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, state))
}

/// Parse Freefall v1 `x-media` binary frame (`>BdI`, 13-byte header).
/// Returns `(kind, payload)` where `kind == 1` is JPEG screen frame and `kind == 2` is PCM16 24 kHz mono audio.
fn parse_x_media(frame: &[u8]) -> Option<(u8, &[u8])> {
    if frame.len() > 13 {
        Some((frame[0], &frame[13..]))
    } else {
        None
    }
}

#[cfg(test)]
fn parse_screen_jpeg(frame: &[u8]) -> Option<&[u8]> {
    match parse_x_media(frame) {
        Some((1, payload)) => Some(payload),
        _ => None,
    }
}

fn pcm16_24k_to_wav(pcm: &[u8]) -> Vec<u8> {
    let data_len = pcm.len() as u32;
    let riff_len = 36u32.saturating_add(data_len);
    let mut wav = Vec::with_capacity(44 + pcm.len());
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_len.to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16u32.to_le_bytes()); // PCM chunk size
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM format
    wav.extend_from_slice(&1u16.to_le_bytes()); // mono
    wav.extend_from_slice(&24_000u32.to_le_bytes()); // 24 kHz
    wav.extend_from_slice(&(24_000u32 * 2).to_le_bytes()); // byte rate
    wav.extend_from_slice(&2u16.to_le_bytes()); // block align
    wav.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_len.to_le_bytes());
    wav.extend_from_slice(pcm);
    wav
}

async fn transcribe_audio(state: &AppState, pcm: &[u8]) -> Result<String, String> {
    if pcm.is_empty() {
        return Err("no audio recorded".to_string());
    }
    let wav = pcm16_24k_to_wav(pcm);
    let part = reqwest::multipart::Part::bytes(wav)
        .file_name("audio.wav")
        .mime_str("audio/wav")
        .map_err(|e| e.to_string())?;
    let form = reqwest::multipart::Form::new()
        .text("model", "whisper-1")
        .part("file", part);
    let mut req = state
        .http
        .post(format!("{}/audio/transcriptions", state.llm_base_url))
        .multipart(form);
    if !state.llm_api_key.is_empty() {
        req = req.bearer_auth(&state.llm_api_key);
    }
    let resp = req.send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("STT returned {status}: {body}"));
    }
    let json: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    Ok(json
        .get("text")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string())
}

fn format_ax_summary(data: &serde_json::Value) -> Option<String> {
    if data.get("unchanged").and_then(|v| v.as_bool()) == Some(true) {
        return None;
    }
    let elements = data.get("elements").and_then(|v| v.as_array())?;
    let frame_w = data
        .get("frame")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.as_f64())
        .unwrap_or(1440.0)
        .max(1.0);
    let frame_h = data
        .get("frame")
        .and_then(|v| v.as_array())
        .and_then(|a| a.get(1))
        .and_then(|v| v.as_f64())
        .unwrap_or(900.0)
        .max(1.0);
    let mut lines = Vec::new();
    for el in elements.iter().take(60) {
        let role = el.get("role").and_then(|v| v.as_str()).unwrap_or("el");
        let title = el
            .get("title")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| el.get("label").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()))
            .or_else(|| el.get("placeholder").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()))
            .or_else(|| el.get("value").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()))
            .unwrap_or("")
            .trim();
        let n_prefix = el
            .get("n")
            .and_then(|v| v.as_u64())
            .map(|n| format!("#{n} "))
            .unwrap_or_default();
        let coords = if let (Some(x), Some(y), Some(w), Some(h)) = (
            el.get("x").and_then(|v| v.as_f64()),
            el.get("y").and_then(|v| v.as_f64()),
            el.get("w").and_then(|v| v.as_f64()),
            el.get("h").and_then(|v| v.as_f64()),
        ) {
            let cx = ((x + w / 2.0) / frame_w).clamp(0.0, 1.0);
            let cy = ((y + h / 2.0) / frame_h).clamp(0.0, 1.0);
            format!(" @({cx:.2},{cy:.2})")
        } else {
            el.get("rect")
                .and_then(|v| v.as_array())
                .filter(|r| r.len() >= 4)
                .map(|r| {
                    let x = r[0].as_f64().unwrap_or(0.0) + r[2].as_f64().unwrap_or(0.0) / 2.0;
                    let y = r[1].as_f64().unwrap_or(0.0) + r[3].as_f64().unwrap_or(0.0) / 2.0;
                    format!(
                        " @({:.2},{:.2})",
                        (x / frame_w).clamp(0.0, 1.0),
                        (y / frame_h).clamp(0.0, 1.0)
                    )
                })
                .unwrap_or_default()
        };
        if !title.is_empty() || !coords.is_empty() || !n_prefix.is_empty() {
            lines.push(format!("- {n_prefix}{role} \"{title}\"{coords}"));
        }
    }
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

fn extract_element_ref(cmd: &str, table: &Option<String>) -> Option<serde_json::Value> {
    let table_id = table.as_ref()?;
    let mut parts = cmd.split_whitespace();
    let verb = parts.next()?.to_ascii_lowercase();
    if !matches!(verb.as_str(), "press" | "type" | "focus") {
        return None;
    }
    let second = parts.next()?;
    let n: u64 = second.strip_prefix('#')?.parse().ok()?;
    Some(serde_json::json!({ "table": table_id, "n": n }))
}

struct TurnContext<'a> {
    state: &'a Arc<AppState>,
    session_id: &'a str,
    mode: &'a str,
    frontmost_app: &'a Option<String>,
    latest_screen_jpeg_b64: &'a Option<String>,
    latest_ax_summary: &'a Option<String>,
    latest_ax_table: &'a Option<String>,
    latest_ax_frame_seq: Option<u32>,
    recent_history: &'a mut Vec<String>,
    pending_ciba: &'a mut HashMap<String, (String, String)>,
}

/// Runs one observe -> plan -> IFC-gate -> dispatch turn.
/// Returns `true` if OS commands were dispatched and the autonomous loop should
/// wait for `computer.command.results` to continue.
async fn execute_plan_turn(
    socket: &mut WebSocket,
    ctx: &mut TurnContext<'_>,
    goal: &str,
    step_idx: u8,
) -> bool {
    let model = std::env::var("FREEWILL_MODEL").unwrap_or_else(|_| "gpt-4o".to_string());
    let mut enriched_prompt = format!("User goal: {goal}\nStep: {step_idx}");
    if let Some(app) = ctx.frontmost_app {
        enriched_prompt.push_str(&format!("\nFrontmost app: {app}"));
    }
    if let Some(ax) = ctx.latest_ax_summary {
        enriched_prompt.push_str(&format!("\nVisible UI elements:\n{ax}"));
    }
    if !ctx.recent_history.is_empty() {
        enriched_prompt.push_str(&format!(
            "\nRecent actions:\n{}",
            ctx.recent_history.join("\n")
        ));
    }
    let plan_req = PlanRequest {
        model,
        prompt: enriched_prompt,
        target_app: ctx.frontmost_app.clone(),
        taint: TaintLevel::UntrustedScreen,
        screen_jpeg_b64: ctx.latest_screen_jpeg_b64.clone(),
    };
    let mut dispatched_os = false;
    let mut saw_done = false;
    let mut wire_cmds: Vec<serde_json::Value> = Vec::new();
    match plan_and_gate(State(ctx.state.clone()), Json(plan_req)).await {
        Ok(Json(plan_res)) => {
            for (cmd, receipt) in plan_res
                .raw_commands
                .iter()
                .zip(plan_res.gated_actions.iter())
            {
                let trimmed = cmd.trim().trim_matches('`').trim();
                let lower = trimmed.to_ascii_lowercase();
                if lower == "done" {
                    saw_done = true;
                    continue;
                }
                if lower.starts_with("say ") {
                    let reply = trimmed[4..].trim().trim_matches('"');
                    let ev = make_envelope(
                        "say",
                        ctx.session_id,
                        serde_json::json!({ "text": reply }),
                    );
                    let _ = socket.send(Message::Text(ev.into())).await;
                    continue;
                }
                let is_os_cmd = [
                    "click",
                    "doubleclick",
                    "rightclick",
                    "type",
                    "press",
                    "focus",
                    "open",
                    "scroll",
                    "drag",
                    "move",
                    "wait",
                ]
                .iter()
                .any(|k| lower.starts_with(k));
                if !is_os_cmd {
                    let ev = make_envelope(
                        "say",
                        ctx.session_id,
                        serde_json::json!({ "text": trimmed }),
                    );
                    let _ = socket.send(Message::Text(ev.into())).await;
                    continue;
                }
                match receipt.verdict {
                    GateVerdict::Allow => {
                        let cmd_id =
                            format!("cmd-{}", MSG_SEQ.fetch_add(1, Ordering::Relaxed));
                        let mut wire = serde_json::json!({
                            "cmd_id": cmd_id,
                            "line": trimmed,
                            "mode": ctx.mode,
                        });
                        if let Some(seq) = ctx.latest_ax_frame_seq {
                            wire["frame_seq"] = serde_json::json!(seq);
                        }
                        if let Some(el_ref) = extract_element_ref(trimmed, ctx.latest_ax_table) {
                            wire["element"] = el_ref;
                        }
                        wire_cmds.push(wire);
                        ctx.recent_history.push(format!("sent {cmd_id}: {trimmed}"));
                        dispatched_os = true;
                    }
                    GateVerdict::RequireCiba => {
                        let ciba_id =
                            format!("ciba-{}", MSG_SEQ.fetch_add(1, Ordering::Relaxed));
                        ctx.pending_ciba.insert(
                            ciba_id.clone(),
                            (cmd.clone(), receipt.receipt_blake3.clone()),
                        );
                        let ev = make_envelope(
                            "confirm.request",
                            ctx.session_id,
                            serde_json::json!({
                                "confirm_id": ciba_id,
                                "cmd_id": ciba_id,
                                "summary": format!("{cmd} ({})", receipt.reason),
                                "countdown_s": 15.0,
                            }),
                        );
                        let _ = socket.send(Message::Text(ev.into())).await;
                    }
                    GateVerdict::Deny => {
                        let ev = make_envelope(
                            "say",
                            ctx.session_id,
                            serde_json::json!({
                                "text": format!(
                                    "Blocked by Freewill IFC ({}): {}",
                                    &receipt.receipt_blake3[..12],
                                    receipt.reason
                                ),
                            }),
                        );
                        let _ = socket.send(Message::Text(ev.into())).await;
                    }
                }
            }
            if !wire_cmds.is_empty() {
                let ev = make_envelope(
                    "computer.commands",
                    ctx.session_id,
                    serde_json::json!({ "cmds": wire_cmds }),
                );
                let _ = socket.send(Message::Text(ev.into())).await;
            }
        }
        Err((_, err)) => {
            let ev = make_envelope(
                "say",
                ctx.session_id,
                serde_json::json!({
                    "text": format!("Planner error (check lunarproxy/LLM): {err}"),
                }),
            );
            let _ = socket.send(Message::Text(ev.into())).await;
        }
    }
    if ctx.recent_history.len() > 16 {
        let drain = ctx.recent_history.len() - 16;
        ctx.recent_history.drain(..drain);
    }
    dispatched_os && !saw_done
}

const MAX_AUTONOMOUS_STEPS: u8 = 8;

async fn handle_socket(mut socket: WebSocket, state: Arc<AppState>) {
    let session_id = format!("fw-sess-{}", MSG_SEQ.fetch_add(1, Ordering::Relaxed));
    let mut mode = "dry-run".to_string();
    let mut frontmost_app: Option<String> = None;
    let mut latest_screen_jpeg_b64: Option<String> = None;
    let mut latest_ax_summary: Option<String> = None;
    let mut latest_ax_table: Option<String> = None;
    let mut latest_ax_frame_seq: Option<u32> = None;
    let mut recent_history: Vec<String> = Vec::new();
    let mut audio_pcm_buf: Vec<u8> = Vec::new();
    let mut pending_ciba: HashMap<String, (String, String)> = HashMap::new();
    let mut active_goal: Option<(String, String, u8)> = None;

    while let Some(Ok(msg)) = socket.recv().await {
        let text = match msg {
            Message::Text(t) => t,
            Message::Binary(bytes) => {
                match parse_x_media(&bytes) {
                    Some((1, jpeg)) => {
                        latest_screen_jpeg_b64 =
                            Some(base64::engine::general_purpose::STANDARD.encode(jpeg));
                    }
                    Some((2, pcm)) => {
                        audio_pcm_buf.extend_from_slice(pcm);
                    }
                    _ => {}
                }
                continue;
            }
            _ => continue,
        };
        let Ok(env) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        let ev_type = env.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let data = env.get("data").cloned().unwrap_or_else(|| serde_json::json!({}));

        match ev_type {
            "session.create" => {
                if let Some(m) = data.get("mode").and_then(|v| v.as_str()) {
                    mode = m.to_string();
                }
                let ready = make_envelope(
                    "session.created",
                    &session_id,
                    serde_json::json!({
                        "session": session_id,
                        "mode": mode,
                        "brain": "freewill-bridge/0.2",
                    }),
                );
                let _ = socket.send(Message::Text(ready.into())).await;
            }
            "client.state" => {
                frontmost_app = data
                    .get("frontmost_app")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
            }
            "ax.elements" => {
                if let Some(t) = data.get("table").and_then(|v| v.as_str()) {
                    latest_ax_table = Some(t.to_string());
                }
                if let Some(seq) = data.get("frame_seq").and_then(|v| v.as_u64()) {
                    latest_ax_frame_seq = Some(seq as u32);
                }
                if let Some(summary) = format_ax_summary(&data) {
                    latest_ax_summary = Some(summary);
                }
            }
            "input.cancel" | "task.cancel" => {
                if let Some((task_id, goal, _)) = active_goal.take() {
                    let cancelled = make_envelope(
                        "task.updated",
                        &session_id,
                        serde_json::json!({
                            "task_id": task_id,
                            "state": "cancelled",
                            "title": goal,
                            "origin": "user",
                        }),
                    );
                    let _ = socket.send(Message::Text(cancelled.into())).await;
                }
            }
            "computer.command.results" => {
                if let Some(results) = data.get("results").and_then(|v| v.as_array()) {
                    for r in results {
                        let ok = r.get("ok").and_then(|v| v.as_bool()).unwrap_or(true);
                        let id = r.get("cmd_id").and_then(|v| v.as_str()).unwrap_or("cmd");
                        let err = r.get("error").and_then(|v| v.as_str()).unwrap_or("");
                        let summary = if ok {
                            format!("result {id}: ok")
                        } else {
                            format!("result {id}: failed ({err})")
                        };
                        recent_history.push(summary);
                    }
                    if recent_history.len() > 16 {
                        let drain = recent_history.len() - 16;
                        recent_history.drain(..drain);
                    }
                }
                if let Some((task_id, goal, steps)) = active_goal.take() {
                    if steps < MAX_AUTONOMOUS_STEPS {
                        let next_step = steps + 1;
                        let mut ctx = TurnContext {
                            state: &state,
                            session_id: &session_id,
                            mode: &mode,
                            frontmost_app: &frontmost_app,
                            latest_screen_jpeg_b64: &latest_screen_jpeg_b64,
                            latest_ax_summary: &latest_ax_summary,
                            latest_ax_table: &latest_ax_table,
                            latest_ax_frame_seq,
                            recent_history: &mut recent_history,
                            pending_ciba: &mut pending_ciba,
                        };
                        let keep_going =
                            execute_plan_turn(&mut socket, &mut ctx, &goal, next_step).await;
                        if keep_going {
                            active_goal = Some((task_id, goal, next_step));
                        } else {
                            let done = make_envelope(
                                "task.updated",
                                &session_id,
                                serde_json::json!({
                                    "task_id": task_id,
                                    "state": "done",
                                    "title": goal,
                                    "origin": "user",
                                }),
                            );
                            let _ = socket.send(Message::Text(done.into())).await;
                        }
                    } else {
                        let done = make_envelope(
                            "task.updated",
                            &session_id,
                            serde_json::json!({
                                "task_id": task_id,
                                "state": "done",
                                "title": goal,
                                "origin": "user",
                            }),
                        );
                        let _ = socket.send(Message::Text(done.into())).await;
                    }
                }
            }
            "input.text.append" | "task.text" | "input.audio.end" => {
                let prompt = if ev_type == "input.audio.end" {
                    let pcm = std::mem::take(&mut audio_pcm_buf);
                    match transcribe_audio(&state, &pcm).await {
                        Ok(t) if !t.is_empty() => t,
                        Ok(_) => {
                            let ev = make_envelope(
                                "say",
                                &session_id,
                                serde_json::json!({ "text": "Didn't catch any speech." }),
                            );
                            let _ = socket.send(Message::Text(ev.into())).await;
                            continue;
                        }
                        Err(e) => {
                            let ev = make_envelope(
                                "say",
                                &session_id,
                                serde_json::json!({ "text": format!("Voice STT error: {e}") }),
                            );
                            let _ = socket.send(Message::Text(ev.into())).await;
                            continue;
                        }
                    }
                } else {
                    data.get("text")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string()
                };
                let task_id = format!("task-{}", MSG_SEQ.fetch_add(1, Ordering::Relaxed));
                let _ = socket
                    .send(Message::Text(
                        make_envelope(
                            "task.updated",
                            &session_id,
                            serde_json::json!({
                                "task_id": task_id,
                                "state": "running",
                                "title": prompt,
                                "origin": "user",
                            }),
                        )
                        .into(),
                    ))
                    .await;
                recent_history.push(format!("user: {prompt}"));
                let mut ctx = TurnContext {
                    state: &state,
                    session_id: &session_id,
                    mode: &mode,
                    frontmost_app: &frontmost_app,
                    latest_screen_jpeg_b64: &latest_screen_jpeg_b64,
                    latest_ax_summary: &latest_ax_summary,
                    latest_ax_table: &latest_ax_table,
                    latest_ax_frame_seq,
                    recent_history: &mut recent_history,
                    pending_ciba: &mut pending_ciba,
                };
                let keep_going = execute_plan_turn(&mut socket, &mut ctx, &prompt, 1).await;
                if keep_going {
                    active_goal = Some((task_id, prompt, 1));
                } else {
                    let done = make_envelope(
                        "task.updated",
                        &session_id,
                        serde_json::json!({
                            "task_id": task_id,
                            "state": "done",
                            "title": prompt,
                            "origin": "user",
                        }),
                    );
                    let _ = socket.send(Message::Text(done.into())).await;
                }
            }
            "confirm.reply" | "confirm.response" => {
                let ciba_id = data
                    .get("confirm_id")
                    .or_else(|| data.get("id"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let approved = data
                    .get("approved")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if let Some((cmd, receipt_blake3)) = pending_ciba.remove(ciba_id) {
                    let decision = if approved { "approve" } else { "deny" };
                    let _ = state
                        .http
                        .post(format!(
                            "{}/api/ciba/{ciba_id}/{decision}",
                            state.abzu_broker_url
                        ))
                        .json(&serde_json::json!({
                            "command": cmd,
                            "receipt_blake3": receipt_blake3,
                        }))
                        .send()
                        .await;
                    if approved {
                        let cmd_id = format!(
                            "cmd-{}",
                            MSG_SEQ.fetch_add(1, Ordering::Relaxed)
                        );
                        let exec_ev = make_envelope(
                            "computer.commands",
                            &session_id,
                            serde_json::json!({
                                "cmds": [{
                                    "cmd_id": cmd_id,
                                    "line": cmd,
                                    "mode": mode,
                                }]
                            }),
                        );
                        let _ = socket.send(Message::Text(exec_ev.into())).await;
                    }
                    let ev = make_envelope(
                        "say",
                        &session_id,
                        serde_json::json!({
                            "text": format!(
                                "CIBA {}: {} (blake3:{})",
                                if approved { "APPROVED" } else { "DENIED" },
                                cmd,
                                &receipt_blake3[..12]
                            ),
                        }),
                    );
                    let _ = socket.send(Message::Text(ev.into())).await;
                }
            }
            _ => {}
        }
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let bind = std::env::var("FREEWILL_BIND").unwrap_or_else(|_| "127.0.0.1:7435".to_string());
    let llm_base_url = std::env::var("FREEWILL_LLM_BASE_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:8790/v1".to_string());
    let llm_api_key = std::env::var("FREEWILL_LLM_API_KEY").unwrap_or_default();
    let abzu_broker_url = std::env::var("ABZU_BROKER_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:7420".to_string());

    let state = Arc::new(AppState {
        http: reqwest::Client::new(),
        llm_base_url: llm_base_url.trim_end_matches('/').to_string(),
        llm_api_key,
        abzu_broker_url: abzu_broker_url.trim_end_matches('/').to_string(),
        recent_receipts: Arc::new(tokio::sync::RwLock::new(Vec::new())),
        vpp: Arc::new(tokio::sync::Mutex::new(vpp::VppAuditor::default())),
    });

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/session", get(ws_session))
        .route("/v1/receipts", get(list_receipts))
        .route("/v1/vpp", get(get_vpp_status))
        .route("/v1/action/gate", post(gate_action))
        .route("/v1/screen/plan", post(plan_and_gate))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .expect("bind freewill-bridge");
    info!("freewill-bridge listening on http://{bind} (ws://{bind}/v1/session)");
    axum::serve(listener, app)
        .await
        .expect("serve freewill-bridge");
}

#[cfg(test)]
mod tests {
    use super::parse_screen_jpeg;

    #[test]
    fn parses_x_media_screen_frame_and_ignores_audio() {
        let mut frame = vec![1u8; 13];
        frame.extend_from_slice(b"\xff\xd8\xff\xe0");
        assert_eq!(parse_screen_jpeg(&frame), Some(&b"\xff\xd8\xff\xe0"[..]));

        let mut audio = vec![2u8; 13];
        audio.extend_from_slice(&[0u8; 16]);
        assert_eq!(parse_screen_jpeg(&audio), None);
    }
}
