#![forbid(unsafe_code)]

mod policy;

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
}

#[derive(Serialize)]
struct HealthResponse {
    ok: bool,
    service: &'static str,
    llm_base_url: String,
    abzu_broker_url: String,
    abzu_broker_reachable: bool,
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
    let broker_ok = state
        .http
        .get(format!("{}/api/health", state.abzu_broker_url))
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false);

    Json(HealthResponse {
        ok: true,
        service: "freewill-bridge",
        llm_base_url: state.llm_base_url.clone(),
        abzu_broker_url: state.abzu_broker_url.clone(),
        abzu_broker_reachable: broker_ok,
    })
}

async fn journal_to_abzu(state: &AppState, action: &ProposedAction, receipt: &GateReceipt) {
    let payload = serde_json::json!({
        "source": "freewill-bridge",
        "command": action.command,
        "target_app": action.target_app,
        "taint": receipt.taint,
        "verdict": receipt.verdict,
        "action_tier": receipt.action_tier,
        "receipt_blake3": receipt.receipt_blake3,
    });
    let _ = state
        .http
        .post(format!("{}/api/ingest", state.abzu_broker_url))
        .json(&payload)
        .send()
        .await;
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
    let user_content = match &req.screen_jpeg_b64 {
        Some(b64) if !b64.is_empty() => serde_json::json!([
            { "type": "text", "text": req.prompt },
            { "type": "image_url", "image_url": { "url": format!("data:image/jpeg;base64,{b64}") } }
        ]),
        _ => serde_json::json!(req.prompt),
    };

    let body = serde_json::json!({
        "model": req.model,
        "stream": false,
        "messages": [
            {
                "role": "system",
                "content": "Respond with one macOS Freefall command per line: use `say <text>` for conversation or questions, and `click`, `type`, `press`, or `scroll` only when the user asks to act on screen."
            },
            {
                "role": "user",
                "content": user_content
            }
        ]
    });

    let mut builder = state
        .http
        .post(format!("{}/chat/completions", state.llm_base_url))
        .json(&body);
    if !state.llm_api_key.is_empty() {
        builder = builder.bearer_auth(&state.llm_api_key);
    }

    let resp = builder
        .send()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("LLM proxy error: {e}")))?;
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

    let content = payload["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or("");
    let raw_commands: Vec<String> = content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect();

    let gated_actions: Vec<GateReceipt> = raw_commands
        .iter()
        .map(|cmd| {
            evaluate_action(&ProposedAction {
                command: cmd.clone(),
                target_app: req.target_app.clone(),
                taint: req.taint,
                user_confirmed: false,
            })
        })
        .collect();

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
/// Returns the JPEG payload slice when `kind == 1` (`screen_frame`).
fn parse_screen_jpeg(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() > 13 && frame[0] == 1 {
        Some(&frame[13..])
    } else {
        None
    }
}

async fn handle_socket(mut socket: WebSocket, state: Arc<AppState>) {
    let session_id = format!("fw-sess-{}", MSG_SEQ.fetch_add(1, Ordering::Relaxed));
    let mut mode = "dry-run".to_string();
    let mut frontmost_app: Option<String> = None;
    let mut latest_screen_jpeg_b64: Option<String> = None;
    let mut pending_ciba: HashMap<String, (String, String)> = HashMap::new();

    while let Some(Ok(msg)) = socket.recv().await {
        let text = match msg {
            Message::Text(t) => t,
            Message::Binary(bytes) => {
                if let Some(jpeg) = parse_screen_jpeg(&bytes) {
                    latest_screen_jpeg_b64 =
                        Some(base64::engine::general_purpose::STANDARD.encode(jpeg));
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
                        "brain": "freewill-bridge/0.1",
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
            "input.text.append" | "task.text" => {
                let prompt = data
                    .get("text")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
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
                let model = std::env::var("FREEWILL_MODEL")
                    .unwrap_or_else(|_| "gpt-4o-mini".to_string());
                let plan_req = PlanRequest {
                    model,
                    prompt: prompt.clone(),
                    target_app: frontmost_app.clone(),
                    taint: TaintLevel::UntrustedScreen,
                    screen_jpeg_b64: latest_screen_jpeg_b64.clone(),
                };
                match plan_and_gate(State(state.clone()), Json(plan_req)).await {
                    Ok(Json(plan_res)) => {
                        for (cmd, receipt) in plan_res
                            .raw_commands
                            .iter()
                            .zip(plan_res.gated_actions.iter())
                        {
                            let trimmed = cmd.trim().trim_matches('`').trim();
                            let lower = trimmed.to_ascii_lowercase();
                            if lower.starts_with("say ") {
                                let reply = trimmed[4..].trim().trim_matches('"');
                                let ev = make_envelope(
                                    "say",
                                    &session_id,
                                    serde_json::json!({ "text": reply }),
                                );
                                let _ = socket.send(Message::Text(ev.into())).await;
                                continue;
                            }
                            let is_os_cmd = ["click", "type", "press", "scroll", "move", "wait"]
                                .iter()
                                .any(|k| lower.starts_with(k));
                            if !is_os_cmd {
                                let ev = make_envelope(
                                    "say",
                                    &session_id,
                                    serde_json::json!({ "text": trimmed }),
                                );
                                let _ = socket.send(Message::Text(ev.into())).await;
                                continue;
                            }
                            match receipt.verdict {
                                GateVerdict::Allow => {
                                    let ev = make_envelope(
                                        "say",
                                        &session_id,
                                        serde_json::json!({
                                            "text": format!(
                                                "ALLOW [{}]: {} (blake3:{})",
                                                format!("{:?}", receipt.action_tier).to_lowercase(),
                                                cmd,
                                                &receipt.receipt_blake3[..12]
                                            ),
                                        }),
                                    );
                                    let _ = socket.send(Message::Text(ev.into())).await;
                                }
                                GateVerdict::RequireCiba => {
                                    let ciba_id = format!(
                                        "ciba-{}",
                                        MSG_SEQ.fetch_add(1, Ordering::Relaxed)
                                    );
                                    pending_ciba.insert(
                                        ciba_id.clone(),
                                        (cmd.clone(), receipt.receipt_blake3.clone()),
                                    );
                                    let ev = make_envelope(
                                        "confirm.request",
                                        &session_id,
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
                                        &session_id,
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
                    }
                    Err((_, err)) => {
                        let ev = make_envelope(
                            "say",
                            &session_id,
                            serde_json::json!({
                                "text": format!("Planner error (check lunarproxy/LLM): {err}"),
                            }),
                        );
                        let _ = socket.send(Message::Text(ev.into())).await;
                    }
                }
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
    });

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/session", get(ws_session))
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
