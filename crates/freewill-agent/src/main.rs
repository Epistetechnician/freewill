#![forbid(unsafe_code)]

mod os;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio_tungstenite::{connect_async, tungstenite::Message};
use tracing::info;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn envelope(ev_type: &str, session_id: &str, seq: u64, payload: Value) -> String {
    json!({
        "v": 1,
        "type": ev_type,
        "ts_ms": now_ms(),
        "seq": seq,
        "session_id": session_id,
        "payload": payload,
    })
    .to_string()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let bridge_url = std::env::var("FREEWILL_BRIDGE_WS")
        .unwrap_or_else(|_| "ws://127.0.0.1:7435/v1/session".to_string());
    let mode = std::env::var("FREEWILL_MODE").unwrap_or_else(|_| "dry-run".to_string());
    let drive_mode = mode.eq_ignore_ascii_case("drive");

    info!(
        "freewill-agent ({}) connecting to {bridge_url} [mode={mode}]",
        os::current_os_name()
    );

    let (ws_stream, _) = connect_async(&bridge_url).await?;
    let (mut write, mut read) = ws_stream.split();

    let mut seq = 1u64;
    let create_msg = envelope(
        "session.create",
        "",
        seq,
        json!({
            "mode": mode,
            "os": os::current_os_name(),
            "capabilities": { "ax_tree": true, "pixels": false }
        }),
    );
    seq += 1;
    write.send(Message::Text(create_msg.into())).await?;

    let mut session_id = String::new();
    let mut stdin_lines = BufReader::new(tokio::io::stdin()).lines();

    println!(
        "Connected ({}) [mode={}]. Type a task and press Enter (Ctrl+C to quit):",
        os::current_os_name(),
        mode
    );

    loop {
        tokio::select! {
            ws_item = read.next() => {
                let Some(Ok(msg)) = ws_item else {
                    break;
                };
                if let Message::Text(text) = msg {
                    if let Ok(env) = serde_json::from_str::<Value>(&text) {
                        let ev_type = env.get("type").and_then(Value::as_str).unwrap_or("");
                        if let Some(sid) = env.get("session_id").and_then(Value::as_str) {
                            if !sid.is_empty() {
                                session_id = sid.to_string();
                            }
                        }
                        let payload = env.get("payload").cloned().unwrap_or(Value::Null);
                        match ev_type {
                            "session.created" => {
                                println!("[session.created] id={session_id}");
                            }
                            "say" => {
                                if let Some(s) = payload.get("text").and_then(Value::as_str) {
                                    println!("[freewill] {s}");
                                }
                            }
                            "computer.commands" => {
                                if let Some(cmds) = payload.get("commands").and_then(Value::as_array) {
                                    let mut results = Vec::new();
                                    for c in cmds {
                                        let cmd_id = c.get("cmd_id").and_then(Value::as_str).unwrap_or("cmd");
                                        let line = c.get("line").and_then(Value::as_str).unwrap_or("");
                                        let outcome = os::execute_command(line, drive_mode);
                                        println!("[exec:{cmd_id}] {} -> {} ({})", line, outcome.ok, outcome.detail);
                                        results.push(json!({
                                            "cmd_id": cmd_id,
                                            "ok": outcome.ok,
                                            "detail": outcome.detail,
                                        }));
                                    }
                                    let res_msg = envelope(
                                        "computer.command.results",
                                        &session_id,
                                        seq,
                                        json!({ "results": results }),
                                    );
                                    seq += 1;
                                    let _ = write.send(Message::Text(res_msg.into())).await;
                                }
                            }
                            "confirm.request" => {
                                let cid = payload.get("confirm_id").and_then(Value::as_str).unwrap_or("");
                                let prompt = payload.get("prompt").and_then(Value::as_str).unwrap_or("Approve action?");
                                println!("[CIBA REQUIRED] id={cid}: {prompt}");
                                println!("Type `approve {cid}` or `deny {cid}` to respond.");
                            }
                            "task.updated" => {
                                if let Some(status) = payload.get("status").and_then(Value::as_str) {
                                    println!("[task] {status}");
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            line_res = stdin_lines.next_line() => {
                let Ok(Some(line)) = line_res else {
                    break;
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(cid) = trimmed.strip_prefix("approve ") {
                    let reply = envelope("confirm.reply", &session_id, seq, json!({
                        "confirm_id": cid.trim(),
                        "approved": true,
                    }));
                    seq += 1;
                    write.send(Message::Text(reply.into())).await?;
                    continue;
                }
                if let Some(cid) = trimmed.strip_prefix("deny ") {
                    let reply = envelope("confirm.reply", &session_id, seq, json!({
                        "confirm_id": cid.trim(),
                        "approved": false,
                    }));
                    seq += 1;
                    write.send(Message::Text(reply.into())).await?;
                    continue;
                }

                let app_id = os::frontmost_app_id();
                let state_msg = envelope("client.state", &session_id, seq, json!({
                    "frontmost_app": app_id,
                    "os": os::current_os_name(),
                }));
                seq += 1;
                write.send(Message::Text(state_msg.into())).await?;

                let task_msg = envelope("input.text.append", &session_id, seq, json!({
                    "text": trimmed,
                }));
                seq += 1;
                write.send(Message::Text(task_msg.into())).await?;
            }
        }
    }

    Ok(())
}
