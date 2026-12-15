#![forbid(unsafe_code)]

use std::process::Command;

#[derive(Debug, Clone, PartialEq)]
pub enum ParsedCommand {
    Click { x: f64, y: f64 },
    TypeText(String),
    Press(String),
    Scroll { direction: String, amount: i32 },
    Unsupported(String),
}

#[derive(Debug, Clone)]
pub struct ExecutionOutcome {
    pub ok: bool,
    pub detail: String,
}

pub fn parse_command(line: &str) -> ParsedCommand {
    let trimmed = line.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("click ") {
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() >= 3 {
            if let (Ok(x), Ok(y)) = (parts[1].parse::<f64>(), parts[2].parse::<f64>()) {
                return ParsedCommand::Click {
                    x: x.clamp(0.0, 1.0),
                    y: y.clamp(0.0, 1.0),
                };
            }
        }
    } else if lower.starts_with("type ") {
        let rest = trimmed[5..].trim();
        let unquoted = rest
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(rest);
        return ParsedCommand::TypeText(unquoted.to_string());
    } else if lower.starts_with("press ") {
        return ParsedCommand::Press(trimmed[6..].trim().to_string());
    } else if lower.starts_with("scroll ") {
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        let dir = parts.get(1).copied().unwrap_or("down").to_string();
        let amount = parts.get(2).and_then(|s| s.parse::<i32>().ok()).unwrap_or(3);
        return ParsedCommand::Scroll {
            direction: dir,
            amount,
        };
    }
    ParsedCommand::Unsupported(trimmed.to_string())
}

pub fn current_os_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "unknown"
    }
}

pub fn frontmost_app_id() -> String {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("osascript")
            .args([
                "-e",
                r#"tell application "System Events" to get bundle identifier of first application process whose frontmost is true"#,
            ])
            .output()
        {
            if out.status.success() {
                let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !id.is_empty() {
                    return id;
                }
            }
        }
        "com.apple.Finder".to_string()
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("xdotool")
            .args(["getactivewindow", "getwindowclassname"])
            .output()
        {
            if out.status.success() {
                let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !id.is_empty() {
                    return id;
                }
            }
        }
        "linux.desktop".to_string()
    }
    #[cfg(target_os = "windows")]
    {
        "windows.desktop".to_string()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        "unknown.desktop".to_string()
    }
}

pub fn execute_command(line: &str, drive_mode: bool) -> ExecutionOutcome {
    let parsed = parse_command(line);
    if !drive_mode {
        return ExecutionOutcome {
            ok: true,
            detail: format!("[dry-run:{}] {:?}", current_os_name(), parsed),
        };
    }

    match parsed {
        ParsedCommand::Click { x, y } => exec_click(x, y),
        ParsedCommand::TypeText(text) => exec_type(&text),
        ParsedCommand::Press(key) => exec_press(&key),
        ParsedCommand::Scroll { direction, amount } => exec_scroll(&direction, amount),
        ParsedCommand::Unsupported(raw) => ExecutionOutcome {
            ok: false,
            detail: format!("unsupported command: {raw}"),
        },
    }
}

fn run_tool(bin: &str, args: &[String]) -> ExecutionOutcome {
    match Command::new(bin).args(args).output() {
        Ok(out) if out.status.success() => ExecutionOutcome {
            ok: true,
            detail: format!("executed via {bin}"),
        },
        Ok(out) => ExecutionOutcome {
            ok: false,
            detail: format!(
                "{bin} exited {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        },
        Err(e) => ExecutionOutcome {
            ok: false,
            detail: format!("failed to launch {bin}: {e}"),
        },
    }
}

fn exec_click(x: f64, y: f64) -> ExecutionOutcome {
    #[cfg(target_os = "linux")]
    {
        // Map normalized [0..1] onto 1920x1080 fallback if display size isn't queried.
        let px = (x * 1920.0).round() as i32;
        let py = (y * 1080.0).round() as i32;
        run_tool(
            "xdotool",
            &[
                "mousemove".into(),
                px.to_string(),
                py.to_string(),
                "click".into(),
                "1".into(),
            ],
        )
    }
    #[cfg(target_os = "macos")]
    {
        ExecutionOutcome {
            ok: true,
            detail: format!(
                "macos click ({x:.2},{y:.2}) — use app/ FreefallApp for native CGEvent clicks"
            ),
        }
    }
    #[cfg(target_os = "windows")]
    {
        ExecutionOutcome {
            ok: false,
            detail: format!("windows click ({x:.2},{y:.2}) requires UIA/SendInput helper"),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        ExecutionOutcome {
            ok: false,
            detail: format!("unsupported OS for click ({x:.2},{y:.2})"),
        }
    }
}

fn exec_type(text: &str) -> ExecutionOutcome {
    #[cfg(target_os = "linux")]
    {
        run_tool(
            "xdotool",
            &["type".into(), "--clearmodifiers".into(), text.to_string()],
        )
    }
    #[cfg(target_os = "macos")]
    {
        let escaped = text.replace('\\', "\\\\").replace('"', "\\\"");
        run_tool(
            "osascript",
            &[
                "-e".into(),
                format!(r#"tell application "System Events" to keystroke "{escaped}""#),
            ],
        )
    }
    #[cfg(target_os = "windows")]
    {
        let escaped = text.replace('\'', "''");
        run_tool(
            "powershell",
            &[
                "-NoProfile".into(),
                "-Command".into(),
                format!(
                    "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait('{escaped}')"
                ),
            ],
        )
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        ExecutionOutcome {
            ok: false,
            detail: format!("unsupported OS for type ({} chars)", text.len()),
        }
    }
}

fn exec_press(key: &str) -> ExecutionOutcome {
    #[cfg(target_os = "linux")]
    {
        run_tool("xdotool", &["key".into(), key.to_string()])
    }
    #[cfg(target_os = "macos")]
    {
        let script = match key.to_ascii_lowercase().as_str() {
            "return" | "enter" => r#"tell application "System Events" to key code 36"#,
            "escape" | "esc" => r#"tell application "System Events" to key code 53"#,
            "tab" => r#"tell application "System Events" to key code 48"#,
            _ => r#"tell application "System Events" to key code 36"#,
        };
        run_tool("osascript", &["-e".into(), script.into()])
    }
    #[cfg(target_os = "windows")]
    {
        let lower = key.to_ascii_lowercase();
        let win_key = match lower.as_str() {
            "return" | "enter" => "{ENTER}",
            "escape" | "esc" => "{ESC}",
            "tab" => "{TAB}",
            other => other,
        };
        run_tool(
            "powershell",
            &[
                "-NoProfile".into(),
                "-Command".into(),
                format!(
                    "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait('{win_key}')"
                ),
            ],
        )
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        ExecutionOutcome {
            ok: false,
            detail: format!("unsupported OS for press {key}"),
        }
    }
}

fn exec_scroll(direction: &str, amount: i32) -> ExecutionOutcome {
    #[cfg(target_os = "linux")]
    {
        let btn = if direction.eq_ignore_ascii_case("up") {
            "4"
        } else {
            "5"
        };
        run_tool(
            "xdotool",
            &[
                "click".into(),
                "--repeat".into(),
                amount.max(1).to_string(),
                btn.into(),
            ],
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        ExecutionOutcome {
            ok: true,
            detail: format!(
                "[{}:scroll] {direction} {amount} (acknowledged)",
                current_os_name()
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_freefall_commands() {
        assert_eq!(
            parse_command("click 0.25 0.75"),
            ParsedCommand::Click { x: 0.25, y: 0.75 }
        );
        assert_eq!(
            parse_command(r#"type "hello world""#),
            ParsedCommand::TypeText("hello world".into())
        );
        assert_eq!(
            parse_command("press Return"),
            ParsedCommand::Press("Return".into())
        );
        assert_eq!(
            parse_command("scroll down 5"),
            ParsedCommand::Scroll {
                direction: "down".into(),
                amount: 5
            }
        );
    }

    #[test]
    fn dry_run_never_mutates_os() {
        let out = execute_command("click 0.50 0.50", false);
        assert!(out.ok);
        assert!(out.detail.contains("dry-run"));
    }
}
