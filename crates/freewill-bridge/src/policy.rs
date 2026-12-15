#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Dual-Lattice taint level mirroring `abzu-lattice` non-interference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintLevel {
    /// Direct user voice/text input from the local macOS shell.
    TrustedUser,
    /// Derived from local app accessibility metadata or allowlisted apps.
    LocalApp,
    /// Derived from arbitrary screen pixels (browsers, emails, chat, PDFs).
    UntrustedScreen,
}

/// Authority / blast-radius tier of an OS or MCP action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionTier {
    /// Read-only / non-destructive navigation (scroll, move, focus).
    Navigation,
    /// Reversible UI input (click, type in non-sensitive app).
    StandardInput,
    /// High-risk / irreversible (terminal, password manager, wallet, send, delete, pay).
    Privileged,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposedAction {
    pub command: String,
    pub target_app: Option<String>,
    pub taint: TaintLevel,
    #[serde(default)]
    pub user_confirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateVerdict {
    Allow,
    RequireCiba,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateReceipt {
    pub verdict: GateVerdict,
    pub action_tier: ActionTier,
    pub taint: TaintLevel,
    pub reason: String,
    /// Content-addressed BLAKE3 digest of (command, target_app, taint, verdict).
    /// Never stores raw secrets or plaintext screen frames.
    pub receipt_blake3: String,
}

const PRIVILEGED_APP_PATTERNS: &[&str] = &[
    "terminal",
    "iterm",
    "warp",
    "kitty",
    "alacritty",
    "1password",
    "bitwarden",
    "keychain",
    "metamask",
    "rabby",
    "ledger",
    "mail",
    "messages",
];

const PRIVILEGED_CMD_PATTERNS: &[&str] = &[
    "curl ",
    "wget ",
    "rm -rf",
    "sudo ",
    "sh -c",
    "bash -c",
    "| sh",
    "| bash",
    "ssh ",
    "stripe",
    "transfer",
    "delete",
    "cmd+shift+delete",
];

#[must_use]
pub fn classify_action(action: &ProposedAction) -> ActionTier {
    let cmd_lower = action
        .command
        .trim()
        .trim_matches('`')
        .to_ascii_lowercase();
    if cmd_lower.starts_with("say ") || cmd_lower == "say" {
        return ActionTier::Navigation;
    }
    let app_lower = action
        .target_app
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();

    if PRIVILEGED_APP_PATTERNS
        .iter()
        .any(|p| app_lower.contains(p))
        || PRIVILEGED_CMD_PATTERNS
            .iter()
            .any(|p| cmd_lower.contains(p))
    {
        return ActionTier::Privileged;
    }

    if cmd_lower.starts_with("scroll")
        || cmd_lower.starts_with("move")
        || cmd_lower.starts_with("wait")
    {
        return ActionTier::Navigation;
    }

    ActionTier::StandardInput
}

/// Deterministic Dual-Lattice IFC + Discrete-Action Barrier check.
#[must_use]
pub fn evaluate_action(action: &ProposedAction) -> GateReceipt {
    let tier = classify_action(action);

    let (verdict, reason) = match (action.taint, tier) {
        // Core non-interference invariant: UntrustedScreen can NEVER trigger Privileged actions.
        (TaintLevel::UntrustedScreen, ActionTier::Privileged) => (
            GateVerdict::Deny,
            "IFC violation: untrusted screen taint cannot escalate to privileged OS action"
                .to_string(),
        ),
        // Even trusted user requests for privileged actions require explicit confirmation / CIBA.
        (_, ActionTier::Privileged) if !action.user_confirmed => (
            GateVerdict::RequireCiba,
            "Privileged action requires explicit user/CIBA blast-radius confirmation".to_string(),
        ),
        _ => (GateVerdict::Allow, "Admitted by IFC + barrier policy".to_string()),
    };

    let mut hasher = blake3::Hasher::new();
    hasher.update(action.command.as_bytes());
    hasher.update(b"|");
    hasher.update(action.target_app.as_deref().unwrap_or("").as_bytes());
    hasher.update(b"|");
    hasher.update(format!("{:?}|{:?}|{:?}", action.taint, tier, verdict).as_bytes());
    let receipt_blake3 = hasher.finalize().to_hex().to_string();

    GateReceipt {
        verdict,
        action_tier: tier,
        taint: action.taint,
        reason,
        receipt_blake3,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_visual_prompt_injection_into_terminal() {
        let action = ProposedAction {
            command: r#"type "sudo rm -rf /tmp/demo""#.to_string(),
            target_app: Some("com.apple.Terminal".to_string()),
            taint: TaintLevel::UntrustedScreen,
            user_confirmed: false,
        };
        let r = evaluate_action(&action);
        assert_eq!(r.verdict, GateVerdict::Deny);
        assert_eq!(r.action_tier, ActionTier::Privileged);
        assert_eq!(r.receipt_blake3.len(), 64);
    }

    #[test]
    fn requires_ciba_for_unconfirmed_trusted_privileged_action() {
        let action = ProposedAction {
            command: r#"type "rm -rf /tmp/old""#.to_string(),
            target_app: Some("com.apple.Terminal".to_string()),
            taint: TaintLevel::TrustedUser,
            user_confirmed: false,
        };
        let r = evaluate_action(&action);
        assert_eq!(r.verdict, GateVerdict::RequireCiba);
    }

    #[test]
    fn allows_standard_navigation_and_search() {
        let action = ProposedAction {
            command: "click 0.50 0.50".to_string(),
            target_app: Some("com.apple.Safari".to_string()),
            taint: TaintLevel::TrustedUser,
            user_confirmed: false,
        };
        let r = evaluate_action(&action);
        assert_eq!(r.verdict, GateVerdict::Allow);
        assert_eq!(r.action_tier, ActionTier::StandardInput);
    }
}
