//! Reversible PII and secret redactor for prompts leaving the local Mac.

use std::collections::HashMap;

#[derive(Debug, Default)]
pub struct RedactionMap {
    forward: HashMap<String, String>,
    reverse: HashMap<String, String>,
    counters: HashMap<&'static str, usize>,
}

impl RedactionMap {
    fn intern(&mut self, tag: &'static str, raw: &str) -> String {
        if let Some(existing) = self.forward.get(raw) {
            return existing.clone();
        }
        let n = self.counters.entry(tag).or_insert(0);
        *n += 1;
        let token = format!("[{tag}_{n}]");
        self.forward.insert(raw.to_string(), token.clone());
        self.reverse.insert(token.clone(), raw.to_string());
        token
    }

    /// Redact secrets, emails, and local macOS `/Users/<name>` paths before sending to a remote LLM.
    pub fn redact(&mut self, input: &str) -> String {
        let mut out = Vec::new();
        for part in input.split_inclusive(char::is_whitespace) {
            let trimmed = part.trim_end_matches(char::is_whitespace);
            let trailing = &part[trimmed.len()..];
            let clean = trimmed.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | '(' | ')' | '<' | '>'));
            let replaced = if is_secret_token(clean) {
                trimmed.replace(clean, &self.intern("SECRET", clean))
            } else if is_email(clean) {
                trimmed.replace(clean, &self.intern("EMAIL", clean))
            } else if let Some(home_prefix) = extract_macos_home(clean) {
                trimmed.replace(home_prefix, &self.intern("HOME", home_prefix))
            } else {
                trimmed.to_string()
            };
            out.push(replaced);
            out.push(trailing.to_string());
        }
        out.concat()
    }

    /// Restore previously redacted placeholders locally.
    pub fn restore(&self, text: &str) -> String {
        let mut result = text.to_string();
        for (token, raw) in &self.reverse {
            result = result.replace(token, raw);
        }
        result
    }
}

fn is_secret_token(s: &str) -> bool {
    if s.len() < 16 {
        return false;
    }
    const PREFIXES: &[&str] = &["sk-", "ghp_", "gho_", "xoxb-", "xoxp-", "AKIA", "eyJ"];
    PREFIXES.iter().any(|p| s.starts_with(p))
}

fn is_email(s: &str) -> bool {
    let Some((user, domain)) = s.split_once('@') else {
        return false;
    };
    !user.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
}

fn extract_macos_home(s: &str) -> Option<&str> {
    let rest = s.strip_prefix("/Users/")?;
    let user_end = rest.find('/').unwrap_or(rest.len());
    if user_end == 0 {
        return None;
    }
    Some(&s[..7 + user_end])
}

#[cfg(test)]
mod tests {
    use super::RedactionMap;

    #[test]
    fn redacts_and_restores_email_and_home_path() {
        let mut map = RedactionMap::default();
        let redacted = map.redact("Open /Users/alice/notes.txt and email alice@example.com");
        assert!(!redacted.contains("alice"));
        assert!(redacted.contains("[HOME_1]/notes.txt"));
        assert!(redacted.contains("[EMAIL_1]"));
        assert_eq!(
            map.restore(&redacted),
            "Open /Users/alice/notes.txt and email alice@example.com"
        );
    }

    #[test]
    fn redacts_api_tokens() {
        let mut map = RedactionMap::default();
        let fake_tok = ["ghp_", "0123456789abcdef012345"].concat();
        let input = format!("token {fake_tok} here");
        let redacted = map.redact(&input);
        assert!(!redacted.contains(&fake_tok));
        assert!(redacted.contains("[SECRET_1]"));
    }
}
