//! Reversible PII and secret redactor for prompts and Accessibility trees leaving the local Mac.

use std::collections::HashMap;

#[derive(Debug, Default)]
pub struct RedactionMap {
    forward: HashMap<String, String>,
    reverse: HashMap<String, String>,
    counters: HashMap<&'static str, usize>,
    local_user: Option<String>,
}

impl RedactionMap {
    /// Create a redactor that also scrubs the current macOS `$USER` username if non-empty.
    #[must_use]
    pub fn with_local_env() -> Self {
        let local_user = std::env::var("USER")
            .ok()
            .filter(|u| u.len() >= 3 && u != "root" && u != "user");
        Self {
            local_user,
            ..Self::default()
        }
    }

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

    /// Redact secrets, emails, SSNs, phones, credit cards, IPv4s, `/Users/<name>` paths,
    /// and local username before sending to a remote LLM.
    pub fn redact(&mut self, input: &str) -> String {
        let mut out = Vec::new();
        for part in input.split_inclusive(char::is_whitespace) {
            let trimmed = part.trim_end_matches(char::is_whitespace);
            let trailing = &part[trimmed.len()..];
            let clean = trimmed.trim_matches(|c: char| {
                matches!(c, '"' | '\'' | ',' | ';' | '(' | ')' | '<' | '>' | '[' | ']')
            });
            let mut replaced = if is_secret_token(clean) {
                trimmed.replace(clean, &self.intern("SECRET", clean))
            } else if is_email(clean) {
                trimmed.replace(clean, &self.intern("EMAIL", clean))
            } else if is_ssn(clean) {
                trimmed.replace(clean, &self.intern("SSN", clean))
            } else if is_credit_card(clean) {
                trimmed.replace(clean, &self.intern("CARD", clean))
            } else if is_phone(clean) {
                trimmed.replace(clean, &self.intern("PHONE", clean))
            } else if is_ipv4(clean) {
                trimmed.replace(clean, &self.intern("IP", clean))
            } else if let Some(home_prefix) = extract_macos_home(clean) {
                trimmed.replace(home_prefix, &self.intern("HOME", home_prefix))
            } else {
                trimmed.to_string()
            };
            if let Some(user) = self.local_user.clone() {
                if replaced.contains(&user) {
                    let tok = self.intern("USER", &user);
                    replaced = replaced.replace(&user, &tok);
                }
            }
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
    if s.contains("PRIVATE") && s.contains("KEY") {
        return true;
    }
    if s.len() < 16 {
        return false;
    }
    const PREFIXES: &[&str] = &[
        "sk-", "ghp_", "gho_", "ghu_", "xoxb-", "xoxp-", "AKIA", "eyJ", "AIza",
    ];
    PREFIXES.iter().any(|p| s.starts_with(p))
}

fn is_email(s: &str) -> bool {
    let Some((user, domain)) = s.split_once('@') else {
        return false;
    };
    !user.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

fn is_ssn(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 11
        && b[3] == b'-'
        && b[6] == b'-'
        && b[0..3].iter().all(u8::is_ascii_digit)
        && b[4..6].iter().all(u8::is_ascii_digit)
        && b[7..11].iter().all(u8::is_ascii_digit)
}

fn is_credit_card(s: &str) -> bool {
    let digits: usize = s.bytes().filter(u8::is_ascii_digit).count();
    let only_card_chars = s
        .bytes()
        .all(|c| c.is_ascii_digit() || c == b'-');
    only_card_chars && (13..=19).contains(&digits) && s.contains('-')
}

fn is_phone(s: &str) -> bool {
    let digits: usize = s.bytes().filter(u8::is_ascii_digit).count();
    let valid_chars = s
        .bytes()
        .all(|c| c.is_ascii_digit() || matches!(c, b'+' | b'-' | b'(' | b')' | b'.'));
    valid_chars && (10..=12).contains(&digits) && (s.contains('-') || s.starts_with('+'))
}

fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.parse::<u8>().is_ok())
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
    fn redacts_api_tokens_ssn_phone_card_and_ip() {
        let mut map = RedactionMap::default();
        let fake_tok = ["ghp_", "0123456789abcdef012345"].concat();
        let input = format!(
            "tok={fake_tok} ssn 123-45-6789 phone +1-555-867-5309 card 4111-1111-1111-1111 ip 192.168.1.42"
        );
        let redacted = map.redact(&input);
        assert!(!redacted.contains("123-45-6789") && redacted.contains("[SSN_1]"));
        assert!(!redacted.contains("555-867-5309") && redacted.contains("[PHONE_1]"));
        assert!(!redacted.contains("4111-1111") && redacted.contains("[CARD_1]"));
        assert!(!redacted.contains("192.168.1.42") && redacted.contains("[IP_1]"));
        assert_eq!(map.restore(&redacted), input);
    }
}
