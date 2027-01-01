//! Handle normalization matching the CLI (`src/bin/imsg.rs` `normalize_handle`).

/// Normalize a bare email or phone number into an IDS URI (`mailto:` / `tel:`).
pub fn normalize_handle(raw: &str) -> String {
    let s = raw.trim();
    if s.starts_with("mailto:") || s.starts_with("tel:") {
        return s.to_string();
    }
    if s.contains('@') {
        return format!("mailto:{s}");
    }
    if s.starts_with('+')
        || s.chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '-' | ' ' | '(' | ')'))
    {
        let cleaned: String = s
            .chars()
            .filter(|c| c.is_ascii_digit() || *c == '+')
            .collect();
        if !cleaned.is_empty() {
            return format!("tel:{cleaned}");
        }
    }
    s.to_string()
}

/// Redact a handle for logs: keep scheme and a short prefix.
pub fn redact_handle(handle: &str) -> String {
    let n = normalize_handle(handle);
    if let Some(rest) = n.strip_prefix("mailto:") {
        let prefix: String = rest.chars().take(2).collect();
        return format!("mailto:{prefix}…");
    }
    if let Some(rest) = n.strip_prefix("tel:") {
        let prefix: String = rest.chars().take(4).collect();
        return format!("tel:{prefix}…");
    }
    "handle:…".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_handle_adds_expected_prefixes() {
        assert_eq!(
            normalize_handle("alice@example.com"),
            "mailto:alice@example.com"
        );
        assert_eq!(
            normalize_handle("mailto:alice@example.com"),
            "mailto:alice@example.com"
        );
        assert_eq!(normalize_handle("+1 (555) 010-2000"), "tel:+15550102000");
        assert_eq!(normalize_handle("tel:+15550102000"), "tel:+15550102000");
    }
}
