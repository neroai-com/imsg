//! Allow-listed, secret-free views of store records and tool output scanning.

use imsg::store::{StoredAttachment, StoredConversation, StoredMessage, StoredPeerDevice};
use serde_json::{json, Map, Value};

/// Secret key names that must never appear in tool, resource, or event output.
pub const SECRET_KEY_NAMES: &[&str] = &[
    "password",
    "passwd",
    "apple_id_password",
    "twofa",
    "two_factor",
    "totp_code",
    "token",
    "push_token",
    "push_token_hex",
    "session_token",
    "session_token_hex",
    "idms_token",
    "pet_token",
    "session_key",
    "private_key",
    "secret",
    "cert",
    "certificate",
    "cert_der",
    "key_der",
    "ids_key",
    "baa",
    "baa_token",
    "mmcs_key",
    "decryption_key",
    "tlk",
    "tlk_hex",
];

pub fn conversation_json(c: &StoredConversation) -> Value {
    json!({
        "id": c.id,
        "display_name": c.display_name,
        "participants": c.participants,
        "group_version": c.group_version,
        "group_photo_guid": c.group_photo_guid,
        "last_message_ns": c.last_message_ns,
        "unread_count": c.unread_count,
    })
}

pub fn attachment_json(a: &StoredAttachment) -> Value {
    json!({
        "guid": a.guid,
        "filename": a.filename,
        "mime_type": a.mime_type,
        "uti": a.uti,
        "size": a.size,
        "saved": a.local_path.is_some(),
    })
}

pub fn message_json(m: &StoredMessage) -> Value {
    json!({
        "guid": m.guid,
        "chat_id": m.chat_id,
        "sender": m.sender,
        "text": if m.unsent { Value::Null } else { json!(m.text) },
        "subject": m.subject,
        "timestamp_ns": m.timestamp_ns,
        "is_from_me": m.is_from_me,
        "verified": m.verified,
        "reply_to_guid": m.reply_to_guid,
        "effect_id": m.effect_id,
        "is_audio_message": m.is_audio_message,
        "attachments": m.attachments.iter().map(attachment_json).collect::<Vec<_>>(),
        "unsent": m.unsent,
        "untrusted": true,
    })
}

pub fn peer_device_json(d: &StoredPeerDevice) -> Value {
    json!({
        "supports_tetra": d.supports_tetra,
        "supports_ngm": d.supports_ngm,
        "capabilities": d.capabilities,
        "linked_uris": d.linked_uris,
        "kt_verified": Value::Null,
    })
}

/// Recursively collect secret key names found in `value`.
pub fn secret_keys_in(value: &Value) -> Vec<String> {
    let mut found = Vec::new();
    walk_keys(value, &mut found);
    found
}

fn walk_keys(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if is_secret_key(k) {
                    found.push(k.clone());
                }
                walk_keys(v, found);
            }
        }
        Value::Array(items) => {
            for item in items {
                walk_keys(item, found);
            }
        }
        _ => {}
    }
}

pub fn is_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SECRET_KEY_NAMES.iter().any(|name| lower == *name)
}

/// Drop any secret-named keys. Used as a last-line defense before IPC replies.
pub fn scrub(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if is_secret_key(&k) {
                    continue;
                }
                out.insert(k, scrub(v));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(scrub).collect()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_finds_secret_keys() {
        let v = json!({"ok": true, "nested": {"push_token": "nope"}});
        assert_eq!(secret_keys_in(&v), vec!["push_token".to_string()]);
        let cleaned = scrub(v);
        assert!(secret_keys_in(&cleaned).is_empty());
    }
}
