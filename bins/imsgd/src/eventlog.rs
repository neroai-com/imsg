//! Append-only redacted event log with a persisted monotonic sequence.

use crate::error::{DaemonError, Result};
use crate::paths::unix_now_ns;
use imsg::messages::ReceivedEvent;
use imsg::store::save_bytes_0600;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LoggedEvent {
    pub seq: u64,
    #[serde(rename = "type")]
    pub event_type: String,
    pub at: u64,
    pub account_id: String,
    pub data: Value,
}

pub struct EventLog {
    path: PathBuf,
    seq_path: PathBuf,
    next_seq: u64,
}

impl EventLog {
    pub fn open(state_dir: &Path) -> Result<Self> {
        let path = state_dir.join("imsgd-events.jsonl");
        let seq_path = state_dir.join("imsgd-events.seq");
        let mut next_seq = 1u64;
        if seq_path.exists() {
            if let Ok(text) = std::fs::read_to_string(&seq_path) {
                if let Ok(n) = text.trim().parse::<u64>() {
                    next_seq = n.saturating_add(1);
                }
            }
        } else if path.exists() {
            if let Ok(file) = std::fs::File::open(&path) {
                for line in BufReader::new(file).lines().map_while(|l| l.ok()) {
                    if let Ok(ev) = serde_json::from_str::<LoggedEvent>(&line) {
                        next_seq = next_seq.max(ev.seq.saturating_add(1));
                    }
                }
            }
        }
        Ok(Self {
            path,
            seq_path,
            next_seq,
        })
    }

    pub fn append(&mut self, event_type: &str, account_id: &str, data: Value) -> Result<LoggedEvent> {
        let event = LoggedEvent {
            seq: self.next_seq,
            event_type: event_type.to_string(),
            at: unix_now_ns(),
            account_id: account_id.to_string(),
            data: crate::redact::scrub(data),
        };
        self.next_seq = self.next_seq.saturating_add(1);
        let mut line = serde_json::to_string(&event).map_err(|e| {
            DaemonError::new("IMSG_INVALID_ARGUMENT", format!("event encode: {e}"), false)
        })?;
        line.push('\n');
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(imsg::store::unix_nofollow_flag());
        }
        let mut file = opts.open(&self.path).map_err(|e| {
            DaemonError::new("IMSG_INVALID_ARGUMENT", format!("event log open: {e}"), false)
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        file.write_all(line.as_bytes()).map_err(|e| {
            DaemonError::new("IMSG_INVALID_ARGUMENT", format!("event log write: {e}"), false)
        })?;
        save_bytes_0600(&self.seq_path, self.next_seq.saturating_sub(1).to_string().as_bytes())
            .map_err(|e| DaemonError::new("IMSG_INVALID_ARGUMENT", e.to_string(), false))?;
        Ok(event)
    }

    pub fn since(&self, after: u64, limit: usize) -> Result<Vec<LoggedEvent>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let file = std::fs::File::open(&self.path).map_err(|e| {
            DaemonError::new("IMSG_INVALID_ARGUMENT", format!("event log read: {e}"), false)
        })?;
        let mut out = Vec::new();
        for line in BufReader::new(file).lines().map_while(|l| l.ok()) {
            if let Ok(ev) = serde_json::from_str::<LoggedEvent>(&line) {
                if ev.seq > after {
                    out.push(ev);
                    if out.len() >= limit {
                        break;
                    }
                }
            }
        }
        Ok(out)
    }

    pub fn last_seq(&self) -> u64 {
        self.next_seq.saturating_sub(1)
    }
}

/// Convert a library [`ReceivedEvent`] into a redacted log payload.
pub fn received_event_payload(event: &ReceivedEvent) -> (String, Value) {
    match event {
        ReceivedEvent::Message {
            msg,
            sender,
            verified,
            wants_delivered,
        } => (
            "message.received".into(),
            json!({
                "guid": msg.id,
                "chat_id": msg.group_id,
                "sender": sender,
                "text": msg.text,
                "subject": msg.subject,
                "reply_to_guid": msg.reply_to_guid,
                "attachments": msg.attachments.iter().map(|a| json!({
                    "filename": a.name,
                    "mime_type": a.mime_type,
                    "size": a.file_size,
                })).collect::<Vec<_>>(),
                "verified": verified,
                "wants_delivered": wants_delivered,
                "untrusted": true,
            }),
        ),
        ReceivedEvent::Reaction { payload, meta } => {
            let (kind, emoji) = match &payload.reaction {
                imsg::message_ops::Reaction::Emoji(e) => ("emoji".to_string(), Some(e.clone())),
                other => (format!("{other:?}").to_ascii_lowercase(), None),
            };
            (
                "message.reaction".into(),
                json!({
                    "target_guid": payload.target_guid,
                    "sender": meta.sender,
                    "kind": kind,
                    "removed": !payload.enable,
                    "emoji": emoji,
                }),
            )
        }
        ReceivedEvent::Edit { payload, meta } => (
            "message.edited".into(),
            json!({
                "target_guid": payload.target_guid,
                "new_text": payload.new_text,
                "sender": meta.sender,
            }),
        ),
        ReceivedEvent::Unsend { payload, meta } => (
            "message.unsent".into(),
            json!({
                "target_guid": payload.target_guid,
                "sender": meta.sender,
            }),
        ),
        ReceivedEvent::Typing { payload, meta } => (
            "chat.typing".into(),
            json!({
                "sender": meta.sender,
                "is_typing": payload.is_typing,
            }),
        ),
        ReceivedEvent::Rename { payload, .. } => (
            "group.renamed".into(),
            json!({
                "name": payload.new_name,
                "participants": payload.participants,
            }),
        ),
        ReceivedEvent::Participants { payload, .. } => (
            "group.participants_changed".into(),
            json!({
                "new_participants": payload.new_participants,
                "group_version": payload.group_version,
            }),
        ),
        ReceivedEvent::GroupPhoto { payload, .. } => (
            "group.photo_changed".into(),
            json!({
                "group_id": payload.group_id,
                "cleared": payload.photo.is_none(),
            }),
        ),
        ReceivedEvent::Balloon { payload, meta } => (
            "message.balloon".into(),
            json!({
                "sender": meta.sender,
                "bundle_id": payload.app.bundle_id,
            }),
        ),
        ReceivedEvent::Delivered {
            uuid,
            sender,
            timestamp_ns,
        } => (
            "receipt.delivered".into(),
            json!({"uuid": uuid, "sender": sender, "timestamp_ns": timestamp_ns}),
        ),
        ReceivedEvent::Read {
            uuid,
            sender,
            timestamp_ns,
        } => (
            "receipt.read".into(),
            json!({"uuid": uuid, "sender": sender, "timestamp_ns": timestamp_ns}),
        ),
        ReceivedEvent::Played {
            uuid,
            sender,
            timestamp_ns,
        } => (
            "receipt.played".into(),
            json!({"uuid": uuid, "sender": sender, "timestamp_ns": timestamp_ns}),
        ),
        ReceivedEvent::Saved {
            uuid,
            sender,
            timestamp_ns,
        } => (
            "receipt.saved".into(),
            json!({"uuid": uuid, "sender": sender, "timestamp_ns": timestamp_ns}),
        ),
        ReceivedEvent::SendConfirm { uuid, status } => (
            "message.confirmed".into(),
            json!({"uuid": uuid, "status": status}),
        ),
        ReceivedEvent::Error {
            for_uuid,
            status,
            error,
        } => (
            "message.error".into(),
            json!({"for_uuid": for_uuid, "status": status, "error": error}),
        ),
        ReceivedEvent::KeyMismatch { sender, .. } => (
            "peer.key_mismatch".into(),
            json!({"sender": sender}),
        ),
        ReceivedEvent::RegistrationRefreshRequired { command } => (
            "registration.refresh_required".into(),
            json!({"command": command}),
        ),
        ReceivedEvent::Unknown { command, .. } => {
            ("protocol.unknown".into(), json!({"command": command}))
        }
    }
}
