//! In-daemon send drafts and single-use approvals bound to a draft hash.
//!
//! These are **not** the operator circuit-breaker approval files from PR #2
//! (`approval-relogin.json` and friends). `imsgd` never creates those files.

use crate::error::{DaemonError, Result};
use crate::paths::unix_now_secs;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub const DRAFT_TTL_SECS: u64 = 600;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Draft {
    pub draft_id: String,
    pub action: String,
    pub payload: Value,
    pub draft_hash: String,
    pub preview: Value,
    pub expires_at: u64,
}

#[derive(Clone, Debug)]
pub struct PendingApproval {
    pub draft_id: String,
    pub draft_hash: String,
    pub granted: bool,
    pub approval_id: Option<String>,
    pub expires_at: u64,
}

#[derive(Clone, Debug)]
struct GrantedApproval {
    draft_id: String,
    draft_hash: String,
    expires_at: u64,
    used: bool,
}

#[derive(Default)]
pub struct ApprovalStore {
    drafts: HashMap<String, Draft>,
    pending: HashMap<String, PendingApproval>,
    granted: HashMap<String, GrantedApproval>,
}

impl ApprovalStore {
    pub fn prepare(&mut self, action: &str, payload: Value, preview: Value) -> Result<Draft> {
        let draft_id = new_id("draft")?;
        let draft_hash = hash_draft(action, &payload);
        let draft = Draft {
            draft_id: draft_id.clone(),
            action: action.to_string(),
            payload,
            draft_hash,
            preview,
            expires_at: unix_now_secs().saturating_add(DRAFT_TTL_SECS),
        };
        self.drafts.insert(draft_id, draft.clone());
        Ok(draft)
    }

    pub fn get_draft(&self, draft_id: &str) -> Result<&Draft> {
        let draft = self.drafts.get(draft_id).ok_or_else(|| {
            DaemonError::new("IMSG_APPROVAL_INVALID", "unknown draft_id", false)
        })?;
        if unix_now_secs() > draft.expires_at {
            return Err(DaemonError::new(
                "IMSG_APPROVAL_INVALID",
                "draft has expired",
                false,
            ));
        }
        Ok(draft)
    }

    /// Record a pending approval request. Does **not** grant it.
    pub fn request(&mut self, draft_id: &str) -> Result<PendingApproval> {
        let draft = self.get_draft(draft_id)?.clone();
        if let Some(existing) = self.pending.get(draft_id) {
            return Ok(existing.clone());
        }
        let pending = PendingApproval {
            draft_id: draft.draft_id,
            draft_hash: draft.draft_hash,
            granted: false,
            approval_id: None,
            expires_at: draft.expires_at,
        };
        self.pending.insert(draft_id.to_string(), pending.clone());
        Ok(pending)
    }

    /// Human/operator grant. Agents cannot call this through MCP.
    pub fn grant(&mut self, draft_id: &str) -> Result<String> {
        let draft = self.get_draft(draft_id)?.clone();
        let pending = self.pending.get_mut(draft_id).ok_or_else(|| {
            DaemonError::new(
                "IMSG_APPROVAL_REQUIRED",
                "no pending approval request for this draft",
                false,
            )
        })?;
        if pending.granted {
            return pending.approval_id.clone().ok_or_else(|| {
                DaemonError::new("IMSG_APPROVAL_INVALID", "granted approval missing id", false)
            });
        }
        let approval_id = new_id("appr")?;
        pending.granted = true;
        pending.approval_id = Some(approval_id.clone());
        self.granted.insert(
            approval_id.clone(),
            GrantedApproval {
                draft_id: draft.draft_id,
                draft_hash: draft.draft_hash,
                expires_at: draft.expires_at,
                used: false,
            },
        );
        Ok(approval_id)
    }

    /// Consume a single-use approval bound to `draft_hash`.
    pub fn consume(&mut self, approval_id: &str, expected_hash: &str) -> Result<Draft> {
        let granted = self.granted.get_mut(approval_id).ok_or_else(|| {
            DaemonError::new(
                "IMSG_APPROVAL_REQUIRED",
                "missing or unknown approval_id",
                false,
            )
        })?;
        if granted.used {
            return Err(DaemonError::new(
                "IMSG_APPROVAL_INVALID",
                "approval_id has already been used",
                false,
            ));
        }
        if unix_now_secs() > granted.expires_at {
            return Err(DaemonError::new(
                "IMSG_APPROVAL_INVALID",
                "approval_id has expired",
                false,
            ));
        }
        if granted.draft_hash != expected_hash {
            return Err(DaemonError::new(
                "IMSG_APPROVAL_INVALID",
                "approval_id is not bound to this draft hash",
                false,
            ));
        }
        granted.used = true;
        let draft_id = granted.draft_id.clone();
        self.get_draft(&draft_id).cloned()
    }

    pub fn consume_for_action(&mut self, approval_id: &str, action: &str, payload: &Value) -> Result<Draft> {
        let hash = hash_draft(action, payload);
        let draft = self.consume(approval_id, &hash)?;
        if draft.action != action {
            return Err(DaemonError::new(
                "IMSG_APPROVAL_INVALID",
                "approval_id is bound to a different action",
                false,
            ));
        }
        Ok(draft)
    }
}

pub fn hash_draft(action: &str, payload: &Value) -> String {
    let canonical = serde_json::json!({ "action": action, "payload": payload });
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    hex::encode(Sha256::digest(bytes))
}

fn new_id(prefix: &str) -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom(&mut bytes).map_err(|e| {
        DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            format!("OS randomness unavailable: {e}"),
            false,
        )
    })?;
    Ok(format!("{prefix}-{}", hex::encode(bytes)))
}

fn getrandom(buf: &mut [u8]) -> std::io::Result<()> {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")?.read_exact(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn approval_is_single_use_and_hash_bound() {
        let mut store = ApprovalStore::default();
        let payload = json!({"to": ["mailto:a@example.com"], "text": "hi"});
        let draft = store
            .prepare("send_message", payload.clone(), json!({"text": "hi"}))
            .unwrap();
        store.request(&draft.draft_id).unwrap();
        let id = store.grant(&draft.draft_id).unwrap();
        store
            .consume_for_action(&id, "send_message", &payload)
            .unwrap();
        let err = store
            .consume_for_action(&id, "send_message", &payload)
            .unwrap_err();
        assert_eq!(err.body.code, "IMSG_APPROVAL_INVALID");
        let other = json!({"to": ["mailto:a@example.com"], "text": "other"});
        let draft2 = store
            .prepare("send_message", payload.clone(), json!({}))
            .unwrap();
        store.request(&draft2.draft_id).unwrap();
        let id2 = store.grant(&draft2.draft_id).unwrap();
        let err = store
            .consume_for_action(&id2, "send_message", &other)
            .unwrap_err();
        assert_eq!(err.body.code, "IMSG_APPROVAL_INVALID");
    }
}
