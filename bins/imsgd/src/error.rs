//! Structured daemon errors matching MCP spec §9.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// JSON-RPC / MCP error body. Messages are redacted.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_s: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator_action: Option<String>,
}

/// Daemon-layer error carrying a spec error code.
#[derive(Clone, Debug)]
pub struct DaemonError {
    pub body: ErrorBody,
}

impl DaemonError {
    pub fn new(code: &str, message: impl Into<String>, retryable: bool) -> Self {
        Self {
            body: ErrorBody {
                code: code.to_string(),
                message: message.into(),
                retryable,
                retry_after_s: None,
                operator_action: None,
            },
        }
    }

    pub fn retry_after(mut self, secs: u64) -> Self {
        self.body.retry_after_s = Some(secs);
        self
    }

    pub fn operator_action(mut self, action: impl Into<String>) -> Self {
        self.body.operator_action = Some(action.into());
        self
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new("IMSG_INVALID_ARGUMENT", message, false)
    }

    pub fn to_json(&self) -> Value {
        serde_json::to_value(&self.body).unwrap_or_else(|_| {
            json!({
                "code": "IMSG_INVALID_ARGUMENT",
                "message": "error encode failed",
                "retryable": false
            })
        })
    }
}

impl std::fmt::Display for DaemonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.body.code, self.body.message)
    }
}

impl std::error::Error for DaemonError {}

pub type Result<T> = std::result::Result<T, DaemonError>;

pub fn not_configured(detail: &str) -> DaemonError {
    DaemonError::new("IMSG_NOT_CONFIGURED", detail, false).operator_action(
        "complete interactive `imsg setup` / `imsg doctor`; agents cannot run login or register",
    )
}

pub fn operator_cli(tool: &str) -> DaemonError {
    DaemonError::new(
        "IMSG_INVALID_ARGUMENT",
        format!(
            "{tool} is operator-only and is not available to agents. Use the interactive `imsg` CLI on a terminal (`imsg setup`, `imsg login`, `imsg approve`)."
        ),
        false,
    )
    .operator_action("run the matching interactive `imsg` CLI command on a terminal")
}
