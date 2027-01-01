//! Courier / registrar backends. Production talks to Apple only when the
//! operator has already registered. Tests inject [`MockBackend`].

use crate::error::{not_configured, DaemonError, Result};
use crate::handles::normalize_handle;
use imsg::store::save_bytes_0600;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

/// Outbound send recorded by a backend.
#[derive(Clone, Debug)]
pub struct SendRecord {
    pub guid: String,
    pub group_id: String,
    pub recipients: Vec<String>,
    pub used_5032_retry: bool,
}

/// Non-force renewal handle reachable from `imsgd`.
///
/// Addendum B.7: this trait has `renew` only. It has no force-register
/// method and cannot take the interactive force-registration CLI path.
/// Forced registration exists only on the interactive operator CLI.
pub trait RenewalRegistrar: Send {
    fn renew(&mut self, dir: &Path) -> Result<Value>;
}

/// Backend the daemon uses for courier and lifecycle operations.
///
/// This trait has no force-register method (Addendum B.7).
pub trait AccountBackend: Send {
    fn courier_state(&self) -> &'static str;
    fn courier_available(&self) -> bool;
    #[cfg(test)]
    fn set_courier_available(&self, _available: bool) {}
    fn login_calls(&self) -> usize;
    fn register_calls(&self) -> usize;
    fn send_records(&self) -> Vec<SendRecord>;

    /// Attempt a login. Implementations must not retry on failure.
    fn login(&mut self, dir: &Path) -> Result<Value>;
    /// Attempt a non-force registration.
    fn register(&mut self, dir: &Path) -> Result<Value>;
    fn query_peer(&mut self, dir: &Path, handle: &str) -> Result<Value>;
    fn handles(&mut self, dir: &Path) -> Result<Value>;
    fn send_with_5032_retry(
        &mut self,
        dir: &Path,
        recipients: &[String],
        text: &str,
    ) -> Result<SendRecord>;
    fn verify_baa_only(&mut self, dir: &Path) -> Result<Value>;
    fn verify_reachability(&mut self, dir: &Path) -> Result<Value>;
    fn verify_loopback(&mut self, dir: &Path) -> Result<Value>;
}

/// Offline mock used by golden-rule tests. Never contacts Apple.
pub struct MockBackend {
    login_calls: AtomicUsize,
    register_calls: AtomicUsize,
    sends: Mutex<Vec<SendRecord>>,
    courier: &'static str,
    available: AtomicBool,
}

impl Default for MockBackend {
    fn default() -> Self {
        Self {
            login_calls: AtomicUsize::new(0),
            register_calls: AtomicUsize::new(0),
            sends: Mutex::new(Vec::new()),
            courier: "offline",
            available: AtomicBool::new(true),
        }
    }
}

impl MockBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

impl AccountBackend for MockBackend {
    fn courier_state(&self) -> &'static str {
        self.courier
    }
    fn courier_available(&self) -> bool {
        self.available.load(Ordering::SeqCst)
    }
    #[cfg(test)]
    fn set_courier_available(&self, available: bool) {
        self.available.store(available, Ordering::SeqCst);
    }
    fn login_calls(&self) -> usize {
        self.login_calls.load(Ordering::SeqCst)
    }
    fn register_calls(&self) -> usize {
        self.register_calls.load(Ordering::SeqCst)
    }
    fn send_records(&self) -> Vec<SendRecord> {
        self.sends.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn login(&mut self, dir: &Path) -> Result<Value> {
        self.login_calls.fetch_add(1, Ordering::SeqCst);
        let body = json!({
            "login": {
                "dsid": "1",
                "adsid": "a",
                "idms_token": "redacted",
                "pet_token": "redacted",
                "session_key": "YQ==",
                "cookie": "c",
                "service_tokens": {},
                "needs_2fa": false,
                "identity_token": "i"
            }
        });
        let bytes = serde_json::to_vec(&body).unwrap();
        save_bytes_0600(&dir.join("client.json"), &bytes)
            .map_err(|e| DaemonError::new("IMSG_AUTH_FAILED", e.to_string(), false))?;
        Ok(json!({"outcome": "signed_in"}))
    }

    fn register(&mut self, dir: &Path) -> Result<Value> {
        self.register_calls.fetch_add(1, Ordering::SeqCst);
        save_bytes_0600(&dir.join("ids_cert.der"), b"mock-ids-cert")
            .map_err(|e| DaemonError::new("IMSG_INVALID_ARGUMENT", e.to_string(), false))?;
        Ok(json!({"registered": true}))
    }

    fn query_peer(&mut self, _dir: &Path, handle: &str) -> Result<Value> {
        let handle = normalize_handle(handle);
        Ok(json!({
            "handle": handle,
            "kt_verified": Value::Null,
            "devices": [{
                "supports_tetra": true,
                "supports_ngm": true,
                "capabilities": {},
                "linked_uris": [handle],
            }]
        }))
    }

    fn handles(&mut self, dir: &Path) -> Result<Value> {
        let confirmed = read_default_handle(dir)
            .into_iter()
            .map(|h| normalize_handle(&h))
            .collect::<Vec<_>>();
        Ok(json!({"confirmed": confirmed, "candidate": []}))
    }

    fn send_with_5032_retry(
        &mut self,
        _dir: &Path,
        recipients: &[String],
        _text: &str,
    ) -> Result<SendRecord> {
        let rec = SendRecord {
            guid: format!(
                "MOCK-GUID-{}",
                self.sends.lock().map(|g| g.len()).unwrap_or(0) + 1
            ),
            group_id: "MOCK-GROUP".into(),
            recipients: recipients.iter().map(|h| normalize_handle(h)).collect(),
            used_5032_retry: true,
        };
        if let Ok(mut g) = self.sends.lock() {
            g.push(rec.clone());
        }
        Ok(rec)
    }

    fn verify_baa_only(&mut self, _dir: &Path) -> Result<Value> {
        Ok(
            json!({"ok": true, "checks": [{"name": "baa_only", "status": "ok", "detail": "mock signer"}]}),
        )
    }

    fn verify_reachability(&mut self, dir: &Path) -> Result<Value> {
        if !dir.join("ids_cert.der").exists() {
            return Err(not_configured("ids_cert.der missing"));
        }
        Ok(json!({"ok": true, "checks": [{"name": "reachability", "status": "ok"}]}))
    }

    fn verify_loopback(&mut self, dir: &Path) -> Result<Value> {
        let handle = read_default_handle(dir).unwrap_or_else(|| "mailto:self@example.com".into());
        let rec = self.send_with_5032_retry(dir, &[handle], "loopback")?;
        Ok(json!({"ok": true, "guid": rec.guid, "checks": [{"name": "loopback", "status": "ok"}]}))
    }
}

impl RenewalRegistrar for MockBackend {
    fn renew(&mut self, dir: &Path) -> Result<Value> {
        if !ids_cert_present(dir) {
            return Err(not_configured(
                "ids_cert.der missing; mock renew cannot register a fresh identity",
            ));
        }
        Ok(json!({"renewed": true, "force": false}))
    }
}

/// Production backend. Lifecycle login/register stay on the interactive CLI
/// because passwords and 2FA codes must never arrive as IPC arguments.
pub struct ProductionBackend {
    courier: &'static str,
}

impl Default for ProductionBackend {
    fn default() -> Self {
        Self { courier: "offline" }
    }
}

impl ProductionBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

impl AccountBackend for ProductionBackend {
    fn courier_state(&self) -> &'static str {
        self.courier
    }
    fn courier_available(&self) -> bool {
        false
    }
    fn login_calls(&self) -> usize {
        0
    }
    fn register_calls(&self) -> usize {
        0
    }
    fn send_records(&self) -> Vec<SendRecord> {
        Vec::new()
    }

    fn login(&mut self, _dir: &Path) -> Result<Value> {
        Err(DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            "login is operator-only; run interactive `imsg login` so the password never crosses IPC",
            false,
        )
        .operator_action("imsg login"))
    }

    fn register(&mut self, _dir: &Path) -> Result<Value> {
        Err(DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            "register is operator-only; run interactive `imsg register`",
            false,
        )
        .operator_action("imsg register"))
    }

    fn query_peer(&mut self, dir: &Path, handle: &str) -> Result<Value> {
        let handle = normalize_handle(handle);
        let store = imsg::store::LocalStore::open(dir)
            .map_err(|e| DaemonError::new("IMSG_NOT_CONFIGURED", e.to_string(), false))?;
        let devices = store
            .cached_peer_devices(&handle)
            .unwrap_or(&[])
            .iter()
            .map(crate::redact::peer_device_json)
            .collect::<Vec<_>>();
        Ok(json!({
            "handle": handle,
            "kt_verified": Value::Null,
            "devices": devices,
        }))
    }

    fn handles(&mut self, dir: &Path) -> Result<Value> {
        let confirmed = read_default_handle(dir)
            .into_iter()
            .map(|h| normalize_handle(&h))
            .collect::<Vec<_>>();
        Ok(json!({"confirmed": confirmed, "candidate": []}))
    }

    fn send_with_5032_retry(
        &mut self,
        dir: &Path,
        recipients: &[String],
        text: &str,
    ) -> Result<SendRecord> {
        if !dir.join("ids_cert.der").exists() {
            return Err(not_configured("account is not registered"));
        }
        // Opening a live courier from the daemon is deferred until the
        // operator has a registered identity and the process owns the push
        // socket. Without a connected courier, fail closed rather than
        // spawning a second APNs client.
        let _ = (recipients, text);
        Err(DaemonError::new(
            "IMSG_COURIER_OFFLINE",
            "courier is offline; daemon reconnects automatically when registration material is present",
            true,
        ))
    }

    fn verify_baa_only(&mut self, dir: &Path) -> Result<Value> {
        crate::paths::validate_baa_url_if_configured(dir)?;
        Ok(json!({
            "ok": true,
            "checks": [{"name": "baa_only", "status": "ok", "detail": "signer URL accepted; no slot spent"}]
        }))
    }

    fn verify_reachability(&mut self, dir: &Path) -> Result<Value> {
        if !dir.join("ids_cert.der").exists() {
            return Err(not_configured("ids_cert.der missing"));
        }
        Err(DaemonError::new(
            "IMSG_COURIER_OFFLINE",
            "live reachability requires the daemon courier",
            true,
        ))
    }

    fn verify_loopback(&mut self, dir: &Path) -> Result<Value> {
        self.send_with_5032_retry(dir, &[], "loopback")?;
        unreachable!()
    }
}

impl RenewalRegistrar for ProductionBackend {
    fn renew(&mut self, _dir: &Path) -> Result<Value> {
        Err(DaemonError::new(
            "IMSG_INVALID_ARGUMENT",
            "renew is operator-only; run interactive `imsg` renewal. The daemon registrar has no force-register method",
            false,
        )
        .operator_action("imsg listen --auto-renew"))
    }
}

pub fn read_default_handle(dir: &Path) -> Option<String> {
    if let Ok(h) = std::env::var("IMSG_HANDLE") {
        if !h.trim().is_empty() {
            return Some(normalize_handle(&h));
        }
    }
    let text = std::fs::read_to_string(dir.join("config.json")).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    v.get("default_handle")
        .and_then(|h| h.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(normalize_handle)
}

pub fn client_has_valid_session(dir: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(dir.join("client.json")) else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<Value>(&text) else {
        return false;
    };
    let Some(login) = v.get("login") else {
        return false;
    };
    let needs_2fa = login
        .get("needs_2fa")
        .and_then(|b| b.as_bool())
        .unwrap_or(true);
    let dsid = login.get("dsid").and_then(|s| s.as_str()).unwrap_or("");
    !needs_2fa && !dsid.is_empty()
}

pub fn client_needs_2fa(dir: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(dir.join("client.json")) else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<Value>(&text) else {
        return false;
    };
    v.get("login")
        .and_then(|l| l.get("needs_2fa"))
        .and_then(|b| b.as_bool())
        .unwrap_or(false)
}

pub fn ids_cert_present(dir: &Path) -> bool {
    dir.join("ids_cert.der").exists()
}

pub fn hardware_serial(dir: &Path) -> String {
    let Ok(text) = std::fs::read_to_string(dir.join("device.json")) else {
        return "default".into();
    };
    let Ok(v) = serde_json::from_str::<Value>(&text) else {
        return "default".into();
    };
    v.get("serial_number")
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string()
}
