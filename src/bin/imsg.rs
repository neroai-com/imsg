//! `imsg` - pure-Rust iMessage CLI client.
//!
//! State directory resolution (`IMSG_STATE_DIR` > `LIVE_STATE_DIR` >
//! existing `$HOME/.imsg-state` > `$XDG_DATA_HOME/imsg` > `$HOME/.local/share/imsg`):
//!   config.json        default handle, Apple ID email, and BAA signer config
//!   device.json        persistent device identity
//!   direct-state.json  provisioned ClearADI state      (`imsg provision`)
//!   client.json        GrandSlam + MME sessions        (`imsg login` / `twofa`)
//!   ids_auth.json      RSA-2048 reg key + auth cert    (`imsg auth-cert`)
//!   push_identity.json APNs push cert/key + token      (`imsg enroll-push` / `import-push`)
//!   ngm_identity.json  NGM/PQ3 device + prekey + Kyber (`imsg register`)
//!   ids_cert.der       IDS com.apple.madrid cert       (`imsg register`)
//!   ids_key.der        RSA-2048 IDS signing key        (`imsg register`)
//!   store.json         LocalStore (chats/messages/sync tokens/ratchet state)
//!   pcs_messages3.bin  PCS Messages3 service key       (optional, for `read`)
//!   pcs_photos.bin     PCS Photos service key          (optional, for `photos`)
//!
//! Never commit the state directory; it holds live tokens and cryptographic keys.

use imsg::adi_provision::{provision_direct, DeviceHeaders};
use imsg::anisette::{AnisetteConfig, AnisetteProvider, DirectAnisette, MacAnisetteProvider};
use imsg::apns::{obtain_push_identity, CourierLifecycle, PushIdentity, RsaPrivateKey};
use imsg::client::{AuthOutcome, Client};
use imsg::cloudkit::CloudKitClient;
use imsg::csr::{cert_validity_unix, IdsRegistrationRsaKeyPair};
use imsg::error::{IMessageError, Result};
use imsg::ids::{
    build_register_request, AuthSignatureMaterial, BaaSigner, IdsAuthMaterial, IdsClient,
    RemoteBaaSigner,
};
use imsg::messages::{
    IdSigningKey, IdsMessageIdentity, Messenger, ReceivedEvent, TOPIC_MADRID, TOPIC_PRIVATE_IDS,
};
use imsg::nac::{NacProvider, PureRustNacProvider};
use imsg::ngm::NgmIdentity;
use imsg::store::{
    consume_operator_approval, read_private_nofollow, unix_nofollow_flag, write_operator_approval,
    ApprovalAction, AttemptLedger, LocalStore, StateDirLock, StoredMessage,
};
use imsg::{ckks, kt, msgtext, pcs, pcs_zone, recover, statuskit};
use rand::RngCore;
use serde_json::json;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MSG_ZONE: &str = "messageManateeZone";
const VERSION: &str = env!("CARGO_PKG_VERSION");

// ---------------------------------------------------------------------------
// State directory & atomic helpers
// ---------------------------------------------------------------------------

fn state_dir() -> Result<PathBuf> {
    for var in ["IMSG_STATE_DIR", "LIVE_STATE_DIR"] {
        if let Ok(explicit) = std::env::var(var) {
            if !explicit.trim().is_empty() {
                return Ok(PathBuf::from(explicit));
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let legacy = PathBuf::from(&home).join(".imsg-state");
        if legacy.exists() {
            return Ok(legacy);
        }
    }
    LocalStore::default_state_dir()
}

// ---------------------------------------------------------------------------
// User config & interactive prompt helpers
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct CliConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    apple_id_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    baa_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    baa_cmd: Option<String>,
}

fn load_config(dir: &Path) -> CliConfig {
    let p = dir.join("config.json");
    std::fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_config(dir: &Path, cfg: &CliConfig) -> Result<()> {
    let val = serde_json::to_value(cfg)
        .map_err(|e| IMessageError::Storage(format!("encode config.json: {e}")))?;
    save_json_0600(&dir.join("config.json"), &val)
}

/// Normalize a bare email or phone number into an IDS URI (`mailto:` / `tel:`).
fn normalize_handle(raw: &str) -> String {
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

fn resolve_handle(dir: &Path) -> Result<String> {
    if let Ok(h) = std::env::var("IMSG_HANDLE") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return Ok(normalize_handle(trimmed));
        }
    }
    if let Some(h) = load_config(dir).default_handle {
        if !h.trim().is_empty() {
            return Ok(normalize_handle(&h));
        }
    }
    Err(IMessageError::Auth(
        "no default handle set; run: imsg setup (or set IMSG_HANDLE)".into(),
    ))
}

fn resolve_email(dir: &Path) -> Result<String> {
    if let Ok(e) = std::env::var("APPLE_ID_EMAIL") {
        let trimmed = e.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    if let Some(e) = load_config(dir).apple_id_email {
        if !e.trim().is_empty() {
            return Ok(e);
        }
    }
    Err(IMessageError::Auth(
        "missing Apple ID email; run: imsg setup (or set APPLE_ID_EMAIL)".into(),
    ))
}

fn prompt_line(label: &str) -> Result<String> {
    use std::io::Write as _;
    print!("{label}");
    std::io::stdout().flush().map_err(IMessageError::Io)?;
    let mut buf = String::new();
    let n = std::io::stdin()
        .read_line(&mut buf)
        .map_err(IMessageError::Io)?;
    if n == 0 {
        return Err(IMessageError::Auth("input closed before response".into()));
    }
    Ok(buf.trim().to_string())
}

fn prompt_password(label: &str) -> Result<String> {
    use std::io::Write as _;
    print!("{label}");
    std::io::stdout().flush().map_err(IMessageError::Io)?;
    #[cfg(unix)]
    struct EchoGuard(bool);
    #[cfg(unix)]
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            if self.0 {
                let _ = std::process::Command::new("stty").arg("echo").status();
            }
        }
    }
    #[cfg(unix)]
    let _guard = {
        let disabled = std::process::Command::new("stty")
            .arg("-echo")
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        EchoGuard(disabled)
    };
    let mut buf = String::new();
    let n = std::io::stdin()
        .read_line(&mut buf)
        .map_err(IMessageError::Io)?;
    println!();
    if n == 0 {
        return Err(IMessageError::Auth("input closed before password".into()));
    }
    Ok(buf.trim_end_matches(&['\r', '\n'][..]).to_string())
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_validity(not_after: u64) -> (bool, String) {
    let now = now_unix_secs();
    if not_after <= now {
        let ago = (now - not_after) / 86_400;
        (false, format!("expired {ago}d ago"))
    } else {
        let days = (not_after - now) / 86_400;
        (true, format!("valid, {days}d left"))
    }
}

fn load_json(p: &Path) -> Result<serde_json::Value> {
    let raw = std::fs::read_to_string(p)
        .map_err(|e| IMessageError::Storage(format!("read {}: {e}", p.display())))?;
    serde_json::from_str(&raw)
        .map_err(|e| IMessageError::Storage(format!("parse {}: {e}", p.display())))
}

fn save_json_0600(p: &Path, v: &serde_json::Value) -> Result<()> {
    let mut suffix = [0u8; 6];
    rand::rngs::OsRng.fill_bytes(&mut suffix);
    let tmp = p.with_extension(format!(
        "tmp-{}-{}",
        std::process::id(),
        hex::encode(suffix)
    ));
    let body = serde_json::to_string_pretty(v)
        .map_err(|e| IMessageError::Storage(format!("encode {}: {e}", p.display())))?;
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| IMessageError::Storage(format!("open tmp: {e}")))?;
        f.write_all(body.as_bytes())
            .map_err(|e| IMessageError::Storage(format!("write tmp: {e}")))?;
        f.sync_all()
            .map_err(|e| IMessageError::Storage(format!("sync tmp: {e}")))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp, body.as_bytes())
            .map_err(|e| IMessageError::Storage(format!("write tmp: {e}")))?;
    }
    std::fs::rename(&tmp, p).map_err(|e| IMessageError::Storage(format!("rename: {e}")))
}

// ---------------------------------------------------------------------------
// Device identity, anisette & Client session helpers
// ---------------------------------------------------------------------------

fn device_identity(dir: &Path) -> Result<(DeviceHeaders, String)> {
    let p = dir.join("device.json");
    if p.exists() {
        let v = load_json(&p)?;
        let get = |k: &str| {
            v[k].as_str()
                .map(str::to_owned)
                .ok_or_else(|| IMessageError::Storage(format!("device.json missing {k}")))
        };
        Ok((
            DeviceHeaders {
                unique_device_id: get("unique_device_id")?,
                server_friendly_description: get("server_friendly_description")?,
                local_user_uuid: get("local_user_uuid")?,
            },
            get("adi_identifier")?,
        ))
    } else {
        let dh = DeviceHeaders::generate();
        let mut b = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut b);
        let adi_identifier = hex::encode(b);
        save_json_0600(
            &p,
            &json!({
                "unique_device_id": dh.unique_device_id,
                "server_friendly_description": dh.server_friendly_description,
                "local_user_uuid": dh.local_user_uuid,
                "adi_identifier": adi_identifier,
            }),
        )?;
        Ok((dh, adi_identifier))
    }
}

fn anisette(dir: &Path, adi_identifier: &str) -> Result<Box<dyn AnisetteProvider>> {
    if let Ok(mac) = MacAnisetteProvider::from_env() {
        return Ok(Box::new(mac));
    }
    let dh = load_json(&dir.join("device.json"))?;
    let config = AnisetteConfig {
        adi_identifier: adi_identifier.into(),
        ds_id: -2,
        routing_info: std::env::var("IMSG_RINFO")
            .unwrap_or_else(|_| dh["rinfo"].as_str().unwrap_or("").into()),
        local_user_uuid: dh["local_user_uuid"].as_str().unwrap_or("").into(),
        device_id: dh["unique_device_id"].as_str().unwrap_or("").into(),
        serial_number: String::new(),
        timezone: "UTC".into(),
        locale: "en_US".into(),
        client_info: dh["server_friendly_description"]
            .as_str()
            .unwrap_or("")
            .into(),
    };
    let state_path = dir.join("direct-state.json");
    let provider = DirectAnisette::load_state(&state_path, config)?.ok_or_else(|| {
        IMessageError::Auth(format!(
            "no direct anisette state at {}; run: imsg provision",
            state_path.display()
        ))
    })?;
    Ok(Box::new(provider))
}

fn client_state_path(dir: &Path) -> PathBuf {
    dir.join("client.json")
}

fn load_client(dir: &Path) -> Result<Client> {
    let mut client = Client::new();
    let path = client_state_path(dir);
    if client.load_state(&path)? {
        return Ok(client);
    }
    // Backwards compatibility with legacy gsa.json from older imsg runs.
    let legacy = dir.join("gsa.json");
    if legacy.exists() {
        let v = load_json(&legacy)?;
        let wrapped = json!({ "login": v, "cloudkit": serde_json::Value::Null });
        save_json_0600(&path, &wrapped)?;
        client.load_state(&path)?;
        return Ok(client);
    }
    Err(IMessageError::Auth("no session; run: imsg login".into()))
}

// (env/config resolution handled by resolve_handle / resolve_email above)

// ---------------------------------------------------------------------------
// Messages-in-iCloud record extraction
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Msg {
    record: String,
    text: Option<String>,
    chat: Option<String>,
    sender: Option<String>,
    guid: Option<String>,
    time_ns: Option<u64>,
}

fn unproto_string(v: &[u8]) -> Option<String> {
    if v.len() > 2 && v[0] == 0x32 {
        let mut l: usize = 0;
        let mut sh = 0u32;
        let mut pos = 1;
        loop {
            let b = *v.get(pos)?;
            pos += 1;
            if sh >= usize::BITS {
                return None;
            }
            l |= ((b & 0x7f) as usize) << sh;
            sh += 7;
            if b & 0x80 == 0 {
                break;
            }
        }
        if pos.checked_add(l)? <= v.len() {
            return String::from_utf8(v[pos..pos + l].to_vec()).ok();
        }
    }
    None
}

impl Msg {
    fn add(&mut self, field: &str, data: &[u8]) {
        match field {
            "msgProto" => {
                self.text = imsg::msgtext::msgproto_text(data).ok().flatten();
            }
            "chatID" => self.chat = unproto_string(data),
            "sender" => self.sender = unproto_string(data),
            "dcId" => {
                if self.sender.is_none() {
                    self.sender = unproto_string(data);
                }
            }
            "guid" => self.guid = unproto_string(data),
            "time" if !data.is_empty() && data[0] == 0x18 => {
                let mut v: u64 = 0;
                let mut sh = 0u32;
                let mut valid = true;
                for &b in &data[1..] {
                    if sh >= 64 {
                        valid = false;
                        break;
                    }
                    v |= ((b & 0x7f) as u64) << sh;
                    sh += 7;
                    if b & 0x80 == 0 {
                        break;
                    }
                }
                if valid {
                    self.time_ns = Some(v);
                }
            }
            _ => {}
        }
    }

    fn is_empty(&self) -> bool {
        self.text.is_none() && self.chat.is_none()
    }

    fn readable(&self) -> String {
        let secs = self
            .time_ns
            .map(|n| (n / 1_000_000_000) as i64 + 978_307_200)
            .unwrap_or(0);
        let chat = self.chat.clone().unwrap_or_default();
        let sender = self.sender.clone().unwrap_or_else(|| "?".into());
        let text = self.text.clone().unwrap_or_else(|| "<non-text>".into());
        let first = text.lines().next().unwrap_or("").to_string();
        format!("[{}] {} | {}: {}", secs, chat, sender, first)
    }

    fn jsonl(&self) -> String {
        json!({
            "record": self.record,
            "text": self.text,
            "chat": self.chat,
            "sender": self.sender,
            "guid": self.guid,
            "time_ns": self.time_ns,
        })
        .to_string()
    }

    fn to_stored(&self) -> StoredMessage {
        StoredMessage {
            guid: self.guid.clone().unwrap_or_else(|| self.record.clone()),
            chat_id: self
                .chat
                .clone()
                .or_else(|| self.sender.clone())
                .unwrap_or_else(|| "unknown".into()),
            sender: self.sender.clone().unwrap_or_default(),
            text: self.text.clone(),
            timestamp_ns: self.time_ns,
            ..Default::default()
        }
    }
}

struct Reader {
    ck: CloudKitClient,
    ani: Box<dyn AnisetteProvider>,
    record_key: Vec<u8>,
    owner: String,
}

fn open_reader(dir: &Path) -> Result<Reader> {
    let (headers, adi_identifier) = device_identity(dir)?;
    let mut ani = anisette(dir, &adi_identifier)?;
    let mut client = load_client(dir)?;
    let mme_token = if let Some(ck_sess) = client.cloudkit_session() {
        ck_sess.mme_auth_token.clone()
    } else {
        let email = resolve_email(dir)?;
        let tok = client
            .mme_login(&email, &headers.unique_device_id, &mut *ani)?
            .mme_auth_token
            .clone();
        client.save_state(&client_state_path(dir))?;
        tok
    };

    let mut ck = client.cloudkit_messages_client()?;
    let ani_data = ani.get_data()?;
    ck.ck_app_init(&mme_token, &ani_data)?;
    let key_path = std::env::var("KC_MSG_KEY")
        .unwrap_or_else(|_| dir.join("pcs_messages3.bin").to_string_lossy().into_owned());
    let raw = std::fs::read(&key_path).map_err(|e| {
        IMessageError::CloudKit(format!(
            "PCS Messages3 key at {}: {} (one-time extraction needed)",
            key_path, e
        ))
    })?;
    let (_pubx, svc_priv) = pcs_zone::parse_pcs_private_key(&raw)?;
    let owner = ck.owner_id();
    let zone_obj = ck.fetch_zone(&mut *ani, MSG_ZONE, &owner)?;
    let zone_pi = zone_obj
        .protection_info
        .as_ref()
        .and_then(|p| p.protection_info.clone())
        .ok_or_else(|| IMessageError::CloudKit("no zone protection".into()))?;
    let (_zm, zone_priv) = pcs_zone::unwrap_zone(&zone_pi, &svc_priv)?;
    let record_key = zone_obj
        .record_protection_info
        .as_ref()
        .and_then(|p| p.protection_info.clone())
        .and_then(|der| pcs_zone::unwrap_record(&der, &zone_priv).ok())
        .ok_or_else(|| IMessageError::CloudKit("no record template key".into()))?;
    Ok(Reader {
        ck,
        ani,
        record_key,
        owner,
    })
}

impl Reader {
    /// Fetch one page of changes from `MSG_ZONE`. Returns
    /// `(messages, next_sync_token, more_coming)` where `more_coming` is true
    /// while CloudKit reports `RetrieveChangesResponse.status == 1` (or status
    /// omitted with non-empty changes).
    fn sync_page(&mut self, token: Option<&[u8]>) -> Result<(Vec<Msg>, Option<Vec<u8>>, bool)> {
        let page = self
            .ck
            .retrieve_changes(&mut *self.ani, MSG_ZONE, &self.owner, token)?;
        let more_coming = match page.status {
            1 => true,
            2 => false,
            _ => !page.changes.is_empty(),
        };
        let mut out = Vec::new();
        for c in &page.changes {
            let Some(rec) = &c.record else { continue };
            let name = rec
                .record_identifier
                .as_ref()
                .and_then(|ri| ri.value.as_ref())
                .and_then(|v| v.name.clone())
                .unwrap_or_default();
            let mut m = Msg {
                record: name.clone(),
                ..Default::default()
            };
            let mut decrypted_fields: Vec<(String, Vec<u8>)> = Vec::new();
            for f in &rec.record_field {
                let fname = f
                    .identifier
                    .as_ref()
                    .and_then(|i| i.name.clone())
                    .unwrap_or_default();
                let Some(v) = &f.value else { continue };
                let Some(ct) = &v.bytes_value else { continue };
                if v.is_encrypted == Some(true) {
                    let aad = format!("{}-{}-{}", MSG_ZONE, name, fname);
                    if let Ok(pt) = pcs::decrypt(&self.record_key, ct, aad.as_bytes()) {
                        m.add(&fname, &pt);
                        decrypted_fields.push((fname, pt));
                    }
                } else {
                    decrypted_fields.push((fname, ct.clone()));
                }
            }
            if m.text.is_none() || m.guid.is_none() || m.sender.is_none() || m.chat.is_none() {
                if let Ok(parsed) = msgtext::decode_message_v3_record(&name, &decrypted_fields) {
                    if m.text.is_none() {
                        m.text = parsed.text;
                    }
                    if m.guid.is_none() {
                        m.guid = parsed.guid;
                    }
                    if m.sender.is_none() {
                        m.sender = parsed.sender;
                    }
                    if m.chat.is_none() {
                        m.chat = parsed.chat_guid;
                    }
                    if m.time_ns.is_none() {
                        m.time_ns = parsed.timestamp;
                    }
                }
            }
            if !m.is_empty() {
                out.push(m);
            }
        }
        Ok((out, page.continuation_token, more_coming))
    }
}

// ---------------------------------------------------------------------------
// Subcommands
// ---------------------------------------------------------------------------

fn cmd_provision(dir: &Path) -> Result<()> {
    let state_path = dir.join("direct-state.json");
    if state_path.exists() {
        println!(
            "direct anisette state already provisioned ({} bytes)",
            std::fs::metadata(&state_path)?.len()
        );
        return Ok(());
    }
    let (headers, adi_identifier) = device_identity(dir)?;
    println!(
        "fresh device identity: {} (adi id {})",
        headers.unique_device_id, adi_identifier
    );
    let provisioned = provision_direct(-2, &headers)?;
    let dh = load_json(&dir.join("device.json"))?;
    let config = AnisetteConfig {
        adi_identifier,
        ds_id: -2,
        routing_info: dh["rinfo"].as_str().unwrap_or("").into(),
        local_user_uuid: dh["local_user_uuid"].as_str().unwrap_or("").into(),
        device_id: dh["unique_device_id"].as_str().unwrap_or("").into(),
        serial_number: String::new(),
        timezone: "UTC".into(),
        locale: "en_US".into(),
        client_info: dh["server_friendly_description"]
            .as_str()
            .unwrap_or("")
            .into(),
    };
    let provider = DirectAnisette::new(config, provisioned);
    provider.save_state(&state_path)?;
    println!(
        "provisioned direct ClearADI state: {}",
        state_path.display()
    );
    Ok(())
}

fn cmd_login(dir: &Path) -> Result<i32> {
    refuse_retired_override_env()?;
    guard_fresh_login(dir)?;
    let email = match resolve_email(dir) {
        Ok(e) => e,
        Err(_) => prompt_line("Apple ID email: ")?,
    };
    let password = match std::env::var("APPLE_ID_PASSWORD") {
        Ok(p) if !p.is_empty() => p,
        _ => prompt_password("Apple ID password: ")?,
    };
    let (headers, adi_identifier) = device_identity(dir)?;
    let mut ani = anisette(dir, &adi_identifier)?;
    let mut client = Client::new();
    record_login_attempt(dir)?;
    let outcome = match client.login(&email, &password, &mut *ani) {
        Ok(outcome) => outcome,
        Err(e) => {
            record_login_failure(dir)?;
            return Err(e);
        }
    };
    let mut cfg = load_config(dir);
    cfg.apple_id_email = Some(email.clone());
    let _ = save_config(dir, &cfg);
    if outcome == AuthOutcome::NeedsTwoFactor {
        if let Err(e) = client.trigger_2fa(&mut *ani) {
            record_login_failure(dir)?;
            return Err(e);
        }
        client.save_state(&client_state_path(dir))?;
        println!("2FA_REQUIRED: check your trusted device, then run: imsg twofa <code>");
        return Ok(2);
    }
    let _ = client.mme_login(&email, &headers.unique_device_id, &mut *ani);
    client.save_state(&client_state_path(dir))?;
    record_login_success(dir)?;
    println!(
        "login OK: dsid={}",
        client
            .login_session()
            .map(|l| l.dsid.as_str())
            .unwrap_or("?")
    );
    Ok(0)
}

fn cmd_twofa(dir: &Path, code: &str) -> Result<()> {
    refuse_retired_override_env()?;
    guard_twofa_login(dir)?;
    let email = match resolve_email(dir) {
        Ok(e) => e,
        Err(_) => prompt_line("Apple ID email: ")?,
    };
    let password = match std::env::var("APPLE_ID_PASSWORD") {
        Ok(p) if !p.is_empty() => p,
        _ => prompt_password("Apple ID password: ")?,
    };
    let (headers, adi_identifier) = device_identity(dir)?;
    let mut ani = anisette(dir, &adi_identifier)?;
    let mut client = load_client(dir)?;
    record_login_attempt(dir)?;
    if let Err(e) = client.submit_2fa(code, &mut *ani) {
        record_login_failure(dir)?;
        return Err(e);
    }
    std::thread::sleep(Duration::from_secs(1));
    let outcome = match client.login(&email, &password, &mut *ani) {
        Ok(outcome) => outcome,
        Err(e) => {
            record_login_failure(dir)?;
            return Err(e);
        }
    };
    if outcome == AuthOutcome::NeedsTwoFactor {
        record_login_failure(dir)?;
        return Err(IMessageError::Auth(
            "2FA still required after code submission".into(),
        ));
    }
    let _ = client.mme_login(&email, &headers.unique_device_id, &mut *ani);
    client.save_state(&client_state_path(dir))?;
    record_login_success(dir)?;
    println!(
        "2FA complete; session saved (dsid={})",
        client
            .login_session()
            .map(|l| l.dsid.as_str())
            .unwrap_or("?")
    );
    Ok(())
}

fn cmd_enroll_push(dir: &Path, force: bool) -> Result<()> {
    let out = dir.join("push_identity.json");
    if !force {
        if let Ok(Some(existing)) = PushIdentity::load_json(&out) {
            if !existing.token.is_empty() {
                if let Ok((_, na)) = cert_validity_unix(&existing.cert_der) {
                    if na > now_unix_secs() + 86_400 {
                        let (_, msg) = format_validity(na);
                        println!(
                            "APNs push identity already exists at {} ({msg}; pass --force to replace)",
                            out.display()
                        );
                        return Ok(());
                    }
                }
            }
        }
    }
    println!("Enrolling APNs push certificate via Albert and connecting to courier...");
    let push = obtain_push_identity()?;
    push.save_json(&out)?;
    let validity = cert_validity_unix(&push.cert_der)
        .map(|(_, na)| format_validity(na).1)
        .unwrap_or_else(|_| "unknown".into());
    println!(
        "APNs push identity saved -> {} (cert={}B, token={}B, {validity})",
        out.display(),
        push.cert_der.len(),
        push.token.len(),
    );
    Ok(())
}

fn cmd_doctor(dir: &Path) -> Result<i32> {
    println!("imsg doctor — state directory: {}", dir.display());
    let mut missing = 0usize;
    let cfg = load_config(dir);

    // 1. Device identity
    if dir.join("device.json").exists() {
        println!("[OK]      device.json present");
    } else {
        println!("[MISSING] device.json — run: imsg setup (or imsg provision)");
        missing += 1;
    }

    // 2. ClearADI state
    if dir.join("direct-state.json").exists() {
        println!("[OK]      ClearADI anisette state provisioned");
    } else {
        println!("[MISSING] direct-state.json — run: imsg provision");
        missing += 1;
    }

    // 3. Apple ID session
    match load_client(dir) {
        Ok(client) => match client.login_session() {
            Some(l) if !l.needs_2fa => {
                let mme = if client.cloudkit_session().is_some() {
                    "MME ready"
                } else {
                    "MME pending"
                };
                println!("[OK]      Apple ID session active (dsid={}, {mme})", l.dsid);
            }
            Some(_) => {
                println!("[WARN]    Apple ID session requires 2FA — run: imsg twofa <code>");
                missing += 1;
            }
            None => {
                println!("[MISSING] Apple ID login session — run: imsg login");
                missing += 1;
            }
        },
        Err(_) => {
            println!("[MISSING] Apple ID login session — run: imsg login");
            missing += 1;
        }
    }

    // 4. IDS auth certificate
    match IdsAuthMaterial::load_json(&dir.join("ids_auth.json")) {
        Ok(Some(auth)) => match auth.validity_unix() {
            Ok((_, na)) => {
                let (ok, msg) = format_validity(na);
                if ok {
                    println!("[OK]      IDS auth certificate ({msg})");
                } else {
                    println!(
                        "[WARN]    IDS auth certificate ({msg}) — run: imsg auth-cert --force"
                    );
                    missing += 1;
                }
            }
            Err(_) => println!("[OK]      IDS auth certificate present"),
        },
        _ => {
            println!("[MISSING] IDS auth certificate — run: imsg auth-cert");
            missing += 1;
        }
    }

    // 5. APNs push identity
    match PushIdentity::load_json(&dir.join("push_identity.json")) {
        Ok(Some(push)) => {
            let valid = cert_validity_unix(&push.cert_der)
                .map(|(_, na)| format_validity(na))
                .unwrap_or((true, "validity unknown".into()));
            if push.token.is_empty() {
                println!(
                    "[WARN]    APNs push identity has empty token — run: imsg enroll-push --force"
                );
                missing += 1;
            } else if !valid.0 {
                println!(
                    "[WARN]    APNs push certificate ({}) — run: imsg enroll-push --force",
                    valid.1
                );
                missing += 1;
            } else {
                println!(
                    "[OK]      APNs push identity ({}B token, {})",
                    push.token.len(),
                    valid.1
                );
            }
        }
        _ => {
            println!("[MISSING] APNs push identity — run: imsg enroll-push");
            missing += 1;
        }
    }

    // 6. IDS registration certificate + NGM/PQ3 identity
    match std::fs::read(dir.join("ids_cert.der")) {
        Ok(cert) => {
            let valid = cert_validity_unix(&cert)
                .map(|(_, na)| format_validity(na))
                .unwrap_or((true, "validity unknown".into()));
            if valid.0 {
                println!("[OK]      IDS registration certificate ({})", valid.1);
            } else {
                println!(
                    "[WARN]    IDS registration certificate ({}) — run: imsg register --force",
                    valid.1
                );
                missing += 1;
            }
        }
        Err(_) => {
            println!(
                "[MISSING] IDS registration certificate — run: imsg setup (requires SEP BAA signer)"
            );
            missing += 1;
        }
    }

    match NgmIdentity::load_json(&dir.join("ngm_identity.json")) {
        Ok(Some(ngm)) => println!(
            "[OK]      PQ3/NGM encryption identity (dev={}..)",
            hex::encode(&ngm.device_public_compact()[..4])
        ),
        _ => {
            println!("[MISSING] PQ3/NGM identity — created during imsg register");
            missing += 1;
        }
    }

    // 7. Default handle
    match resolve_handle(dir) {
        Ok(h) => println!("[OK]      Default handle: {h}"),
        Err(_) => {
            println!("[MISSING] Default handle — run: imsg setup (or set IMSG_HANDLE)");
            missing += 1;
        }
    }

    // 8. Optional CloudKit PCS key
    if dir.join("pcs_messages3.bin").exists() {
        println!("[OK]      Optional PCS Messages3 key present (CloudKit history ready)");
    } else {
        println!("[INFO]    Optional PCS Messages3 key not set (only needed for `imsg read`)");
    }

    if let Some(cmd) = cfg.baa_cmd.as_deref() {
        println!("[INFO]    Saved BAA signer command: {cmd}");
    } else if let Some(url) = cfg.baa_url.as_deref() {
        println!("[INFO]    Saved BAA signer URL: {url}");
    }

    if missing == 0 {
        println!("\nAll core checks passed. You can run `imsg query <handle>` or `imsg send <handle> \"hello\"`.");
        Ok(0)
    } else {
        println!("\n{missing} step(s) incomplete. Run `imsg setup` to finish setup.");
        Ok(1)
    }
}

fn cmd_setup(dir: &Path) -> Result<()> {
    use std::io::IsTerminal;
    println!("imsg {} guided setup", VERSION);
    println!("State directory: {}", dir.display());
    println!();

    // Step 1: ClearADI provisioning
    println!("[Step 1/6] Device identity and ClearADI provisioning");
    cmd_provision(dir)?;
    println!();

    // Step 2: Apple ID sign-in + interactive 2FA
    println!("[Step 2/6] Apple ID sign-in");
    let mut cfg = load_config(dir);
    let already_logged_in = load_client(dir)
        .ok()
        .and_then(|c| c.login_session().map(|l| !l.needs_2fa))
        .unwrap_or(false);
    if already_logged_in {
        let reuse = prompt_line("Active Apple ID session found. Keep this session? [Y/n]: ")?;
        if reuse.eq_ignore_ascii_case("n") || reuse.eq_ignore_ascii_case("no") {
            let email = prompt_line("Apple ID email: ")?;
            let password = prompt_password("Apple ID password: ")?;
            mint_setup_relogin_approval(dir, std::io::stdin().is_terminal())?;
            setup_login_flow(dir, &email, &password, &mut cfg)?;
        }
    } else {
        let default_email = cfg
            .apple_id_email
            .clone()
            .or_else(|| std::env::var("APPLE_ID_EMAIL").ok())
            .unwrap_or_default();
        let email = if default_email.is_empty() {
            prompt_line("Apple ID email: ")?
        } else {
            let entered = prompt_line(&format!("Apple ID email [{default_email}]: "))?;
            if entered.is_empty() {
                default_email
            } else {
                entered
            }
        };
        let password = prompt_password("Apple ID password: ")?;
        setup_login_flow(dir, &email, &password, &mut cfg)?;
    }
    println!();

    // Step 3: IDS authentication certificate
    println!("[Step 3/6] IDS authentication certificate (authenticateDS)");
    cmd_auth_cert(dir, false)?;
    println!();

    // Step 4: APNs push identity
    println!("[Step 4/6] APNs push identity");
    let push_path = dir.join("push_identity.json");
    let has_push = PushIdentity::load_json(&push_path)
        .ok()
        .flatten()
        .map(|p| !p.token.is_empty())
        .unwrap_or(false);
    if has_push {
        println!("APNs push identity is already configured.");
    } else {
        println!("Choose how to configure an APNs push certificate:");
        println!("  1) Import existing Apple Push Services cert and private key (recommended)");
        println!(
            "  2) Enroll via Apple Albert (requires IMSG_ALBERT_FAIRPLAY_KEY_B64 + cert chain)"
        );
        let choice = prompt_line("Select [1]: ")?;
        if choice == "2" {
            cmd_enroll_push(dir, false)?;
        } else {
            let cert = prompt_line("Path to push cert (PEM or DER): ")?;
            let key = prompt_line("Path to push private key (PEM or DER): ")?;
            cmd_import_push(dir, &cert, &key, None, true)?;
        }
    }
    println!();

    // Step 5: Select default handle
    println!("[Step 5/6] Select default iMessage handle");
    let mut confirmed_handles: Vec<String> = Vec::new();
    if let (Ok(client), Ok(Some(auth)), Ok(Some(push))) = (
        load_client(dir),
        IdsAuthMaterial::load_json(&dir.join("ids_auth.json")),
        PushIdentity::load_json(&push_path),
    ) {
        if let Ok(h) = client.get_handles_signed(&auth, &push) {
            confirmed_handles = h.confirmed;
        }
    }
    let handle = if !confirmed_handles.is_empty() {
        println!("Confirmed handles on your Apple ID:");
        for (idx, h) in confirmed_handles.iter().enumerate() {
            println!("  {}) {}", idx + 1, h);
        }
        let pick = prompt_line("Pick a number or enter a handle [1]: ")?;
        if pick.is_empty() {
            confirmed_handles[0].clone()
        } else if let Ok(n) = pick.parse::<usize>() {
            confirmed_handles
                .get(n.saturating_sub(1))
                .cloned()
                .unwrap_or_else(|| normalize_handle(&pick))
        } else {
            normalize_handle(&pick)
        }
    } else {
        let fallback = cfg
            .default_handle
            .clone()
            .or_else(|| cfg.apple_id_email.as_deref().map(normalize_handle))
            .unwrap_or_default();
        let entered = if fallback.is_empty() {
            prompt_line("Default iMessage handle (email or +phone): ")?
        } else {
            let v = prompt_line(&format!("Default iMessage handle [{fallback}]: "))?;
            if v.is_empty() {
                fallback
            } else {
                v
            }
        };
        normalize_handle(&entered)
    };
    cfg.default_handle = Some(handle.clone());
    save_config(dir, &cfg)?;
    println!("Saved default handle: {handle}");
    println!();

    // Step 6: IDS device registration (BAA)
    println!("[Step 6/6] IDS device registration and PQ3 keys");
    let has_cert = std::fs::read(dir.join("ids_cert.der"))
        .ok()
        .and_then(|c| cert_validity_unix(&c).ok())
        .map(|(_, na)| na > now_unix_secs() + 3600)
        .unwrap_or(false);
    if has_cert && dir.join("ngm_identity.json").exists() {
        println!("Valid IDS certificate and PQ3 keys already exist.");
    } else {
        println!("Apple requires a Secure Enclave BAA signature from any genuine Apple device to register.");
        println!("Supported hardware: Apple Silicon / T2 Mac (Mac mini, MacBook, Mac Studio) or jailbroken iPhone/iPad.");
        println!("You do not need a new or unregistered Mac; this does not touch Messages.app.");
        println!("See scripts/baa-signer/README.md and docs/13-setup-and-baa-helper-guide.md.");
        println!("  1) Use a local or SSH command (--baa-cmd)");
        println!("  2) Use an HTTP signer URL (--baa-url)");
        println!("  3) Skip registration for now (finish later with `imsg register`)");
        let choice = prompt_line("Select [1]: ")?;
        if choice == "3" {
            println!("Skipped registration. Run `imsg register --handle {handle} --baa-cmd <cmd>` when ready.");
        } else {
            let (baa_url, baa_token, baa_cmd) = if choice == "2" {
                let url = prompt_line("BAA signer HTTP URL: ")?;
                let tok = prompt_line("Optional bearer token (leave empty if none): ")?;
                cfg.baa_url = Some(url.clone());
                cfg.baa_cmd = None;
                save_config(dir, &cfg)?;
                (
                    Some(url),
                    if tok.is_empty() { None } else { Some(tok) },
                    None,
                )
            } else {
                let default_cmd = cfg.baa_cmd.clone().unwrap_or_default();
                let cmd = if default_cmd.is_empty() {
                    prompt_line("BAA signer command (e.g. ./scripts/baa-signer/build-macos/identityservicesd or ssh host /path/to/identityservicesd): ")?
                } else {
                    let v = prompt_line(&format!("BAA signer command [{default_cmd}]: "))?;
                    if v.is_empty() {
                        default_cmd
                    } else {
                        v
                    }
                };
                cfg.baa_cmd = Some(cmd.clone());
                cfg.baa_url = None;
                save_config(dir, &cfg)?;
                (None, None, Some(cmd))
            };
            cmd_register(
                dir,
                &handle,
                baa_url.as_deref(),
                baa_token.as_deref(),
                baa_cmd.as_deref(),
                false,
                false,
                false,
            )?;
        }
    }

    println!();
    let _ = cmd_doctor(dir)?;
    Ok(())
}

fn setup_login_flow(dir: &Path, email: &str, password: &str, cfg: &mut CliConfig) -> Result<()> {
    refuse_retired_override_env()?;
    guard_fresh_login(dir)?;
    let (headers, adi_identifier) = device_identity(dir)?;
    let mut ani = anisette(dir, &adi_identifier)?;
    let mut client = Client::new();
    record_login_attempt(dir)?;
    let outcome = match client.login(email, password, &mut *ani) {
        Ok(outcome) => outcome,
        Err(e) => {
            record_login_failure(dir)?;
            return Err(e);
        }
    };
    cfg.apple_id_email = Some(email.to_string());
    save_config(dir, cfg)?;
    if outcome == AuthOutcome::NeedsTwoFactor {
        if let Err(e) = client.trigger_2fa(&mut *ani) {
            record_login_failure(dir)?;
            return Err(e);
        }
        client.save_state(&client_state_path(dir))?;
        println!("Apple sent a 6-digit verification code to your trusted device.");
        let code = prompt_line("Enter 6-digit 2FA code: ")?;
        if let Err(e) = client.submit_2fa(&code, &mut *ani) {
            record_login_failure(dir)?;
            return Err(e);
        }
        guard_twofa_login(dir)?;
        record_login_attempt(dir)?;
        let outcome2 = match client.login(email, password, &mut *ani) {
            Ok(outcome) => outcome,
            Err(e) => {
                record_login_failure(dir)?;
                return Err(e);
            }
        };
        if outcome2 == AuthOutcome::NeedsTwoFactor {
            record_login_failure(dir)?;
            return Err(IMessageError::Auth(
                "2FA still required after submitting code".into(),
            ));
        }
    }
    let _ = client.mme_login(email, &headers.unique_device_id, &mut *ani);
    client.save_state(&client_state_path(dir))?;
    record_login_success(dir)?;
    println!(
        "Signed in as {email} (dsid={})",
        client
            .login_session()
            .map(|l| l.dsid.as_str())
            .unwrap_or("?")
    );
    Ok(())
}

fn cmd_status(dir: &Path) -> Result<()> {
    let store = LocalStore::open(dir)?;
    println!("state_dir:     {}", dir.display());
    println!(
        "adi_state:     {}",
        if dir.join("direct-state.json").exists() {
            "provisioned"
        } else {
            "missing (run: imsg provision)"
        }
    );
    match load_client(dir) {
        Ok(client) => {
            if let Some(l) = client.login_session() {
                println!("login_dsid:    {} (needs_2fa={})", l.dsid, l.needs_2fa);
            }
            println!(
                "mme_session:   {}",
                if client.cloudkit_session().is_some() {
                    "present"
                } else {
                    "none"
                }
            );
        }
        Err(_) => println!("login_session: none (run: imsg login)"),
    }
    println!(
        "local_store:   {} conversation(s), {} message(s)",
        store.conversations().len(),
        store.message_count()
    );
    println!(
        "ids_bag:       {}",
        match store.ids_bag() {
            Some(bag) => {
                let now_s = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                format!(
                    "cached ({} urls, fresh={})",
                    bag.urls.len(),
                    bag.is_fresh(now_s)
                )
            }
            None => "none (fetched on demand)".into(),
        }
    );
    println!(
        "ids_auth_cert: {}",
        match IdsAuthMaterial::load_json(&dir.join("ids_auth.json")) {
            Ok(Some(auth)) => match auth.validity_unix() {
                Ok((nb, na)) => format!(
                    "present ({} bytes, valid {}..{})",
                    auth.auth_cert_der.len(),
                    nb,
                    na
                ),
                Err(_) => format!("present ({} bytes)", auth.auth_cert_der.len()),
            },
            _ => "none (run: imsg auth-cert)".into(),
        }
    );
    println!(
        "push_identity: {}",
        match PushIdentity::load_json(&dir.join("push_identity.json")) {
            Ok(Some(push)) => {
                let valid = cert_validity_unix(&push.cert_der)
                    .map(|(nb, na)| format!(", valid {}..{}", nb, na))
                    .unwrap_or_default();
                format!(
                    "present (cert={}B, token={}B{})",
                    push.cert_der.len(),
                    push.token.len(),
                    valid
                )
            }
            _ => "none (run: imsg import-push <cert> <key>)".into(),
        }
    );
    println!(
        "ids_cert:      {}",
        match std::fs::read(dir.join("ids_cert.der")) {
            Ok(cert) => match cert_validity_unix(&cert) {
                Ok((nb, na)) => format!("present ({}B, valid {}..{})", cert.len(), nb, na),
                Err(_) => format!("present ({}B)", cert.len()),
            },
            Err(_) => "none (run: imsg register --handle <uri> --baa-cmd ...)".into(),
        }
    );
    println!(
        "ngm_identity:  {}",
        match NgmIdentity::load_json(&dir.join("ngm_identity.json")) {
            Ok(Some(ngm)) => format!(
                "present (PQ3/Tetra enabled, device={}..)",
                hex::encode(&ngm.device_public_compact()[..4])
            ),
            Ok(None) => "none (legacy pair only; run: imsg register)".into(),
            Err(e) => format!("corrupt ({e})"),
        }
    );
    println!(
        "sync_token:    {}",
        if store.sync_token(MSG_ZONE).is_some() || dir.join("sync_token").exists() {
            "saved"
        } else {
            "none"
        }
    );
    println!("kt:            library-only; peer keys are not KT-verified (kt_verified=null)");
    Ok(())
}

fn cmd_chats(dir: &Path) -> Result<()> {
    let store = LocalStore::open(dir)?;
    let convs = store.conversations();
    if convs.is_empty() {
        println!("no conversations in local store yet (run: imsg read or imsg listen)");
        return Ok(());
    }
    for c in convs {
        println!(
            "{} | name={} | participants={} | unread={}",
            c.id,
            c.display_name.as_deref().unwrap_or("-"),
            c.participants.len(),
            c.unread_count
        );
    }
    Ok(())
}

fn cmd_history(dir: &Path, chat_id: &str) -> Result<()> {
    let store = LocalStore::open(dir)?;
    let msgs = store.messages_for_chat(chat_id);
    for m in msgs {
        let body = if m.unsent {
            "<unsent>".to_string()
        } else {
            m.text.clone().unwrap_or_else(|| "<non-text>".into())
        };
        println!("[{}] {}: {}", m.guid, m.sender, body);
    }
    Ok(())
}

fn cmd_auth_cert(dir: &Path, force: bool) -> Result<()> {
    let auth_path = dir.join("ids_auth.json");
    if !force {
        if let Some(existing) = IdsAuthMaterial::load_json(&auth_path)? {
            let valid = existing.validity_unix().ok();
            println!(
                "ids_auth_cert already present ({} bytes, validity={:?})",
                existing.auth_cert_der.len(),
                valid
            );
            return Ok(());
        }
    }
    let mut store = LocalStore::open(dir)?;
    let mut client = load_client(dir)?;
    if client.cloudkit_session().is_none() {
        let email = resolve_email(dir)?;
        let (headers, adi_identifier) = device_identity(dir)?;
        let mut ani = anisette(dir, &adi_identifier)?;
        client.mme_login(&email, &headers.unique_device_id, &mut *ani)?;
        client.save_state(&client_state_path(dir))?;
    }
    let bag = client.ensure_ids_bag()?.clone();
    store.set_ids_bag(bag);
    store.save()?;
    let reg_key = IdsRegistrationRsaKeyPair::generate()?;
    let auth_cert_der = client.authenticate_ds(&reg_key)?;
    let validity = cert_validity_unix(&auth_cert_der)?;
    let mat = IdsAuthMaterial {
        reg_key,
        auth_cert_der,
    };
    mat.save_json(&auth_path)?;
    println!(
        "authenticateDS OK: saved {} ({} bytes, valid {}..{})",
        auth_path.display(),
        mat.auth_cert_der.len(),
        validity.0,
        validity.1
    );
    Ok(())
}

fn cmd_import_push(
    dir: &Path,
    cert_path: &str,
    key_path: &str,
    token_hex_path: Option<&str>,
    connect: bool,
) -> Result<()> {
    let cert_bytes = std::fs::read(cert_path)
        .map_err(|e| IMessageError::Storage(format!("read push cert {cert_path}: {e}")))?;
    let key_bytes = std::fs::read(key_path)
        .map_err(|e| IMessageError::Storage(format!("read push key {key_path}: {e}")))?;
    let token = match token_hex_path {
        Some(p) => {
            let s = std::fs::read_to_string(p)
                .map_err(|e| IMessageError::Storage(format!("read push token {p}: {e}")))?;
            hex::decode(s.trim())
                .map_err(|e| IMessageError::Storage(format!("decode push token hex {p}: {e}")))?
        }
        None => Vec::new(),
    };
    let mut push = PushIdentity::from_pem_or_der(&cert_bytes, &key_bytes, token)?;
    let validity = cert_validity_unix(&push.cert_der).ok();
    let resumed_match = if connect {
        let prev = push.token.clone();
        push.refresh_token()?;
        if !prev.is_empty() {
            Some(prev == push.token)
        } else {
            None
        }
    } else {
        None
    };
    let out = dir.join("push_identity.json");
    push.save_json(&out)?;
    println!(
        "imported push identity -> {} (cert={}B, token={}B, resumed_same={:?}, validity={:?})",
        out.display(),
        push.cert_der.len(),
        push.token.len(),
        resumed_match,
        validity
    );
    Ok(())
}

fn save_bytes_0600(p: &Path, bytes: &[u8]) -> Result<()> {
    let mut suffix = [0u8; 6];
    rand::rngs::OsRng.fill_bytes(&mut suffix);
    let tmp = p.with_extension(format!(
        "tmp-{}-{}",
        std::process::id(),
        hex::encode(suffix)
    ));
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| IMessageError::Storage(format!("open tmp {}: {e}", tmp.display())))?;
        f.write_all(bytes)
            .map_err(|e| IMessageError::Storage(format!("write tmp: {e}")))?;
        f.sync_all()
            .map_err(|e| IMessageError::Storage(format!("sync tmp: {e}")))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp, bytes)
            .map_err(|e| IMessageError::Storage(format!("write tmp: {e}")))?;
    }
    std::fs::rename(&tmp, p).map_err(|e| IMessageError::Storage(format!("rename: {e}")))
}

fn argv_has_flag(args: &[String], name: &str) -> bool {
    let eq = format!("{name}=");
    args.iter().any(|a| a == name || a.starts_with(&eq))
}

fn reject_baa_token_argv(args: &[String]) -> Result<()> {
    if argv_has_flag(args, "--baa-token") {
        return Err(IMessageError::Auth(
            "--baa-token is rejected because argv is visible in process listings and shell history; \
             use IMSG_BAA_TOKEN or --baa-token-file <PATH>"
                .into(),
        ));
    }
    Ok(())
}

fn read_baa_token_file(path: &Path) -> Result<String> {
    let raw = read_private_nofollow(path).map_err(|e| {
        IMessageError::Auth(format!("read --baa-token-file {}: {e}", path.display()))
    })?;
    let raw = String::from_utf8(raw).map_err(|e| {
        IMessageError::Auth(format!("read --baa-token-file {}: {e}", path.display()))
    })?;
    Ok(raw.trim_end_matches(['\r', '\n']).to_string())
}

fn resolve_baa_token(args: &[String]) -> Result<Option<String>> {
    reject_baa_token_argv(args)?;
    if argv_has_flag(args, "--baa-token-file") {
        let Some(path) = flag_value(args, "--baa-token-file") else {
            return Err(IMessageError::Auth("usage: --baa-token-file <PATH>".into()));
        };
        let token = read_baa_token_file(Path::new(&path))?;
        if token.is_empty() {
            return Ok(None);
        }
        return Ok(Some(token));
    }
    Ok(std::env::var("IMSG_BAA_TOKEN")
        .ok()
        .map(|s| s.trim_end_matches(['\r', '\n']).to_string())
        .filter(|s| !s.is_empty()))
}

fn reject_tlk_hex_argv(args: &[String]) -> Result<()> {
    if argv_has_flag(args, "--tlk-hex") {
        return Err(IMessageError::Crypto(
            "--tlk-hex is rejected because argv is visible in process listings and shell history; \
             use IMSG_CKKS_TLK_HEX or --tlk-file <PATH>"
                .into(),
        ));
    }
    Ok(())
}

fn read_private_secret_file(path: &Path, flag_name: &str) -> Result<String> {
    let raw = read_private_nofollow(path)
        .map_err(|e| IMessageError::Auth(format!("read {flag_name} {}: {e}", path.display())))?;
    let raw = String::from_utf8(raw)
        .map_err(|e| IMessageError::Auth(format!("read {flag_name} {}: {e}", path.display())))?;
    Ok(raw.trim_end_matches(['\r', '\n']).to_string())
}

fn resolve_ckks_tlk(args: &[String]) -> Result<Option<String>> {
    reject_tlk_hex_argv(args)?;
    if argv_has_flag(args, "--tlk-file") {
        let Some(path) = flag_value(args, "--tlk-file") else {
            return Err(IMessageError::Crypto("usage: --tlk-file <PATH>".into()));
        };
        let tlk = read_private_secret_file(Path::new(&path), "--tlk-file")?;
        if tlk.is_empty() {
            return Ok(None);
        }
        return Ok(Some(tlk));
    }
    Ok(std::env::var("IMSG_CKKS_TLK_HEX")
        .ok()
        .map(|s| s.trim_end_matches(['\r', '\n']).to_string())
        .filter(|s| !s.is_empty()))
}

fn redact_push_token_hex(token: &[u8]) -> String {
    let hex = hex::encode(token);
    if hex.len() <= 8 {
        "<redacted>".into()
    } else {
        format!("{}…<redacted>", &hex[..8])
    }
}

fn kt_inspect_row(target: &imsg::messages::DeviceTarget) -> serde_json::Value {
    json!({
        "participant": target.participant,
        "push_token_hex": redact_push_token_hex(&target.push_token),
        "has_ngm": target.ngm.is_some(),
        "has_tetra_pq3": target.tetra.is_some(),
        "tetra_version": target.tetra.as_ref().map(|x| x.tetra_version),
        "linked_uris": target.linked_uris,
        "kt_version": target.capabilities.kt_version,
        "kt_verified": serde_json::Value::Null,
        "kt_status": "unverified: Key Transparency is library-only and is not enforced on peer keys",
    })
}

fn client_has_valid_session(dir: &Path) -> bool {
    load_client(dir)
        .ok()
        .and_then(|c| {
            c.login_session()
                .map(|l| !l.needs_2fa && !l.dsid.is_empty())
        })
        .unwrap_or(false)
}

fn client_needs_2fa(dir: &Path) -> bool {
    load_client(dir)
        .ok()
        .and_then(|c| c.login_session().map(|l| l.needs_2fa))
        .unwrap_or(false)
}

fn load_guard_ledger(dir: &Path) -> Result<AttemptLedger> {
    match AttemptLedger::load(dir) {
        Ok(ledger) => Ok(ledger),
        Err(e) => {
            if consume_operator_approval(dir, ApprovalAction::ReseedLedger, &hardware_serial(dir))
                .is_ok()
            {
                let ledger = AttemptLedger::default();
                ledger.save(dir)?;
                Ok(ledger)
            } else {
                Err(e)
            }
        }
    }
}

fn guard_twofa_login(dir: &Path) -> Result<()> {
    let ledger = load_guard_ledger(dir)?;
    ledger.check_login_cooldown(now_unix_secs())?;
    if client_has_valid_session(dir) {
        return Err(IMessageError::Auth(
            "valid client.json session already exists; refusing twofa re-login to protect Anisette machine IDs"
                .into(),
        ));
    }
    if !client_needs_2fa(dir) {
        return Err(IMessageError::Auth(
            "imsg twofa is allowed only while a login session is pending 2FA".into(),
        ));
    }
    Ok(())
}

fn guard_fresh_login(dir: &Path) -> Result<()> {
    let ledger = load_guard_ledger(dir)?;
    ledger.check_login_cooldown(now_unix_secs())?;
    if client_has_valid_session(dir) {
        consume_operator_approval(dir, ApprovalAction::Relogin, &hardware_serial(dir)).map_err(
            |_| {
                IMessageError::Auth(
                    "valid client.json session already exists; refusing fresh login to protect Anisette machine IDs \
                     (create a single-use approval with `imsg approve relogin`)"
                        .into(),
                )
            },
        )?;
    }
    Ok(())
}

fn record_login_attempt(dir: &Path) -> Result<()> {
    let mut ledger = load_guard_ledger(dir)?;
    ledger.record_login_attempt(now_unix_secs());
    ledger.save(dir)
}

fn record_login_failure(dir: &Path) -> Result<()> {
    let mut ledger = load_guard_ledger(dir)?;
    ledger.record_login_failure(now_unix_secs());
    ledger.save(dir)
}

fn record_login_success(dir: &Path) -> Result<()> {
    let mut ledger = load_guard_ledger(dir)?;
    ledger.record_login_success(now_unix_secs());
    ledger.save(dir)
}

fn hardware_serial(dir: &Path) -> String {
    load_json(&dir.join("device.json"))
        .ok()
        .and_then(|v| {
            v.get("serial_number")
                .and_then(|s| s.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "default".into())
}

fn refuse_retired_override_env() -> Result<()> {
    refuse_retired_override_values(
        std::env::var_os("IMSG_ALLOW_RELOGIN").is_some(),
        std::env::var_os("IMSG_OVERRIDE_REGISTER_SLOT_CAP").is_some(),
        std::env::var_os("IMSG_CONFIRM_FORCE_REGISTER").is_some(),
    )
}

fn refuse_retired_override_values(relogin: bool, slot_cap: bool, force: bool) -> Result<()> {
    let mut set = Vec::new();
    if relogin {
        set.push("IMSG_ALLOW_RELOGIN");
    }
    if slot_cap {
        set.push("IMSG_OVERRIDE_REGISTER_SLOT_CAP");
    }
    if force {
        set.push("IMSG_CONFIRM_FORCE_REGISTER");
    }
    if set.is_empty() {
        return Ok(());
    }
    Err(IMessageError::Auth(format!(
        "{} is no longer honored; create a single-use approval with `imsg approve` on an interactive terminal",
        set.join(", ")
    )))
}

fn guard_renew_attempt(dir: &Path) -> Result<()> {
    let ledger = load_guard_ledger(dir)?;
    let now = now_unix_secs();
    ledger.check_register_cooldown(now)?;
    ledger.check_register_slot_cap(&hardware_serial(dir), false)?;
    Ok(())
}

fn record_renew_attempt(dir: &Path) -> Result<()> {
    let mut ledger = load_guard_ledger(dir)?;
    ledger.record_renew_attempt(&hardware_serial(dir), now_unix_secs());
    ledger.save(dir)
}

/// Record a refused renewal without consuming a per-serial registration slot.
fn record_renew_refusal(dir: &Path) -> Result<()> {
    let mut ledger = load_guard_ledger(dir)?;
    ledger.record_renew_refusal(&hardware_serial(dir), now_unix_secs());
    ledger.save(dir)
}

fn require_approval_terminal(stdin_is_terminal: bool) -> Result<()> {
    if stdin_is_terminal {
        return Ok(());
    }
    Err(IMessageError::Auth(
        "approval files require an interactive terminal; automation cannot mint them. Run `imsg approve relogin` on a terminal"
            .into(),
    ))
}

fn mint_setup_relogin_approval(dir: &Path, stdin_is_terminal: bool) -> Result<()> {
    require_approval_terminal(stdin_is_terminal)?;
    write_operator_approval(dir, ApprovalAction::Relogin, &hardware_serial(dir))
}

fn guard_register_attempt(dir: &Path, operator_force: bool) -> Result<()> {
    refuse_retired_override_env()?;
    let serial = hardware_serial(dir);
    if operator_force {
        consume_operator_approval(dir, ApprovalAction::RegisterForce, &serial).map_err(|_| {
            IMessageError::Ids(
                "register --force requires a single-use approval file; run `imsg approve register-force` on an interactive terminal"
                    .into(),
            )
        })?;
    }
    let ledger = load_guard_ledger(dir)?;
    let now = now_unix_secs();
    ledger.check_register_cooldown(now)?;
    if ledger.check_register_slot_cap(&serial, false).is_err() {
        consume_operator_approval(dir, ApprovalAction::RegisterSlotOverride, &serial).map_err(
            |_| {
                IMessageError::Ids(format!(
                    "registration attempt cap reached for serial {serial}; refusing to protect Apple's ~10 registrations per serial \
                     (run `imsg approve register-slot-override` on an interactive terminal)"
                ))
            },
        )?;
    }
    Ok(())
}

fn record_register_attempt(dir: &Path) -> Result<()> {
    let mut ledger = load_guard_ledger(dir)?;
    ledger.record_register_attempt(&hardware_serial(dir), now_unix_secs());
    ledger.save(dir)
}

fn record_register_failure(dir: &Path) -> Result<()> {
    let mut ledger = load_guard_ledger(dir)?;
    ledger.record_register_failure(now_unix_secs());
    ledger.save(dir)
}

fn record_register_success(dir: &Path) -> Result<()> {
    let mut ledger = load_guard_ledger(dir)?;
    ledger.record_register_success();
    ledger.save(dir)
}

fn cmd_approve(dir: &Path, action_name: &str) -> Result<()> {
    use std::io::IsTerminal;
    cmd_approve_with_terminal(dir, action_name, || std::io::stdin().is_terminal())
}

fn cmd_approve_with_terminal(
    dir: &Path,
    action_name: &str,
    is_terminal: impl Fn() -> bool,
) -> Result<()> {
    require_approval_terminal(is_terminal())?;
    let action = ApprovalAction::parse(action_name)?;
    write_operator_approval(dir, action, &hardware_serial(dir))?;
    println!(
        "wrote single-use {} approval (expires in 10 minutes)",
        action.as_str()
    );
    Ok(())
}

fn command_needs_state_lock(cmd: &str) -> bool {
    !matches!(cmd, "doctor" | "status" | "chats" | "history")
}

fn build_baa_signer(
    baa_url: Option<&str>,
    baa_token: Option<&str>,
    baa_cmd: Option<&str>,
) -> Result<Option<Box<dyn BaaSigner>>> {
    match (baa_url, baa_cmd) {
        (Some(_), Some(_)) => Err(IMessageError::Auth(
            "pass either --baa-url or --baa-cmd, not both".into(),
        )),
        (Some(url), None) => Ok(Some(Box::new(RemoteBaaSigner::http(
            url,
            baa_token.map(str::to_string),
        )?))),
        (None, Some(cmd)) => Ok(Some(Box::new(RemoteBaaSigner::from_command_line(cmd)?))),
        (None, None) => Ok(None),
    }
}

fn preflight_baa_signer(signer: &dyn BaaSigner) -> Result<(usize, usize, usize)> {
    let chain = signer.baa_cert_chain()?;
    let sig = signer.sign_ecdsa_sha256(b"imsg-baa-preflight")?;
    Ok((
        chain.leaf_der.len(),
        chain.intermediate_der.len(),
        sig.len(),
    ))
}

fn find_self_target<'a>(
    targets: &'a [imsg::messages::DeviceTarget],
    push_token: &[u8],
) -> Option<&'a imsg::messages::DeviceTarget> {
    targets.iter().find(|t| t.push_token == push_token)
}

fn verify_self_published(
    dir: &Path,
    handle: &str,
    expected_token: &[u8],
) -> Result<(usize, bool, bool)> {
    let mut bundle = open_courier_bundle(dir, handle)?;
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let targets = bundle
        .messenger
        .query_devices(&[handle.to_string()], &signer)?;
    let Some(self_target) = find_self_target(&targets, expected_token) else {
        return Err(IMessageError::Ids(format!(
            "routing verification failed: Apple returned {} device(s) for {handle}, \
             none matching this client's push token ({}..). \
             This happens when id-register lacks valid Secure Enclave BAA attestation.",
            targets.len(),
            hex::encode(&expected_token[..expected_token.len().min(6)])
        )));
    };
    Ok((
        targets.len(),
        self_target.ngm.is_some(),
        self_target.tetra.is_some(),
    ))
}

fn cmd_verify(
    dir: &Path,
    baa_url: Option<&str>,
    baa_token: Option<&str>,
    baa_cmd: Option<&str>,
    check_baa_only: bool,
    loopback: bool,
) -> Result<()> {
    println!("imsg verify — independent live verification");

    // 1. Verify BAA signer (for registration and ~90-day renewal) without spending a slot
    if let Some(signer) = build_baa_signer(baa_url, baa_token, baa_cmd)? {
        let (leaf_b, interm_b, sig_b) = preflight_baa_signer(signer.as_ref())?;
        println!(
            "[OK] BAA signer ready for registration/renewal (leaf={leaf_b}B, intermediate={interm_b}B, sig={sig_b}B)"
        );
    } else if check_baa_only {
        return Err(IMessageError::Auth(
            "no BAA signer configured (pass --baa-cmd or --baa-url, or save one via imsg setup)"
                .into(),
        ));
    } else {
        println!("[INFO] No BAA signer configured (needed only for initial register and ~90-day renewal)");
    }

    if check_baa_only {
        return Ok(());
    }

    // 2. Verify local registration artifacts & expiry window
    let handle = resolve_handle(dir)?;
    let push = PushIdentity::load_json(&dir.join("push_identity.json"))?.ok_or_else(|| {
        IMessageError::Apns("missing push_identity.json (run: imsg enroll-push)".into())
    })?;
    let ids_cert = std::fs::read(dir.join("ids_cert.der"))
        .map_err(|_| IMessageError::Ids("missing ids_cert.der (run: imsg register)".into()))?;
    let (_, na) = cert_validity_unix(&ids_cert)?;
    let (valid, msg) = format_validity(na);
    if !valid {
        return Err(IMessageError::Ids(format!(
            "ids_cert.der is expired ({msg}); re-run: imsg register --force"
        )));
    }
    println!("[OK] Local IDS cert for {handle} ({msg})");

    // 3. Live APNs courier connect + live IDS id-query proving THIS push token is published
    let (total_devices, has_ngm, has_tetra) = verify_self_published(dir, &handle, &push.token)?;
    println!(
        "[OK] Live IDS reachability verified: Apple published this device among {total_devices} device(s) (token={}.., ngm={has_ngm}, tetra={has_tetra})",
        hex::encode(&push.token[..push.token.len().min(6)])
    );

    // 4. Optional live loopback send + delivery confirmation check
    if loopback {
        let mut store = LocalStore::open(dir)?;
        let mut bundle = open_courier_bundle(dir, &handle)?;
        let _ = store.restore_messenger(&mut bundle.messenger);
        let signer = IdSigningKey::Rsa {
            key: &bundle.ids_key,
            cert_der: &bundle.ids_cert,
        };
        let probe_text = format!("imsg verify loopback {}", now_unix_secs());
        let msg =
            imsg::messages::IMMessage::new_text(&probe_text, vec![handle.clone()], handle.clone());
        let targets = bundle
            .messenger
            .query_devices(std::slice::from_ref(&handle), &signer)?;
        let guid = bundle.messenger.send_message_to_devices(&msg, &targets)?;
        println!("[INFO] Sent PQ3 loopback probe guid={guid}; waiting up to 10s for Apple confirm/delivery...");
        let known = HashMap::new();
        let events = bundle.messenger.poll_messages_with_signer(
            Duration::from_secs(10),
            &known,
            Some(&signer),
        )?;
        let mut confirmed = false;
        let mut received_back = false;
        for ev in &events {
            print_received_event(ev);
            match ev {
                ReceivedEvent::SendConfirm { status: 0, .. } => confirmed = true,
                ReceivedEvent::Message { msg: m, .. } if m.text == probe_text => {
                    received_back = true
                }
                _ => {}
            }
        }
        store.snapshot_messenger(&bundle.messenger)?;
        store.save()?;
        if !confirmed && !received_back {
            return Err(IMessageError::Ids(
                "loopback probe did not receive SendConfirm status=0 or incoming message within 10s"
                    .into(),
            ));
        }
        println!(
            "[OK] Loopback delivery verified (send_confirm={confirmed}, incoming_received={received_back})"
        );
    }

    Ok(())
}

fn cert_in_renewal_window(dir: &Path) -> bool {
    let Ok(existing) = std::fs::read(dir.join("ids_cert.der")) else {
        return false;
    };
    let Ok((_nb, na)) = cert_validity_unix(&existing) else {
        return false;
    };
    na <= now_unix_secs().saturating_add(7 * 86_400)
}

#[cfg(test)]
fn cmd_renew_registration(
    dir: &Path,
    handle: &str,
    baa_url: Option<&str>,
    baa_token: Option<&str>,
    baa_cmd: Option<&str>,
    refresh_required: bool,
) -> Result<()> {
    let result =
        renew_registration_inner(dir, handle, baa_url, baa_token, baa_cmd, refresh_required);
    if let Err(err) = result {
        // A failed ledger save fails the renewal. Auto-renew never escalates.
        record_register_failure(dir)?;
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
fn renew_registration_inner(
    dir: &Path,
    handle: &str,
    baa_url: Option<&str>,
    baa_token: Option<&str>,
    baa_cmd: Option<&str>,
    refresh_required: bool,
) -> Result<()> {
    if !dir.join("ids_cert.der").exists() {
        record_renew_refusal(dir)?;
        return Err(IMessageError::Ids(
            "auto-renew refused: no existing ids_cert.der; renewal cannot perform a fresh registration"
                .into(),
        ));
    }
    if !refresh_required && !cert_in_renewal_window(dir) {
        record_renew_refusal(dir)?;
        return Err(IMessageError::Ids(
            "auto-renew refused: ids_cert.der is outside the 7-day renewal window and the server did not request a refresh"
                .into(),
        ));
    }
    perform_ids_register(
        dir,
        handle,
        baa_url,
        baa_token,
        baa_cmd,
        RegisterFlags {
            force: false,
            skip_verify: false,
            operator_force: false,
            renewal: true,
            external_ledger: false,
        },
    )
}

struct RegisterFlags {
    force: bool,
    skip_verify: bool,
    operator_force: bool,
    renewal: bool,
    /// When true, the listen auto-renew entry point already reserved the
    /// ledger slot and will record success or failure itself.
    external_ledger: bool,
}

/// Registration seam used by `listen --auto-renew`.
///
/// Production calls the real non-force renewal. Tests substitute a stub.
/// The trait has no force-registration method, so auto-renew cannot escalate.
trait Registrar {
    fn renew(&mut self, req: &RenewRequest<'_>) -> Result<RenewalSignal>;
}

struct RenewRequest<'a> {
    dir: &'a Path,
    handle: &'a str,
    baa_url: Option<&'a str>,
    baa_token: Option<&'a str>,
    baa_cmd: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RenewalSignal {
    Done,
    RefreshRequired,
}

struct ProductionRegistrar;

impl Registrar for ProductionRegistrar {
    fn renew(&mut self, req: &RenewRequest<'_>) -> Result<RenewalSignal> {
        perform_ids_register(
            req.dir,
            req.handle,
            req.baa_url,
            req.baa_token,
            req.baa_cmd,
            RegisterFlags {
                force: false,
                skip_verify: false,
                operator_force: false,
                renewal: true,
                external_ledger: true,
            },
        )?;
        Ok(RenewalSignal::Done)
    }
}

struct AutoRenewStep {
    stopped: bool,
    renewed: bool,
    alert: Option<String>,
}

/// Auto-renew entry point used by `listen --auto-renew`.
///
/// Renewal runs only when the existing cert is inside the 7-day window or the
/// server requested a refresh. The ledger slot is reserved before the
/// registrar is called. Failure raises `renewal_due` and stops; this path
/// never calls `cmd_register` with force.
fn run_listen_auto_renew(
    dir: &Path,
    handle: &str,
    opts: &ListenOptions,
    store: &LocalStore,
    registrar: &mut dyn Registrar,
    refresh_required: bool,
    stopped: &mut bool,
) -> Result<AutoRenewStep> {
    if !opts.auto_renew || *stopped {
        return Ok(AutoRenewStep {
            stopped: *stopped,
            renewed: false,
            alert: None,
        });
    }
    let now_s = now_unix_secs();
    let scheduled_due = store
        .registration_schedule()
        .map(|(_reg, renew)| now_s >= renew)
        .unwrap_or(false);
    if !refresh_required && !scheduled_due {
        return Ok(AutoRenewStep {
            stopped: false,
            renewed: false,
            alert: None,
        });
    }

    let refuse = |dir: &Path, stopped: &mut bool, message: &str| -> Result<AutoRenewStep> {
        record_renew_refusal(dir)?;
        record_register_failure(dir)?;
        *stopped = true;
        Ok(AutoRenewStep {
            stopped: true,
            renewed: false,
            alert: Some(format!(
                "[ids] renewal_due: auto-renew stopped without escalating to --force: {message}"
            )),
        })
    };

    if !dir.join("ids_cert.der").exists() {
        return refuse(
            dir,
            stopped,
            "auto-renew refused: no existing ids_cert.der; renewal cannot perform a fresh registration",
        );
    }
    if !refresh_required && !cert_in_renewal_window(dir) {
        return refuse(
            dir,
            stopped,
            "auto-renew refused: ids_cert.der is outside the 7-day renewal window and the server did not request a refresh",
        );
    }

    if let Err(err) = guard_renew_attempt(dir) {
        record_renew_refusal(dir)?;
        record_register_failure(dir)?;
        *stopped = true;
        return Ok(AutoRenewStep {
            stopped: true,
            renewed: false,
            alert: Some(format!(
                "[ids] renewal_due: auto-renew stopped without escalating to --force: {err}"
            )),
        });
    }
    record_renew_attempt(dir)?;

    let req = RenewRequest {
        dir,
        handle,
        baa_url: opts.baa_url.as_deref(),
        baa_token: opts.baa_token.as_deref(),
        baa_cmd: opts.baa_cmd.as_deref(),
    };
    let mut signal = match registrar.renew(&req) {
        Ok(signal) => signal,
        Err(err) => {
            record_register_failure(dir)?;
            *stopped = true;
            return Ok(AutoRenewStep {
                stopped: true,
                renewed: false,
                alert: Some(format!(
                    "[ids] renewal_due: auto-renew stopped without escalating to --force: {err}"
                )),
            });
        }
    };
    if signal == RenewalSignal::RefreshRequired {
        signal = match registrar.renew(&req) {
            Ok(signal) => signal,
            Err(err) => {
                record_register_failure(dir)?;
                *stopped = true;
                return Ok(AutoRenewStep {
                    stopped: true,
                    renewed: false,
                    alert: Some(format!(
                        "[ids] renewal_due: auto-renew stopped without escalating to --force: {err}"
                    )),
                });
            }
        };
        if signal == RenewalSignal::RefreshRequired {
            record_register_failure(dir)?;
            *stopped = true;
            return Ok(AutoRenewStep {
                stopped: true,
                renewed: false,
                alert: Some(
                    "[ids] renewal_due: auto-renew stopped without escalating to --force: registrar still requires refresh"
                        .into(),
                ),
            });
        }
    }
    record_register_success(dir)?;
    Ok(AutoRenewStep {
        stopped: false,
        renewed: true,
        alert: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn cmd_register(
    dir: &Path,
    handle: &str,
    baa_url: Option<&str>,
    baa_token: Option<&str>,
    baa_cmd: Option<&str>,
    force: bool,
    skip_verify: bool,
    operator_force: bool,
) -> Result<()> {
    perform_ids_register(
        dir,
        handle,
        baa_url,
        baa_token,
        baa_cmd,
        RegisterFlags {
            force,
            skip_verify,
            operator_force,
            renewal: false,
            external_ledger: false,
        },
    )
}

fn perform_ids_register(
    dir: &Path,
    handle: &str,
    baa_url: Option<&str>,
    baa_token: Option<&str>,
    baa_cmd: Option<&str>,
    flags: RegisterFlags,
) -> Result<()> {
    let RegisterFlags {
        force,
        skip_verify,
        operator_force,
        renewal,
        external_ledger,
    } = flags;
    let ids_cert_path = dir.join("ids_cert.der");
    let ngm_path = dir.join("ngm_identity.json");
    if ids_cert_path.exists() && ngm_path.exists() && !force && !renewal {
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Ok(existing) = std::fs::read(&ids_cert_path) {
            if let Ok((_nb, na)) = cert_validity_unix(&existing) {
                if na > now_s + 3600 {
                    return Err(IMessageError::Ids(format!(
                        "valid ids_cert.der (expires unix {na}) and ngm_identity.json already exist; \
                         refusing redundant id-register to protect Apple's ~10/serial cap (pass --force to override)"
                    )));
                }
            }
        }
    }
    if renewal {
        // Reserve the per-serial slot before any signer call. Renewal never
        // consumes a force or slot-cap approval and never escalates to --force.
        if !external_ledger {
            if let Err(err) = guard_renew_attempt(dir) {
                record_renew_refusal(dir)?;
                return Err(err);
            }
            record_renew_attempt(dir)?;
        }
    } else {
        guard_register_attempt(dir, operator_force)?;
    }

    let client = load_client(dir)?;
    let dsid = client
        .login_session()
        .map(|l| l.dsid.clone())
        .ok_or_else(|| IMessageError::Auth("missing login session (run: imsg login)".into()))?;
    let user_id = format!("D:{dsid}");

    let auth = IdsAuthMaterial::load_json(&dir.join("ids_auth.json"))?
        .ok_or_else(|| IMessageError::Auth("missing ids_auth.json (run: imsg auth-cert)".into()))?;
    let push = PushIdentity::load_json(&dir.join("push_identity.json"))?.ok_or_else(|| {
        IMessageError::Apns("missing push_identity.json (run: imsg import-push)".into())
    })?;
    if push.token.is_empty() {
        return Err(IMessageError::Apns(
            "push_identity.json has an empty push token (re-run imsg import-push --connect)".into(),
        ));
    }

    let msg_ec_path = dir.join("msg_ec.der");
    let msg_rsa_path = dir.join("msg_rsa.der");
    let msg_id = if msg_ec_path.exists() && msg_rsa_path.exists() {
        IdsMessageIdentity::from_der(
            &std::fs::read(&msg_ec_path)?,
            &std::fs::read(&msg_rsa_path)?,
        )?
    } else {
        let fresh = IdsMessageIdentity::generate()?;
        save_bytes_0600(&msg_ec_path, fresh.signing_pkcs8())?;
        save_bytes_0600(&msg_rsa_path, &fresh.encryption_pkcs1())?;
        fresh
    };

    let ngm = match NgmIdentity::load_json(&ngm_path)? {
        Some(existing) => existing,
        None => {
            let fresh = NgmIdentity::generate()?;
            fresh.save_json(&ngm_path)?;
            fresh
        }
    };
    // Ensure prekey_blob + tetra_sig are generated and persisted atomically
    // so restarts keep the exact registered prekey hash.
    let prekey_data = ngm.build_prekey_data()?;
    let kt_loggable = ngm.kt_loggable_data()?;
    ngm.save_json(&ngm_path)?;

    let baa_signer = build_baa_signer(baa_url, baa_token, baa_cmd)?;
    if let Some(ref signer) = baa_signer {
        let (leaf_b, interm_b, sig_b) = preflight_baa_signer(signer.as_ref())?;
        println!(
            "BAA signer preflight OK (leaf={leaf_b}B, intermediate={interm_b}B, sig={sig_b}B)"
        );
    }

    let mut nac = PureRustNacProvider::new();
    let vd_b64 = nac.generate_validation_data()?;
    let vd =
        base64::engine::Engine::decode(&base64::engine::general_purpose::STANDARD, vd_b64.trim())
            .map_err(|e| IMessageError::Crypto(format!("decode NAC vd: {e}")))?;

    let mut req = build_register_request(
        &user_id,
        &[handle.to_string()],
        &vd,
        &msg_id.encode_public(),
        &prekey_data,
        &kt_loggable,
        None,
        None,
        None,
    )?;
    let reg_rsa = RsaPrivateKey::from_pkcs1_der(auth.reg_key.pkcs1_der())?;
    let push_sig = push.push_signature_material(&req.body_bytes);
    let auth_sig = AuthSignatureMaterial::from_rsa_key(
        &reg_rsa,
        &auth.auth_cert_der,
        &req.body_bytes,
        &push.token,
    );
    req = req.with_signatures(Some(&push_sig), Some(&auth_sig));
    if baa_signer.is_some() {
        req.headers.push(("absinthe-baa".into(), "true".into()));
    }

    let ids_client = IdsClient::new();
    if !renewal {
        record_register_attempt(dir)?;
    }
    let resp = match ids_client.register_with_baa(&req, &push.token, baa_signer.as_deref(), true) {
        Ok(resp) => resp,
        Err(e) => {
            if !renewal {
                record_register_failure(dir)?;
            }
            return Err(e);
        }
    };
    let dict = match resp.as_dictionary() {
        Some(dict) => dict,
        None => {
            if !renewal {
                record_register_failure(dir)?;
            }
            return Err(IMessageError::Ids(
                "id-register response is not a dict".into(),
            ));
        }
    };
    let top_status = dict
        .get("status")
        .and_then(|v| v.as_signed_integer())
        .unwrap_or(-1);
    if top_status != 0 {
        if !renewal {
            record_register_failure(dir)?;
        }
        return Err(IMessageError::Ids(format!(
            "id-register top status {top_status}"
        )));
    }
    let svc = dict
        .get("services")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.as_dictionary())
        .ok_or_else(|| IMessageError::Ids("id-register missing services[0]".into()))?;
    let svc_status = svc
        .get("status")
        .and_then(|v| v.as_signed_integer())
        .unwrap_or(-1);
    if svc_status != 0 {
        if !renewal {
            record_register_failure(dir)?;
        }
        return Err(IMessageError::Ids(format!(
            "id-register service status {svc_status}"
        )));
    }
    let user = svc
        .get("users")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.as_dictionary())
        .ok_or_else(|| IMessageError::Ids("id-register missing users[0]".into()))?;
    let user_status = user
        .get("status")
        .and_then(|v| v.as_signed_integer())
        .unwrap_or(-1);
    if user_status != 0 {
        if !renewal {
            record_register_failure(dir)?;
        }
        return Err(IMessageError::Ids(format!(
            "id-register user status {user_status}"
        )));
    }
    let cert_der = user
        .get("cert")
        .and_then(|v| v.as_data())
        .ok_or_else(|| IMessageError::Ids("id-register missing issued cert".into()))?;

    save_bytes_0600(&ids_cert_path, cert_der)?;
    save_bytes_0600(&dir.join("ids_key.der"), auth.reg_key.pkcs1_der())?;
    if !external_ledger {
        record_register_success(dir)?;
    }

    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let validity = cert_validity_unix(cert_der).ok();
    let renew_at_s = validity
        .map(|(_nb, na)| na.saturating_sub(7 * 86_400).max(now_s + 3600))
        .unwrap_or(now_s + 30 * 86_400);
    if let Ok(mut store) = LocalStore::open(dir) {
        store.set_registration_schedule(now_s, renew_at_s);
        let _ = store.save();
    }

    println!(
        "id-register status=0 for {} -> {} (cert={}B, baa={}, ngm_dev={}.., validity={:?})",
        handle,
        ids_cert_path.display(),
        cert_der.len(),
        baa_signer.is_some(),
        hex::encode(&ngm.device_public_compact()[..4]),
        validity
    );

    if !skip_verify {
        println!("Verifying live IDS reachability (confirming Apple published this push token)...");
        match verify_self_published(dir, handle, &push.token) {
            Ok((total, has_ngm, has_tetra)) => {
                println!(
                    "[verify] OK: Apple published this device among {total} device(s) (ngm={has_ngm}, tetra={has_tetra})"
                );
            }
            Err(IMessageError::Ids(msg)) if msg.starts_with("routing verification failed:") => {
                let _ = std::fs::remove_file(&ids_cert_path);
                return Err(IMessageError::Ids(format!(
                    "{msg} (removed unroutable {} so `imsg doctor` does not report a false ready state; pass --skip-verify only for debugging)",
                    ids_cert_path.display()
                )));
            }
            Err(e) => {
                return Err(IMessageError::Ids(format!(
                    "post-register verification failed ({e}); kept {} — run `imsg verify` to retry without re-registering",
                    ids_cert_path.display()
                )));
            }
        }
    }
    Ok(())
}

fn cmd_zones(dir: &Path) -> Result<()> {
    let (headers, adi_identifier) = device_identity(dir)?;
    let mut ani = anisette(dir, &adi_identifier)?;
    let mut client = load_client(dir)?;
    let mme_token = if let Some(ck_sess) = client.cloudkit_session() {
        ck_sess.mme_auth_token.clone()
    } else {
        let email = resolve_email(dir)?;
        let tok = client
            .mme_login(&email, &headers.unique_device_id, &mut *ani)?
            .mme_auth_token
            .clone();
        client.save_state(&client_state_path(dir))?;
        tok
    };
    if let Ok(bundle) = client.fetch_account_settings(&mut *ani) {
        println!(
            "account:  escrow={:?} iCDPEnabled={:?} pcsDeleted={:?}",
            bundle.escrow_proxy_url, bundle.policy.i_cdp_enabled, bundle.policy.pcs_deleted
        );
    }
    for (label, mut ck) in [
        ("messages", client.cloudkit_messages_client()?),
        ("photos", client.cloudkit_photos_client()?),
    ] {
        let ani_data = ani.get_data()?;
        ck.ck_app_init(&mme_token, &ani_data)?;
        let zones = ck.list_zones(&mut *ani)?;
        let zch = ck.retrieve_zone_changes(&mut *ani, None, Some(50));
        let changed = zch.map(|r| r.changed_zones.len()).unwrap_or(0);
        println!(
            "{label:8}: {} zone(s) ({} changed): {:?}",
            zones.len(),
            changed,
            zones
        );
    }
    Ok(())
}

fn cmd_handles(dir: &Path) -> Result<()> {
    let mut store = LocalStore::open(dir)?;
    let mut client = load_client(dir)?;
    if client.cloudkit_session().is_none() {
        let email = resolve_email(dir)?;
        let (headers, adi_identifier) = device_identity(dir)?;
        let mut ani = anisette(dir, &adi_identifier)?;
        client.mme_login(&email, &headers.unique_device_id, &mut *ani)?;
        client.save_state(&client_state_path(dir))?;
    }
    if let Ok(bag) = client.ensure_ids_bag() {
        store.set_ids_bag(bag.clone());
        let _ = store.save();
    }
    let auth = IdsAuthMaterial::load_json(&dir.join("ids_auth.json"))?;
    let push = PushIdentity::load_json(&dir.join("push_identity.json"))?;
    let handles = match (auth, push) {
        (Some(auth), Some(mut push)) => {
            if push.token.is_empty() {
                push.refresh_token()?;
                push.save_json(&dir.join("push_identity.json"))?;
            }
            client.get_handles_signed(&auth, &push)?
        }
        (None, _) => {
            return Err(IMessageError::Ids(
                "signed id-get-handles requires an IDS auth cert (run: imsg auth-cert) and a push identity (imsg import-push <cert> <key> --connect)".into(),
            ));
        }
        (Some(_), None) => {
            return Err(IMessageError::Ids(
                "signed id-get-handles requires a push identity (run: imsg import-push <cert> <key> --connect)".into(),
            ));
        }
    };
    println!("confirmed: {:?}", handles.confirmed);
    println!("candidate: {:?}", handles.candidate);
    Ok(())
}

fn open_private_append(path: &str) -> Result<std::fs::File> {
    let p = Path::new(path);
    if let Ok(meta) = std::fs::symlink_metadata(p) {
        if meta.file_type().is_symlink() {
            return Err(IMessageError::Storage(format!(
                "refusing to append to symlink {}",
                p.display()
            )));
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
        opts.custom_flags(unix_nofollow_flag());
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = file
            .metadata()
            .map_err(|e| IMessageError::Storage(format!("stat {}: {e}", p.display())))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(IMessageError::Storage(format!(
                "refusing to append to {}: existing file mode {:04o} is group/other-accessible; chmod 0600 first",
                p.display(),
                mode & 0o777
            )));
        }
    }
    Ok(file)
}

fn cmd_read(dir: &Path, out_path: &str) -> Result<()> {
    let mut store = LocalStore::open(dir)?;
    let mut r = open_reader(dir)?;
    let mut token: Option<Vec<u8>> = store
        .sync_token(MSG_ZONE)
        .or_else(|| std::fs::read(dir.join("sync_token")).ok());
    let mut out = open_private_append(out_path)?;
    use std::io::Write as _;
    let mut total = 0usize;
    loop {
        let (msgs, next, more_coming) = r.sync_page(token.as_deref())?;
        for m in &msgs {
            println!("{}", m.readable());
            writeln!(out, "{}", m.jsonl())?;
            store.upsert_message(m.to_stored());
            total += 1;
        }
        let unchanged = next.as_deref() == token.as_deref();
        if let Some(t) = next.filter(|t| !t.is_empty()) {
            store.set_sync_token(MSG_ZONE, &t);
            save_bytes_0600(&dir.join("sync_token"), &t)?;
            token = Some(t);
        } else {
            break;
        }
        if !more_coming || unchanged {
            break;
        }
    }
    store.save()?;
    println!("done: {} message(s) -> {}", total, out_path);
    Ok(())
}

fn cmd_poll(dir: &Path, interval: u64, out_path: &str) -> Result<()> {
    let mut store = LocalStore::open(dir)?;
    let mut r = open_reader(dir)?;
    let mut token: Option<Vec<u8>> = store
        .sync_token(MSG_ZONE)
        .or_else(|| std::fs::read(dir.join("sync_token")).ok());
    loop {
        let (_msgs, next, more_coming) = r.sync_page(token.as_deref())?;
        let unchanged = next.as_deref() == token.as_deref();
        if let Some(t) = next.filter(|t| !t.is_empty()) {
            store.set_sync_token(MSG_ZONE, &t);
            save_bytes_0600(&dir.join("sync_token"), &t)?;
            token = Some(t);
        } else {
            break;
        }
        if !more_coming || unchanged {
            break;
        }
    }
    store.save()?;
    eprintln!(
        "imsg poll: caught up; following new messages every {}s (Ctrl-C to stop)",
        interval
    );
    let mut out = open_private_append(out_path)?;
    use std::io::Write as _;
    loop {
        match r.sync_page(token.as_deref()) {
            Ok((msgs, next, _more_coming)) => {
                let mut changed = false;
                for m in &msgs {
                    println!("{}", m.readable());
                    let _ = writeln!(out, "{}", m.jsonl());
                    store.upsert_message(m.to_stored());
                    changed = true;
                }
                if let Some(t) = next {
                    if !t.is_empty() && Some(t.as_slice()) != token.as_deref() {
                        store.set_sync_token(MSG_ZONE, &t);
                        save_bytes_0600(&dir.join("sync_token"), &t)?;
                        token = Some(t);
                        changed = true;
                    }
                }
                if changed {
                    let _ = store.save();
                }
            }
            Err(e) => eprintln!("poll sync error (will retry): {}", e),
        }
        std::thread::sleep(Duration::from_secs(interval));
    }
}

struct CourierBundle {
    lifecycle: CourierLifecycle,
    messenger: Messenger,
    ids_cert: Vec<u8>,
    ids_key: RsaPrivateKey,
}

fn open_courier_bundle(dir: &Path, handle: &str) -> Result<CourierBundle> {
    let (push_cert, push_key, push_token, push_from_json) = if let Some(push) =
        PushIdentity::load_json(&dir.join("push_identity.json"))?
    {
        let tok = if push.token.is_empty() {
            None
        } else {
            Some(push.token)
        };
        (push.cert_der, push.key, tok, true)
    } else {
        let push_cert = std::fs::read(dir.join("push_cert.der")).map_err(|_| {
            IMessageError::Apns(format!(
                "missing {} or push_cert.der (run: imsg import-push <cert> <key> --connect)",
                dir.join("push_identity.json").display()
            ))
        })?;
        let push_key = RsaPrivateKey::from_pkcs1_der(&std::fs::read(dir.join("push_key.der"))?)?;
        let push_token = std::fs::read(dir.join("push_token.bin")).ok();
        (push_cert, push_key, push_token, false)
    };
    let ids_cert = std::fs::read(dir.join("ids_cert.der"))?;
    let ids_key = RsaPrivateKey::from_pkcs1_der(&std::fs::read(dir.join("ids_key.der"))?)?;
    let msg_id = IdsMessageIdentity::from_der(
        &std::fs::read(dir.join("msg_ec.der"))?,
        &std::fs::read(dir.join("msg_rsa.der"))?,
    )?;
    let mut lifecycle = CourierLifecycle::new(push_cert.clone(), push_key.clone(), push_token);
    lifecycle.set_topics(&[
        "com.apple.private.alloy.sms".into(),
        TOPIC_MADRID.into(),
        TOPIC_PRIVATE_IDS.into(),
    ]);
    let courier = lifecycle.connect()?;
    if let Some(tok) = lifecycle.token() {
        if push_from_json {
            let updated = PushIdentity {
                key: push_key,
                cert_der: push_cert,
                token: tok.to_vec(),
            };
            let _ = updated.save_json(&dir.join("push_identity.json"));
        } else {
            save_bytes_0600(&dir.join("push_token.bin"), tok)?;
        }
    }
    let mut messenger = Messenger::new(courier, msg_id, handle.to_string())?;
    if let Some(ngm) = NgmIdentity::load_json(&dir.join("ngm_identity.json"))? {
        messenger.set_ngm(ngm);
    }
    Ok(CourierBundle {
        lifecycle,
        messenger,
        ids_cert,
        ids_key,
    })
}

#[derive(Default)]
struct SendOptions {
    wait_secs: u64,
    group_id: Option<String>,
    group_name: Option<String>,
    subject: Option<String>,
    reply_to: Option<String>,
    reply_part: Option<u64>,
    effect: Option<String>,
    url_preview: Option<String>,
    url_title: Option<String>,
    retry_5032: bool,
    bold: bool,
    italic: bool,
    underline: bool,
    strikethrough: bool,
    text_effect: Option<String>,
}

fn parse_effect_id(name: &str) -> String {
    use imsg::message_ops::MessageEffect;
    match name.to_ascii_lowercase().as_str() {
        "slam" => MessageEffect::Slam.as_id().to_string(),
        "loud" => MessageEffect::Loud.as_id().to_string(),
        "gentle" => MessageEffect::Gentle.as_id().to_string(),
        "invisible" | "invisible-ink" | "invisibleink" => {
            MessageEffect::InvisibleInk.as_id().to_string()
        }
        "echo" => MessageEffect::Echo.as_id().to_string(),
        "spotlight" => MessageEffect::Spotlight.as_id().to_string(),
        "balloons" => MessageEffect::Balloons.as_id().to_string(),
        "confetti" => MessageEffect::Confetti.as_id().to_string(),
        "love" => MessageEffect::Love.as_id().to_string(),
        "lasers" => MessageEffect::Lasers.as_id().to_string(),
        "fireworks" => MessageEffect::Fireworks.as_id().to_string(),
        "shooting-star" | "shootingstar" => MessageEffect::ShootingStar.as_id().to_string(),
        "celebration" => MessageEffect::Celebration.as_id().to_string(),
        "happy-birthday" | "happybirthday" => {
            "com.apple.messages.effect.CKHappyBirthdayEffect".to_string()
        }
        _ => name.to_string(),
    }
}

fn canonical_participants(recipients: &[String], self_handle: &str) -> Vec<String> {
    let mut parts: Vec<String> = recipients.to_vec();
    parts.sort();
    parts.dedup();
    parts.retain(|p| p != self_handle);
    parts.push(self_handle.to_string());
    parts
}

fn cmd_courier_send_rich(
    dir: &Path,
    recipients: &[String],
    text: &str,
    opts: &SendOptions,
) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };

    let participants = canonical_participants(recipients, &handle);
    let group_id = match &opts.group_id {
        Some(explicit) => {
            store.set_group_id(&participants, explicit);
            explicit.clone()
        }
        None => store.get_or_create_group_id(&participants),
    };

    let mut uris = recipients.to_vec();
    if !uris.contains(&handle) {
        uris.push(handle.clone());
    }

    if let Some(preview_url) = &opts.url_preview {
        let targets = bundle.messenger.query_devices(&uris, &signer)?;
        let payload = imsg::message_ops::UrlPreviewPayload {
            url: preview_url.clone(),
            original_url: Some(preview_url.clone()),
            title: opts.url_title.clone().or_else(|| {
                if text.is_empty() {
                    None
                } else {
                    Some(text.to_string())
                }
            }),
            summary: None,
            site_name: None,
            participants: participants.clone(),
            group_id: Some(group_id.clone()),
            group_name: opts.group_name.clone(),
        };
        bundle.messenger.send_url_preview(&payload, &targets)?;
        println!("sent url-preview url={preview_url} group_id={group_id}");
    } else {
        let has_rich = opts.bold
            || opts.italic
            || opts.underline
            || opts.strikethrough
            || opts.text_effect.is_some();
        let mut msg = if has_rich {
            let fx = match opts.text_effect.as_deref() {
                Some(name) => Some(imsg::message_ops::TextEffect::from_name(name).ok_or_else(
                    || IMessageError::Protocol(format!("unknown --text-effect '{name}'")),
                )?),
                None => None,
            };
            let run = imsg::message_ops::RichTextRun {
                text: text.to_string(),
                bold: opts.bold,
                italic: opts.italic,
                underline: opts.underline,
                strikethrough: opts.strikethrough,
                effect: fx,
                mention_uri: None,
            };
            imsg::messages::IMMessage::new_rich_text(
                vec![run],
                participants.clone(),
                handle.clone(),
            )
        } else {
            imsg::messages::IMMessage::new_text(text, participants.clone(), handle.clone())
        };
        msg.group_id = group_id.clone();
        msg.group_name = opts.group_name.clone();
        msg.subject = opts.subject.clone();
        msg.reply_to_guid = opts.reply_to.clone();
        msg.reply_to_part = opts.reply_part;
        msg.effect = opts.effect.as_deref().map(parse_effect_id);

        let guid = if opts.retry_5032 {
            bundle.messenger.send_with_5032_retry(
                &msg,
                recipients,
                &signer,
                Duration::from_secs(opts.wait_secs.max(5)),
            )?
        } else {
            let targets = bundle.messenger.query_devices(&uris, &signer)?;
            bundle.messenger.send_message_to_devices(&msg, &targets)?
        };
        println!("sent guid={guid} group_id={group_id}");
    }

    if opts.wait_secs > 0 && !opts.retry_5032 {
        let known = HashMap::new();
        let events = bundle.messenger.poll_messages_with_signer(
            Duration::from_secs(opts.wait_secs),
            &known,
            Some(&signer),
        )?;
        for ev in &events {
            store.apply_event(ev);
            print_received_event(ev);
        }
    }
    store.snapshot_messenger(&bundle.messenger)?;
    store.save()?;
    Ok(())
}

fn guess_file_types(path: &Path) -> (Option<&'static str>, Option<&'static str>) {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => (Some("public.png"), Some("image/png")),
        Some("jpg" | "jpeg") => (Some("public.jpeg"), Some("image/jpeg")),
        Some("heic" | "heif") => (Some("public.heic"), Some("image/heic")),
        Some("gif") => (Some("com.compuserve.gif"), Some("image/gif")),
        Some("pdf") => (Some("com.adobe.pdf"), Some("application/pdf")),
        Some("caf") => (Some("com.apple.coreaudio-format"), Some("audio/x-caf")),
        Some("txt") => (Some("public.plain-text"), Some("text/plain")),
        _ => (Some("public.data"), Some("application/octet-stream")),
    }
}

fn cmd_courier_send_file(
    dir: &Path,
    uri: &str,
    file_path: &str,
    caption: Option<&str>,
    group_id_opt: Option<&str>,
    wait_secs: u64,
    verify_download: bool,
) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let path = Path::new(file_path);
    let data = std::fs::read(path)
        .map_err(|e| IMessageError::Storage(format!("read {file_path}: {e}")))?;
    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("attachment.bin");
    let (uti, mime) = guess_file_types(path);

    let (headers, _) = device_identity(dir)?;
    let mmcs_cfg = imsg::mmcs_upload::MmcsConfig {
        mme_client_info: headers.server_friendly_description.clone(),
        user_agent: format!("IMTransferAgent/1000 {}", imsg::ids::device_ua()),
        mini_ua: imsg::ids::device_ua(),
        allow_insecure_http: false,
    };

    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let recipients: Vec<String> = uri
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_handle)
        .collect();
    let participants = canonical_participants(&recipients, &handle);
    let group_id = match group_id_opt {
        Some(explicit) => {
            store.set_group_id(&participants, explicit);
            explicit.to_string()
        }
        None => store.get_or_create_group_id(&participants),
    };
    let mut uris = recipients.clone();
    if !uris.contains(&handle) {
        uris.push(handle.clone());
    }
    let targets = bundle.messenger.query_devices(&uris, &signer)?;
    let (guid, att) = bundle.messenger.send_attachment_with_meta(
        &group_id, filename, &data, uti, mime, caption, &targets, &mmcs_cfg,
    )?;
    // Persist the advanced PQ3/Tetra ratchet send_index immediately so a
    // downstream --verify-download or --wait error cannot roll it back.
    let _ = store.snapshot_messenger(&bundle.messenger);
    let _ = store.save();
    println!(
        "sent attachment guid={guid} group_id={group_id} file={filename} ({} bytes) mmcs_url={} owner={}",
        data.len(),
        att.mmcs_url,
        att.mmcs_owner,
    );
    if verify_download {
        let downloaded = bundle.messenger.download_attachment(&att, &mmcs_cfg)?;
        use sha2::Digest as _;
        let orig_sha = hex::encode(sha2::Sha256::digest(&data));
        let dl_sha = hex::encode(sha2::Sha256::digest(&downloaded));
        if downloaded != data {
            return Err(IMessageError::Crypto(format!(
                "MMCS download round-trip mismatch: orig={}B ({orig_sha}) vs downloaded={}B ({dl_sha})",
                data.len(),
                downloaded.len()
            )));
        }
        println!(
            "[mmcs-verify] c=151 + MMCS download round-trip OK: {} bytes, sha256={dl_sha}",
            downloaded.len()
        );
    }
    if wait_secs > 0 {
        let known = HashMap::new();
        let events = bundle.messenger.poll_messages_with_signer(
            Duration::from_secs(wait_secs),
            &known,
            Some(&signer),
        )?;
        for ev in &events {
            store.apply_event(ev);
            print_received_event(ev);
        }
    }
    store.snapshot_messenger(&bundle.messenger)?;
    store.save()?;
    Ok(())
}

fn cmd_group_rename(
    dir: &Path,
    recipients: &[String],
    group_id: Option<&str>,
    new_name: &str,
    wait_secs: u64,
) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let participants = canonical_participants(recipients, &handle);
    let gid = match group_id {
        Some(explicit) => {
            store.set_group_id(&participants, explicit);
            explicit.to_string()
        }
        None => store.get_or_create_group_id(&participants),
    };
    let mut uris = recipients.to_vec();
    if !uris.contains(&handle) {
        uris.push(handle.clone());
    }
    let targets = bundle.messenger.query_devices(&uris, &signer)?;
    let payload = imsg::message_ops::RenamePayload {
        new_name: new_name.to_string(),
        old_name: None,
        participants,
        sender_guid: Some(gid.clone()),
    };
    bundle.messenger.rename_group(&payload, &targets)?;
    println!("renamed group_id={gid} name={new_name}");
    if wait_secs > 0 {
        let known = HashMap::new();
        for ev in bundle.messenger.poll_messages_with_signer(
            Duration::from_secs(wait_secs),
            &known,
            Some(&signer),
        )? {
            store.apply_event(&ev);
            print_received_event(&ev);
        }
    }
    store.snapshot_messenger(&bundle.messenger)?;
    store.save()?;
    Ok(())
}

fn cmd_group_participants(
    dir: &Path,
    old_recipients: &[String],
    new_recipients: &[String],
    group_id: Option<&str>,
    version: u64,
    group_name: Option<&str>,
    wait_secs: u64,
) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let source_participants = canonical_participants(old_recipients, &handle);
    let new_participants = canonical_participants(new_recipients, &handle);
    let gid = match group_id {
        Some(explicit) => {
            store.set_group_id(&new_participants, explicit);
            explicit.to_string()
        }
        None => store.get_or_create_group_id(&new_participants),
    };
    let mut all_uris = source_participants.clone();
    for u in &new_participants {
        if !all_uris.contains(u) {
            all_uris.push(u.clone());
        }
    }
    let targets = bundle.messenger.query_devices(&all_uris, &signer)?;
    let payload = imsg::message_ops::ParticipantChange {
        new_participants,
        source_participants,
        group_version: version,
        group_name: group_name.map(str::to_string),
        sender_guid: Some(gid.clone()),
    };
    bundle.messenger.change_group(&payload, &targets)?;
    println!("updated group participants group_id={gid} version={version}");
    if wait_secs > 0 {
        let known = HashMap::new();
        for ev in bundle.messenger.poll_messages_with_signer(
            Duration::from_secs(wait_secs),
            &known,
            Some(&signer),
        )? {
            store.apply_event(&ev);
            print_received_event(&ev);
        }
    }
    store.snapshot_messenger(&bundle.messenger)?;
    store.save()?;
    Ok(())
}

fn cmd_group_photo(
    dir: &Path,
    recipients: &[String],
    group_id: Option<&str>,
    version: u64,
    photo_path: Option<&str>,
    wait_secs: u64,
) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let participants = canonical_participants(recipients, &handle);
    let gid = match group_id {
        Some(explicit) => {
            store.set_group_id(&participants, explicit);
            explicit.to_string()
        }
        None => store.get_or_create_group_id(&participants),
    };
    let mut uris = recipients.to_vec();
    if !uris.contains(&handle) {
        uris.push(handle.clone());
    }
    let targets = bundle.messenger.query_devices(&uris, &signer)?;
    let photo = if let Some(path_str) = photo_path {
        let path = Path::new(path_str);
        let data = std::fs::read(path)
            .map_err(|e| IMessageError::Storage(format!("read {path_str}: {e}")))?;
        let filename = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("photo.png")
            .to_string();
        let (uti, mime) = guess_file_types(path);
        let (headers, _) = device_identity(dir)?;
        let mmcs_cfg = imsg::mmcs_upload::MmcsConfig {
            mme_client_info: headers.server_friendly_description,
            user_agent: format!("IMTransferAgent/1000 {}", imsg::ids::device_ua()),
            mini_ua: imsg::ids::device_ua(),
            allow_insecure_http: false,
        };
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        let prepared = imsg::mmcs_upload::prepare_attachment(&data, key);
        let agent = imsg::mmcs::mmcs_agent();
        let mut mid = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut mid);
        let msg_id = (i32::from_be_bytes(mid) & 0x7fff_ffff).max(1);
        let uploaded = imsg::mmcs_upload::upload_attachment(
            &mut bundle.messenger.courier,
            &agent,
            &mmcs_cfg,
            &prepared,
            msg_id,
        )?;
        let dims = imsg::mmcs_upload::parse_image_dimensions(&data);
        Some(imsg::message_ops::AttachmentXml {
            name: filename,
            mmcs_url: uploaded.url.clone(),
            mmcs_owner: uploaded.object.clone(),
            signature: uploaded.signature.clone(),
            decryption_key: key,
            file_size: uploaded.size as u64,
            uti_type: uti.map(str::to_owned),
            mime_type: mime.map(str::to_owned),
            width: dims.map(|(w, _)| w as u64),
            height: dims.map(|(_, h)| h as u64),
            is_inline: false,
            audio_transcription: None,
            iris: None,
            genmoji: None,
            sticker: None,
        })
    } else {
        None
    };
    let payload = imsg::message_ops::GroupPhotoPayload {
        participants,
        group_id: Some(gid.clone()),
        group_version: version,
        photo,
    };
    bundle.messenger.set_group_photo(&payload, &targets)?;
    println!("updated group photo group_id={gid} version={version}");
    if wait_secs > 0 {
        let known = HashMap::new();
        for ev in bundle.messenger.poll_messages_with_signer(
            Duration::from_secs(wait_secs),
            &known,
            Some(&signer),
        )? {
            store.apply_event(&ev);
            print_received_event(&ev);
        }
    }
    store.snapshot_messenger(&bundle.messenger)?;
    store.save()?;
    Ok(())
}

fn cmd_courier_receipt(
    dir: &Path,
    uri: &str,
    guid: &str,
    kind: &str,
    wait_secs: u64,
) -> Result<()> {
    let command: u8 = match kind.to_ascii_lowercase().as_str() {
        "delivered" => 101,
        "read" => 102,
        "played" => 103,
        "saved" => 104,
        _ => {
            return Err(IMessageError::Protocol(format!(
                "invalid receipt kind '{kind}' (expected delivered|read|played|saved)"
            )));
        }
    };
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let targets = bundle
        .messenger
        .query_devices(&[uri.to_string(), handle], &signer)?;
    bundle
        .messenger
        .send_receipt_with_self_sync(command, guid, &targets)?;
    println!("sent receipt kind={kind} (c={command}) guid={guid}");
    if wait_secs > 0 {
        let known = HashMap::new();
        for ev in bundle.messenger.poll_messages_with_signer(
            Duration::from_secs(wait_secs),
            &known,
            Some(&signer),
        )? {
            store.apply_event(&ev);
            print_received_event(&ev);
        }
    }
    store.snapshot_messenger(&bundle.messenger)?;
    store.save()?;
    Ok(())
}

fn cmd_courier_query(dir: &Path, uri: &str) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let targets = bundle
        .messenger
        .query_devices(&[uri.to_string()], &signer)?;
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    store.cache_peer_targets(&targets, now_s);
    store.save()?;
    for t in &targets {
        println!(
            "{} | token={} | ngm={} | tetra={} | emoji_tapback={} | typing={} | balloons={}",
            t.participant,
            hex::encode(&t.push_token),
            t.ngm.is_some(),
            t.tetra.is_some(),
            t.capabilities.supports_emoji_tapbacks,
            t.capabilities.supports_typing,
            t.capabilities.supports_balloons
        );
    }
    Ok(())
}

fn cmd_courier_edit(dir: &Path, uri: &str, guid: &str, text: &str) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let targets = bundle
        .messenger
        .query_devices(&[uri.to_string(), handle], &signer)?;
    bundle.messenger.send_edit_plain(guid, 0, text, &targets)?;
    store.snapshot_messenger(&bundle.messenger)?;
    store.save()?;
    println!("edited guid={guid}");
    Ok(())
}

fn cmd_courier_unsend(dir: &Path, uri: &str, guid: &str) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let targets = bundle
        .messenger
        .query_devices(&[uri.to_string(), handle], &signer)?;
    bundle.messenger.retract(guid, &targets)?;
    store.snapshot_messenger(&bundle.messenger)?;
    store.save()?;
    println!("unsent guid={guid}");
    Ok(())
}

fn cmd_courier_react(
    dir: &Path,
    uri: &str,
    guid: &str,
    rtype: i64,
    emoji: Option<&str>,
    wait_secs: u64,
) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let targets = bundle
        .messenger
        .query_devices(&[uri.to_string(), handle.clone()], &signer)?;
    let (enable, idx) = if (2000..3000).contains(&rtype) {
        (true, (rtype - 2000) as u64)
    } else if (3000..4000).contains(&rtype) {
        (false, (rtype - 3000) as u64)
    } else {
        return Err(IMessageError::Protocol(format!(
            "invalid reaction type {rtype} (expected 2000..2006 or 3000..3006)"
        )));
    };
    let reaction = imsg::message_ops::Reaction::from_index(idx, emoji.map(str::to_string))?;
    let payload = imsg::message_ops::ReactionPayload {
        target_guid: guid.to_string(),
        target_part: Some(0),
        target_text: String::new(),
        reaction,
        enable,
        participants: vec![uri.to_string(), handle],
        after_guid: None,
        sender_guid: None,
        group_name: None,
        sticker_attachment: None,
    };
    bundle.messenger.send_reaction(&payload, &targets)?;
    println!("reacted guid={guid} type={rtype} emoji={emoji:?}");
    if wait_secs > 0 {
        let known = HashMap::new();
        for ev in bundle.messenger.poll_messages_with_signer(
            Duration::from_secs(wait_secs),
            &known,
            Some(&signer),
        )? {
            store.apply_event(&ev);
            print_received_event(&ev);
        }
    }
    store.snapshot_messenger(&bundle.messenger)?;
    store.save()?;
    Ok(())
}

fn cmd_courier_typing(dir: &Path, uri: &str, is_typing: bool) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let targets = bundle
        .messenger
        .query_devices(&[uri.to_string()], &signer)?;
    let payload = imsg::message_ops::TypingPayload {
        is_typing,
        participants: vec![uri.to_string(), handle],
        group_id: None,
        guid: None,
    };
    bundle.messenger.send_typing(&payload, &targets)?;
    store.snapshot_messenger(&bundle.messenger)?;
    store.save()?;
    println!("typing={is_typing} sent to {uri}");
    Ok(())
}

fn print_received_event(ev: &ReceivedEvent) {
    use std::io::Write as _;
    match ev {
        ReceivedEvent::Message {
            msg,
            sender,
            verified,
            ..
        } => {
            println!(
                "[msg] {} ({}, verified={:?}, attachments={}): {}",
                sender,
                msg.id,
                verified,
                msg.attachments.len(),
                msg.text
            );
            for att in &msg.attachments {
                println!(
                    "  [file] name={} size={} uti={:?} mime={:?} url={}",
                    att.name, att.file_size, att.uti_type, att.mime_type, att.mmcs_url
                );
            }
        }
        ReceivedEvent::Reaction { payload, meta } => {
            println!(
                "[react] {:?} -> {} ({:?}, enable={})",
                meta.sender, payload.target_guid, payload.reaction, payload.enable
            );
        }
        ReceivedEvent::Edit { payload, .. } => {
            println!("[edit] {} -> {}", payload.target_guid, payload.new_text);
        }
        ReceivedEvent::Unsend { payload, .. } => {
            println!("[unsend] {}", payload.target_guid);
        }
        ReceivedEvent::Typing { payload, meta } => {
            println!("[typing] {:?} is_typing={}", meta.sender, payload.is_typing);
        }
        ReceivedEvent::SendConfirm { uuid, status } => {
            println!("[confirm] uuid={:?} status={status}", uuid);
        }
        ReceivedEvent::Delivered { uuid, sender, .. } => {
            println!("[delivered] uuid={:?} from={:?}", uuid, sender);
        }
        ReceivedEvent::Read { uuid, sender, .. } => {
            println!("[read] uuid={:?} from={:?}", uuid, sender);
        }
        ReceivedEvent::Played { uuid, sender, .. } => {
            println!("[played] uuid={:?} from={:?}", uuid, sender);
        }
        ReceivedEvent::Saved { uuid, sender, .. } => {
            println!("[saved] uuid={:?} from={:?}", uuid, sender);
        }
        ReceivedEvent::Error {
            for_uuid,
            status,
            error,
        } => {
            eprintln!(
                "[error] for_uuid={:?} status={:?} error={:?}",
                for_uuid, status, error
            );
        }
        ReceivedEvent::RegistrationRefreshRequired { command } => {
            eprintln!("[ids] registration refresh required (command={command})");
        }
        _ => {}
    }
    let _ = std::io::stdout().flush();
}

struct ListenOptions {
    poll_secs: u64,
    duration_secs: Option<u64>,
    auto_renew: bool,
    baa_url: Option<String>,
    baa_token: Option<String>,
    baa_cmd: Option<String>,
    download_attachments_dir: Option<PathBuf>,
}

fn sanitize_message_id(id: &str) -> String {
    let sanitized: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches('_');
    if trimmed.is_empty() {
        return "msg".to_string();
    }
    trimmed[..trimmed.len().min(64)].to_string()
}

fn sanitize_filename(name: &str) -> String {
    let Some(base) = name.rsplit(['/', '\\']).find(|seg| !seg.is_empty()) else {
        return "attachment.bin".to_string();
    };
    let sanitized: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = sanitized.trim_start_matches('.');
    if trimmed.is_empty() || trimmed.chars().all(|c| c == '.' || c == '_') {
        return "attachment.bin".to_string();
    }
    trimmed[..trimmed.len().min(128)].to_string()
}

fn save_downloaded_attachment(
    att_dir: &Path,
    msg_id: &str,
    idx: usize,
    att_name: &str,
    bytes: &[u8],
) -> Result<PathBuf> {
    let safe_id = sanitize_message_id(msg_id);
    let safe_name = sanitize_filename(att_name);
    let fname = format!("{safe_id}_{idx}_{safe_name}");
    let mut comps = Path::new(&fname).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => {}
        _ => {
            return Err(IMessageError::Storage(format!(
                "refusing unsafe attachment filename: {fname:?}"
            )));
        }
    }
    let out_path = att_dir.join(&fname);
    if out_path.parent() != Some(att_dir) {
        return Err(IMessageError::Storage(format!(
            "refusing attachment write outside target directory: {}",
            out_path.display()
        )));
    }
    save_bytes_0600(&out_path, bytes)?;
    Ok(out_path)
}

fn cmd_listen(dir: &Path, opts: &ListenOptions) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let mut store = LocalStore::open(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let _ = store.restore_messenger(&mut bundle.messenger);
    let (dev_headers, _) = device_identity(dir)?;
    let mmcs_cfg = imsg::mmcs_upload::MmcsConfig {
        mme_client_info: dev_headers.server_friendly_description,
        user_agent: format!("IMTransferAgent/1000 {}", imsg::ids::device_ua()),
        mini_ua: imsg::ids::device_ua(),
        allow_insecure_http: false,
    };

    if let Some(att_dir) = &opts.download_attachments_dir {
        std::fs::create_dir_all(att_dir)
            .map_err(|e| IMessageError::Storage(format!("create attachments dir: {e}")))?;
    }

    // Warm peer target cache so incoming PQ3/Tetra initiations verify against IDS.
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    if let Ok(targets) = bundle
        .messenger
        .query_devices(std::slice::from_ref(&handle), &signer)
    {
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        store.cache_peer_targets(&targets, now_s);
    }
    eprintln!("imsg listen: connected as {handle}; draining events (Ctrl-C to stop)");
    let known = HashMap::new();
    let deadline = opts
        .duration_secs
        .map(|s| std::time::Instant::now() + Duration::from_secs(s));
    let mut auto_renew_stopped = false;
    let mut registrar = ProductionRegistrar;
    loop {
        if opts.auto_renew && !auto_renew_stopped {
            let step = run_listen_auto_renew(
                dir,
                &handle,
                opts,
                &store,
                &mut registrar,
                false,
                &mut auto_renew_stopped,
            )?;
            if let Some(alert) = step.alert {
                eprintln!("{alert}");
            }
            auto_renew_stopped = step.stopped;
            if step.renewed {
                if let Ok(reloaded) = LocalStore::open(dir) {
                    store = reloaded;
                }
                if let Ok(cert) = std::fs::read(dir.join("ids_cert.der")) {
                    bundle.ids_cert = cert;
                }
            }
        }

        let slice = match deadline {
            Some(d) => match d.checked_duration_since(std::time::Instant::now()) {
                Some(rem) if !rem.is_zero() => rem.min(Duration::from_secs(opts.poll_secs)),
                _ => {
                    let _ = store.snapshot_messenger(&bundle.messenger);
                    let _ = store.save();
                    return Ok(());
                }
            },
            None => Duration::from_secs(opts.poll_secs),
        };
        let signer = IdSigningKey::Rsa {
            key: &bundle.ids_key,
            cert_der: &bundle.ids_cert,
        };
        match bundle
            .messenger
            .poll_messages_with_signer(slice, &known, Some(&signer))
        {
            Ok(events) => {
                let mut mutated = false;
                let mut need_renew = false;
                for ev in &events {
                    if store.apply_event(ev) {
                        mutated = true;
                    }
                    print_received_event(ev);
                    if let ReceivedEvent::RegistrationRefreshRequired { .. } = ev {
                        need_renew = true;
                    }
                    if let (Some(att_dir), ReceivedEvent::Message { msg, .. }) =
                        (&opts.download_attachments_dir, ev)
                    {
                        for (idx, att) in msg.attachments.iter().enumerate() {
                            match bundle.messenger.download_attachment(att, &mmcs_cfg) {
                                Ok(bytes) => {
                                    match save_downloaded_attachment(
                                        att_dir, &msg.id, idx, &att.name, &bytes,
                                    ) {
                                        Ok(out_path) => {
                                            println!(
                                                "  [file-saved] {} ({} bytes)",
                                                out_path.display(),
                                                bytes.len()
                                            );
                                        }
                                        Err(e) => eprintln!("[file] save failed: {e}"),
                                    }
                                }
                                Err(e) => eprintln!("[file] download failed ({}): {e}", att.name),
                            }
                        }
                    }
                }
                if mutated {
                    let _ = store.snapshot_messenger(&bundle.messenger);
                    let _ = store.save();
                }
                if need_renew && opts.auto_renew && !auto_renew_stopped {
                    eprintln!("[ids] server requested registration refresh; renewing...");
                    let step = run_listen_auto_renew(
                        dir,
                        &handle,
                        opts,
                        &store,
                        &mut registrar,
                        true,
                        &mut auto_renew_stopped,
                    )?;
                    if let Some(alert) = step.alert {
                        eprintln!("{alert}");
                    }
                    auto_renew_stopped = step.stopped;
                    if step.renewed {
                        if let Ok(reloaded) = LocalStore::open(dir) {
                            store = reloaded;
                        }
                        if let Ok(cert) = std::fs::read(dir.join("ids_cert.der")) {
                            bundle.ids_cert = cert;
                        }
                    }
                }
            }
            Err(
                e @ (IMessageError::Network(_) | IMessageError::Apns(_) | IMessageError::Io(_)),
            ) => {
                eprintln!("courier transport error ({e}); reconnecting with backoff...");
                match bundle.messenger.reconnect(&mut bundle.lifecycle) {
                    Ok(token_changed) => {
                        if let Some(tok) = bundle.lifecycle.token() {
                            let _ = save_bytes_0600(&dir.join("push_token.bin"), tok);
                        }
                        if token_changed {
                            eprintln!("APNs rotated push token; IDS re-registration required");
                        }
                    }
                    Err(re) => eprintln!("reconnect failed: {re}"),
                }
            }
            Err(e) => {
                eprintln!("courier event error ({e}); continuing on live session");
            }
        }
    }
}

fn cmd_photos(dir: &Path, deleted_only: bool) -> Result<()> {
    let (headers, adi_identifier) = device_identity(dir)?;
    let mut ani = anisette(dir, &adi_identifier)?;
    let mut client = load_client(dir)?;
    let mme_token = if let Some(ck_sess) = client.cloudkit_session() {
        ck_sess.mme_auth_token.clone()
    } else {
        let email = resolve_email(dir)?;
        let tok = client
            .mme_login(&email, &headers.unique_device_id, &mut *ani)?
            .mme_auth_token
            .clone();
        client.save_state(&client_state_path(dir))?;
        tok
    };
    let mut ck = client.cloudkit_photos_client()?;
    let ani_data = ani.get_data()?;
    ck.ck_app_init(&mme_token, &ani_data)?;
    let owner = ck.owner_id();
    let zone = std::env::var("KC_PHOTOS_ZONE").unwrap_or_else(|_| "PrimarySync".into());

    if deleted_only {
        let (deleted, _) = imsg::photos::list_deleted_photos(&ck, &zone, &owner, None, &mut *ani)?;
        for d in &deleted {
            println!(
                "{} | type={} | deleted={} | expunged={} | tombstone={}",
                d.record_name, d.record_type, d.is_deleted, d.is_expunged, d.is_tombstone
            );
        }
        println!("total deleted/expunged: {}", deleted.len());
        return Ok(());
    }
    let key_path = std::env::var("KC_PHOTOS_KEY")
        .unwrap_or_else(|_| dir.join("pcs_photos.bin").to_string_lossy().into_owned());
    let raw = std::fs::read(&key_path)
        .map_err(|e| IMessageError::CloudKit(format!("PCS Photos key at {}: {}", key_path, e)))?;
    let (_pubx, svc_priv) = pcs_zone::parse_pcs_private_key(&raw)?;
    let recs = imsg::photos::decrypt_photos_pcs_all(&ck, &svc_priv, &zone, &owner, &mut *ani)?;
    for r in &recs {
        println!("{} ({} decrypted fields)", r.record_name, r.fields.len());
    }
    println!("total photos records: {}", recs.len());
    Ok(())
}

fn cmd_attachment(
    dir: &Path,
    record_name: &str,
    zone_name: &str,
    field_name: Option<&str>,
    out_path: &str,
) -> Result<()> {
    let (headers, adi_identifier) = device_identity(dir)?;
    let mut ani = anisette(dir, &adi_identifier)?;
    let mut client = load_client(dir)?;
    let mme_token = if let Some(ck_sess) = client.cloudkit_session() {
        ck_sess.mme_auth_token.clone()
    } else {
        let email = resolve_email(dir)?;
        let tok = client
            .mme_login(&email, &headers.unique_device_id, &mut *ani)?
            .mme_auth_token
            .clone();
        client.save_state(&client_state_path(dir))?;
        tok
    };
    let mut ck = client.cloudkit_messages_client()?;
    let ani_data = ani.get_data()?;
    ck.ck_app_init(&mme_token, &ani_data)?;
    let key_path = std::env::var("KC_MSG_KEY")
        .unwrap_or_else(|_| dir.join("pcs_messages3.bin").to_string_lossy().into_owned());
    let raw = std::fs::read(&key_path).map_err(|e| {
        IMessageError::CloudKit(format!("PCS Messages3 key at {}: {}", key_path, e))
    })?;
    let (_pubx, svc_priv) = pcs_zone::parse_pcs_private_key(&raw)?;
    let owner = ck.owner_id();
    let zone_obj = ck.fetch_zone(&mut *ani, zone_name, &owner)?;
    let zone_pi = zone_obj
        .protection_info
        .as_ref()
        .and_then(|p| p.protection_info.clone())
        .ok_or_else(|| IMessageError::CloudKit("no zone protection".into()))?;
    let (_zm, zone_priv) = pcs_zone::unwrap_zone(&zone_pi, &svc_priv)?;
    let record_key = zone_obj
        .record_protection_info
        .as_ref()
        .and_then(|p| p.protection_info.clone())
        .and_then(|der| pcs_zone::unwrap_record(&der, &zone_priv).ok())
        .ok_or_else(|| IMessageError::CloudKit("no record template key".into()))?;
    let agent = imsg::mmcs::mmcs_agent();
    let (fname, plaintext) = imsg::mmcs::download_record_asset(
        &agent,
        &ck,
        &mut *ani,
        &record_key,
        zone_name,
        &owner,
        record_name,
        field_name,
    )?;
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts.open(out_path)?;
    use std::io::Write as _;
    f.write_all(&plaintext)?;
    println!(
        "downloaded & decrypted attachment {record_name} (zone={zone_name}, field={fname}, {} bytes) -> {out_path}",
        plaintext.len()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Extended ecosystem commands: anisette, icloud, kt, focus
// ---------------------------------------------------------------------------

fn cmd_anisette(dir: &Path, v3: bool) -> Result<()> {
    let (_, adi_identifier) = device_identity(dir)?;
    let mut ani = anisette(dir, &adi_identifier)?;
    let data = ani.get_data()?;
    let mut obj = serde_json::Map::new();
    if v3 {
        obj.insert("result".into(), json!("Headers"));
    }
    obj.insert("X-Apple-I-MD".into(), json!(data.one_time_password));
    obj.insert("X-Apple-I-MD-M".into(), json!(data.machine_id));
    obj.insert(
        "X-Apple-I-MD-RINFO".into(),
        json!(data.routing_info_decimal()),
    );
    obj.insert("X-Apple-I-MD-LU".into(), json!(data.local_user_uuid));
    obj.insert("X-Mme-Device-Id".into(), json!(data.device_id));
    obj.insert(
        "X-MMe-Client-Info".into(),
        json!(data.client_info_or_default()),
    );
    obj.insert("X-Apple-I-Client-Time".into(), json!(data.client_time));
    obj.insert("X-Apple-I-TimeZone".into(), json!(data.timezone));
    obj.insert("X-Apple-Locale".into(), json!(data.locale));
    if !data.serial_number.is_empty() {
        obj.insert("X-Apple-I-SRL-NO".into(), json!(data.serial_number));
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::Value::Object(obj))
            .map_err(|e| IMessageError::Anisette(format!("encode headers: {e}")))?
    );
    Ok(())
}

/// Resolve a short iCloud service alias (`messages`, `photos`, `keychain`,
/// `notes`, `reminders`, `drive`, `safari`, `backup`) or raw `com.apple.*`
/// container name into `(container_id, default_bundle_id)`.
fn resolve_icloud_container(name: &str, bundle_override: Option<&str>) -> (String, String) {
    let (container, default_bundle) = match name.trim().to_ascii_lowercase().as_str() {
        "messages" | "imessage" => ("com.apple.messages.cloud", "com.apple.imagent"),
        "photos" => ("com.apple.photos.cloud", "com.apple.cloudphotod"),
        "keychain" | "ckks" | "pcs" => (
            "com.apple.security.keychain",
            "com.apple.security.cuttlefish",
        ),
        "notes" => ("com.apple.Notes", "com.apple.Notes"),
        "reminders" => ("com.apple.reminders", "com.apple.reminders"),
        "drive" | "clouddocs" | "icloud-drive" => ("com.apple.CloudDocs", "com.apple.cloudd"),
        "safari" => ("com.apple.Safari", "com.apple.Safari"),
        "backup" => ("com.apple.Backup", "com.apple.backupd"),
        _ => (name.trim(), "com.apple.cloudd"),
    };
    (
        container.to_string(),
        bundle_override.unwrap_or(default_bundle).to_string(),
    )
}

fn ensure_mme_session(dir: &Path) -> Result<(Client, Box<dyn AnisetteProvider>, String)> {
    let (headers, adi_identifier) = device_identity(dir)?;
    let mut ani = anisette(dir, &adi_identifier)?;
    let mut client = load_client(dir)?;
    let mme_token = if let Some(ck_sess) = client.cloudkit_session() {
        ck_sess.mme_auth_token.clone()
    } else {
        let email = resolve_email(dir)?;
        let tok = client
            .mme_login(&email, &headers.unique_device_id, &mut *ani)?
            .mme_auth_token
            .clone();
        client.save_state(&client_state_path(dir))?;
        tok
    };
    Ok((client, ani, mme_token))
}

fn cmd_icloud_services(dir: &Path, as_json: bool) -> Result<()> {
    let (client, mut ani, _mme_token) = ensure_mme_session(dir)?;
    let bundle = client.fetch_account_settings(&mut *ani)?;
    let mut names: Vec<String> = bundle.dataclasses.keys().cloned().collect();
    names.sort();
    if as_json {
        let out = json!({
            "escrow_proxy_url": bundle.escrow_proxy_url,
            "i_cdp_enabled": bundle.policy.i_cdp_enabled,
            "pcs_deleted": bundle.policy.pcs_deleted,
            "dataclass_count": names.len(),
            "dataclasses": names,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out)
                .map_err(|e| IMessageError::CloudKit(format!("encode json: {e}")))?
        );
    } else {
        println!(
            "iCloud account policy: iCDPEnabled={:?} pcsDeleted={:?} escrow={:?}",
            bundle.policy.i_cdp_enabled, bundle.policy.pcs_deleted, bundle.escrow_proxy_url
        );
        println!("Dataclasses ({}):", names.len());
        for name in names {
            println!("  - {name}");
        }
    }
    Ok(())
}

fn cmd_icloud_zones(dir: &Path, container_arg: &str, bundle_override: Option<&str>) -> Result<()> {
    let (container, bundle_id) = resolve_icloud_container(container_arg, bundle_override);
    let (client, mut ani, mme_token) = ensure_mme_session(dir)?;
    let ck_sess = client
        .cloudkit_session()
        .ok_or_else(|| IMessageError::CloudKit("no CloudKit session available".into()))?;
    let mut ck = CloudKitClient::with_container(ck_sess, &container, &bundle_id);
    let ani_data = ani.get_data()?;
    ck.ck_app_init(&mme_token, &ani_data)?;
    let zones = ck.list_zones(&mut *ani)?;
    println!(
        "container={container} bundle={bundle_id} zones ({}):",
        zones.len()
    );
    for z in zones {
        println!("  - {z}");
    }
    Ok(())
}

fn cmd_icloud_keychain(
    dir: &Path,
    zone: &str,
    tlk_hex: Option<&str>,
    pcs_only: bool,
    as_json: bool,
) -> Result<()> {
    let (client, mut ani, mme_token) = ensure_mme_session(dir)?;
    let ck_sess = client
        .cloudkit_session()
        .ok_or_else(|| IMessageError::CloudKit("no CloudKit session available".into()))?;
    let mut ck = CloudKitClient::for_keychain(ck_sess);
    let ani_data = ani.get_data()?;
    ck.ck_app_init(&mme_token, &ani_data)?;
    const MAX_KEYCHAIN_PAGES: usize = 25;
    let mut records = Vec::new();
    for rec_type in ["synckey", "item"] {
        let mut cursor: Option<Vec<u8>> = None;
        for _ in 0..MAX_KEYCHAIN_PAGES {
            let (page, next) =
                ck.query_records(&mut *ani, zone, "", rec_type, Some(200), cursor.as_deref())?;
            records.extend(page);
            match next {
                Some(tok) if !tok.is_empty() => cursor = Some(tok),
                _ => break,
            }
        }
    }

    let Some(tlk_raw) = tlk_hex else {
        let mut type_counts: HashMap<String, usize> = HashMap::new();
        for rec in &records {
            let ty = rec
                .r#type
                .as_ref()
                .and_then(|t| t.name.clone())
                .unwrap_or_else(|| "<unknown>".into());
            *type_counts.entry(ty).or_insert(0) += 1;
        }
        if as_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "zone": zone,
                    "record_count": records.len(),
                    "record_types": type_counts,
                    "note": "set IMSG_CKKS_TLK_HEX or pass --tlk-file <0600-path> to unwrap CKKS keys and decrypt item metadata"
                }))
                .unwrap()
            );
        } else {
            println!(
                "zone={zone}: fetched {} encrypted CKKS record(s)",
                records.len()
            );
            for (ty, count) in type_counts {
                println!("  {ty}: {count}");
            }
            println!(
                "Set IMSG_CKKS_TLK_HEX or pass --tlk-file <0600-path> to unwrap the CKKS hierarchy and list decrypted metadata."
            );
        }
        return Ok(());
    };

    let tlk_bytes = hex::decode(tlk_raw.trim())
        .map_err(|e| IMessageError::Crypto(format!("invalid CKKS TLK hex: {e}")))?;
    if tlk_bytes.len() != 32 && tlk_bytes.len() != 64 {
        return Err(IMessageError::Crypto(format!(
            "CKKS TLK must be 32 or 64 bytes (got {} bytes)",
            tlk_bytes.len()
        )));
    }
    let siv_tlk = imsg::keychain::SivKey(tlk_bytes);
    let (_hierarchy, items) = ckks::decrypt_zone_records(zone, &records, &siv_tlk)?;

    if pcs_only {
        let pcs_keys = ckks::extract_pcs_service_keys(&items);
        if as_json {
            let rows: Vec<_> = pcs_keys
                .iter()
                .map(|k| {
                    json!({
                        "service_name": k.service_name,
                        "service_id": k.service_id,
                        "public_x_hex": hex::encode(&k.public_x),
                    })
                })
                .collect();
            println!("{}", serde_json::to_string_pretty(&rows).unwrap());
        } else {
            println!("PCS service keys ({}):", pcs_keys.len());
            for k in pcs_keys {
                println!(
                    "  {} | service_id={:?} | pub_x={}..",
                    k.service_name,
                    k.service_id,
                    hex::encode(&k.public_x[..k.public_x.len().min(8)])
                );
            }
        }
    } else if as_json {
        let rows: Vec<_> = items
            .iter()
            .map(|it| {
                json!({
                    "uuid": it.uuid,
                    "label": it.label,
                    "service": it.service,
                    "access_group": it.access_group,
                    "v_data_len": it.v_data.as_ref().map(|v| v.len()).unwrap_or(0),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&rows).unwrap());
    } else {
        println!(
            "Decrypted {} CKKS item(s) in zone={zone} (secrets redacted):",
            items.len()
        );
        for it in items {
            println!(
                "  {} | label={:?} | service={:?} | agrp={:?} | v_data={}B",
                it.uuid,
                it.label,
                it.service,
                it.access_group,
                it.v_data.as_ref().map(|v| v.len()).unwrap_or(0)
            );
        }
    }
    Ok(())
}

/// Generate a formatted 28-character Apple Account Recovery Key
/// (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`, 7 groups of 4 chars over Apple's
/// unambiguous 32-symbol alphabet).
fn generate_recovery_key_formatted() -> String {
    const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    let mut raw = [0u8; 28];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let mut out = String::with_capacity(34);
    for (i, b) in raw.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(ALPHABET[(b & 0x1F) as usize] as char);
    }
    out
}

fn cmd_icloud_recovery_key(args: &[String]) -> Result<()> {
    match args.get(3).map(String::as_str) {
        Some("generate") => {
            let rk = generate_recovery_key_formatted();
            let normalized = recover::normalize_recovery_key(&rk);
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "recovery_key": rk,
                    "normalized": normalized,
                    "length": normalized.len(),
                }))
                .unwrap()
            );
            Ok(())
        }
        Some("normalize") => {
            let raw = args.get(4).ok_or_else(|| {
                IMessageError::Crypto(
                    "usage: imsg icloud recovery-key normalize <XXXX-XXXX-...>".into(),
                )
            })?;
            let normalized = recover::normalize_recovery_key(raw);
            let valid = normalized.len() == 28
                && normalized
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "normalized": normalized,
                    "length": normalized.len(),
                    "valid_28_char": valid,
                }))
                .unwrap()
            );
            if !valid {
                return Err(IMessageError::Crypto(format!(
                    "expected 28 alphanumeric characters after normalization, got {}",
                    normalized.len()
                )));
            }
            Ok(())
        }
        _ => Err(IMessageError::Crypto(
            "usage: imsg icloud recovery-key <generate | normalize <KEY>>".into(),
        )),
    }
}

fn decode_hex_or_b64(input: &str) -> Result<Vec<u8>> {
    use base64::Engine as _;
    let trimmed = input.trim();
    if trimmed.len().is_multiple_of(2) && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        if let Ok(bytes) = hex::decode(trimmed) {
            return Ok(bytes);
        }
    }
    base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .map_err(|e| IMessageError::Crypto(format!("input is neither valid hex nor base64: {e}")))
}

fn cmd_kt_inspect(dir: &Path, uri: &str) -> Result<()> {
    let handle = resolve_handle(dir)?;
    let mut bundle = open_courier_bundle(dir, &handle)?;
    let signer = IdSigningKey::Rsa {
        key: &bundle.ids_key,
        cert_der: &bundle.ids_cert,
    };
    let targets = bundle
        .messenger
        .query_devices(&[uri.to_string()], &signer)?;
    let rows: Vec<_> = targets.iter().map(kt_inspect_row).collect();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "kt_verified": serde_json::Value::Null,
            "kt_status": "unverified: Key Transparency is library-only and is not enforced on peer keys",
            "devices": rows,
        }))
        .unwrap()
    );
    Ok(())
}

fn cmd_kt_verify_vrf(
    pubkey_hex: &str,
    alpha_raw: &str,
    alpha_is_hex: bool,
    proof_hex: &str,
    suite_name: &str,
) -> Result<()> {
    let suite = match suite_name.to_ascii_lowercase().as_str() {
        "ell2" | "0x04" | "4" => kt::EcvrfSuite::Ed25519Sha512Ell2,
        "tai" | "0x03" | "3" => kt::EcvrfSuite::Ed25519Sha512Tai,
        other => {
            return Err(IMessageError::Crypto(format!(
                "unknown VRF suite '{other}' (expected ell2 or tai)"
            )));
        }
    };
    let pk_vec = hex::decode(pubkey_hex.trim())
        .map_err(|e| IMessageError::Crypto(format!("invalid --pubkey hex: {e}")))?;
    let pk: [u8; 32] = pk_vec
        .as_slice()
        .try_into()
        .map_err(|_| IMessageError::Crypto("VRF public key must be 32 bytes (64 hex)".into()))?;
    let proof = hex::decode(proof_hex.trim())
        .map_err(|e| IMessageError::Crypto(format!("invalid --proof hex: {e}")))?;
    let alpha = if alpha_is_hex {
        hex::decode(alpha_raw.trim())
            .map_err(|e| IMessageError::Crypto(format!("invalid --alpha-hex: {e}")))?
    } else {
        alpha_raw.as_bytes().to_vec()
    };
    let beta = kt::ecvrf_verify_suite(suite, &pk, &proof, &alpha)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "verified": true,
            "suite": format!("{suite:?}"),
            "beta_hex": hex::encode(beta),
            "map_index_hex": hex::encode(&beta[..32]),
        }))
        .unwrap()
    );
    Ok(())
}

fn cmd_kt_gossip_decode(encoded: &str) -> Result<()> {
    let bytes = decode_hex_or_b64(encoded)?;
    let gossip = kt::KtGossipData::decode(&bytes)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "tree_id": gossip.tree_id,
            "tree_size": gossip.tree_size,
            "timestamp_ms": gossip.timestamp_ms,
            "root_hash_hex": hex::encode(gossip.root_hash),
            "signature_len": gossip.signature.len(),
            "signature_hex": hex::encode(&gossip.signature),
        }))
        .unwrap()
    );
    Ok(())
}

fn cmd_focus_encode(
    is_available: bool,
    mode_id: Option<String>,
    expires_at_s: Option<u64>,
    channel_id: &str,
    key_hex: Option<&str>,
) -> Result<()> {
    use base64::Engine as _;
    let channel = match key_hex {
        Some(kh) => {
            let kb = hex::decode(kh.trim())
                .map_err(|e| IMessageError::Crypto(format!("invalid --key-hex: {e}")))?;
            let key: [u8; 32] = kb.as_slice().try_into().map_err(|_| {
                IMessageError::Crypto("StatusKit key must be 32 bytes (64 hex)".into())
            })?;
            statuskit::StatusChannelKey {
                channel_id: channel_id.to_string(),
                key,
            }
        }
        None => statuskit::StatusChannelKey::generate(channel_id),
    };
    let status = if is_available {
        statuskit::AvailabilityStatus::available()
    } else {
        statuskit::AvailabilityStatus::silenced(mode_id, expires_at_s)
    };
    let now_s = now_unix_secs();
    let payload_bytes = status.to_bplist();
    let req = statuskit::StatusPublishRequest {
        status_unique_id: format!("STATUS-{now_s}"),
        status_type: statuskit::STATUS_TYPE_AVAILABILITY.to_string(),
        date_created_s: now_s,
        is_scheduled_request: false,
        is_secondary_device_republish: false,
        payload_bytes: payload_bytes.clone(),
    };
    let enc = statuskit::seal_status_update(&channel, &req)?;
    let wire = enc.to_bplist();
    let b64 = base64::engine::general_purpose::STANDARD;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "channel_id": channel.channel_id,
            "key_hex": hex::encode(channel.key),
            "is_available": status.is_available,
            "focus_mode_id": status.focus_mode_id,
            "expires_at_s": status.expires_at_s,
            "payload_b64": b64.encode(&payload_bytes),
            "encrypted_b64": b64.encode(&wire),
        }))
        .unwrap()
    );
    Ok(())
}

/// Extract the first positional argument after `start_idx`, skipping known
/// `--flag <value>` pairs so options work in any position.
fn first_positional_after(
    args: &[String],
    start_idx: usize,
    value_flags: &[&str],
) -> Option<String> {
    let mut i = start_idx;
    while i < args.len() {
        let cur = args[i].as_str();
        if value_flags.contains(&cur) {
            i += 2;
        } else if cur.starts_with("--") {
            i += 1;
        } else {
            return Some(args[i].clone());
        }
    }
    None
}

fn cmd_focus_decode(channel_id: &str, key_hex: &str, raw_blob: &str) -> Result<()> {
    let kb = hex::decode(key_hex.trim())
        .map_err(|e| IMessageError::Crypto(format!("invalid --key-hex: {e}")))?;
    let key: [u8; 32] = kb
        .as_slice()
        .try_into()
        .map_err(|_| IMessageError::Crypto("StatusKit key must be 32 bytes (64 hex)".into()))?;
    let ch = statuskit::StatusChannelKey {
        channel_id: channel_id.to_string(),
        key,
    };
    let wire = decode_hex_or_b64(raw_blob)?;
    let upd = statuskit::EncryptedStatusUpdate::from_bplist(&wire)?;
    let plain = statuskit::open_status_update(&ch, &upd)?;
    let status = statuskit::AvailabilityStatus::from_bplist(&plain)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "channel_id": upd.channel_id,
            "status_unique_id": upd.status_unique_id,
            "status_type": upd.status_type,
            "date_created_s": upd.date_created_s,
            "is_available": status.is_available,
            "focus_mode_id": status.focus_mode_id,
            "expires_at_s": status.expires_at_s,
            "version": status.version,
        }))
        .unwrap()
    );
    Ok(())
}

fn print_help(dir: &Path) {
    eprintln!("imsg {} - pure-Rust iMessage client and CLI", VERSION);
    eprintln!("state dir: {} (override via IMSG_STATE_DIR)", dir.display());
    eprintln!();
    eprintln!("Getting started:");
    eprintln!("  setup                              Interactive guided setup wizard");
    eprintln!("  doctor                             Check local certs, keys, and setup readiness");
    eprintln!("  verify [--baa-only] [--loopback] [--baa-cmd CMD | --baa-url URL]");
    eprintln!("                                     Live-verify BAA signer, IDS reachability, and delivery");
    eprintln!(
        "  status                             Show local session, ADI, certs, and store status"
    );
    eprintln!();
    eprintln!("Authentication & registration:");
    eprintln!("  provision                          One-time ClearADI provisioning");
    eprintln!(
        "  login                              GrandSlam + MME login (prompts or reads env vars)"
    );
    eprintln!("  twofa <code>                       Submit 6-digit 2FA code");
    eprintln!("  approve <action>                   Write a single-use 0600 approval file (interactive TTY only)");
    eprintln!("  auth-cert [--force]                Mint and save an Apple IDS auth cert (authenticateDS)");
    eprintln!(
        "  enroll-push [--force]              Enroll APNs push cert via Albert and fetch token"
    );
    eprintln!("  import-push <cert> <key> [--connect] Import APNs push cert+key (PEM/DER) and optionally fetch token");
    eprintln!("  register [--handle <uri>] [--baa-url URL [--baa-token-file PATH] | --baa-cmd CMD] [--force] [--skip-verify]");
    eprintln!("                                     BAA bearer token: IMSG_BAA_TOKEN or --baa-token-file (never --baa-token)");
    eprintln!("                                     Register com.apple.madrid with persistent NGM/PQ3 identity (verifies reachability)");
    eprintln!(
        "  handles                            List verified/candidate IDS account handles (signed)"
    );
    eprintln!();
    eprintln!("Messaging & APNs courier:");
    eprintln!("  query  <handle>                    Resolve peer IDS devices and capabilities");
    eprintln!("  send   <h1[,h2]> [opts] <text>     Send iMessage (--reply-to GUID --subject S --effect E --text-effect E --bold --italic --url-preview URL --group-id ID --retry-5032 --wait N)");
    eprintln!("  send-file <h1[,h2]> <path> [--caption TEXT] [--group-id ID] [--verify-download] [--wait N]");
    eprintln!(
        "                                     Upload attachment via MMCS (c=150) and send over PQ3"
    );
    eprintln!("  group-rename <h1,h2> [--group-id ID] [--wait N] <name>");
    eprintln!("                                     Rename a group chat (c=190)");
    eprintln!("  group-participants <old_csv> <new_csv> [--group-id ID] [--version N] [--name N] [--wait N]");
    eprintln!("                                     Update group participants (c=190)");
    eprintln!("  group-photo <h1,h2> [--group-id ID] [--version N] [--wait N] [path]");
    eprintln!("                                     Set or clear group photo (c=190)");
    eprintln!("  react  <handle> <guid> <type> [--emoji E] [--wait N]");
    eprintln!("                                     Send tapback (2000-2006 / 3000-3006)");
    eprintln!("  receipt <handle> <guid> <delivered|read|played|saved> [--wait N]");
    eprintln!("                                     Send receipt (c=101-104)");
    eprintln!("  edit   <handle> <guid> <text>      Edit a previously sent message");
    eprintln!("  unsend <handle> <guid>             Retract (unsend) a previously sent message");
    eprintln!("  typing <handle> [on|off]           Send typing indicator");
    eprintln!("  listen [--interval N] [--duration N] [--auto-renew --baa-cmd CMD] [--download-attachments DIR]");
    eprintln!("                                     Run APNs courier daemon and update LocalStore");
    eprintln!();
    eprintln!("Local store & iCloud:");
    eprintln!("  chats                              List locally stored conversations");
    eprintln!("  history <chat_id>                  Show stored messages for a conversation");
    eprintln!("  zones                              List live CloudKit zones and account policy");
    eprintln!(
        "  read   [--out FILE]                Sync Messages-in-iCloud backlog into store + JSONL"
    );
    eprintln!(
        "  attachment <rec> --out FILE        Download and decrypt a Messages-in-iCloud attachment"
    );
    eprintln!("  poll   [--interval N] [--out FILE] Follow new Messages-in-iCloud records");
    eprintln!(
        "  photos [--deleted]                 List iCloud Photos records (or Recently Deleted)"
    );
    eprintln!();
    eprintln!("Anisette, iCloud Keychain, Key Transparency & StatusKit:");
    eprintln!(
        "  anisette [--v3]                    Print fresh local ClearADI Anisette headers as JSON"
    );
    eprintln!(
        "  icloud services [--json]           List enabled iCloud dataclasses and account policy"
    );
    eprintln!("  icloud zones [--container NAME] [--bundle ID]");
    eprintln!("                                     List CloudKit zones (messages|photos|keychain|notes|reminders|drive|<id>)");
    eprintln!("  icloud keychain [--zone ZONE] [--tlk-file PATH] [--pcs-only] [--json]");
    eprintln!("                                     List/decrypt CKKS Keychain metadata & PCS service keys");
    eprintln!("                                     TLK: IMSG_CKKS_TLK_HEX or --tlk-file (never --tlk-hex)");
    eprintln!("  icloud recovery-key <generate | normalize KEY>");
    eprintln!("                                     Generate or validate a 28-char Apple Recovery Key (offline)");
    eprintln!(
        "  icloud photos [--deleted]          List iCloud Photos records (alias for `imsg photos`)"
    );
    eprintln!(
        "  kt inspect <handle>                Inspect peer device KT/PQ3 metadata (KT unverified)"
    );
    eprintln!("  kt verify-vrf --pubkey HEX (--alpha STR | --alpha-hex HEX) --proof HEX [--suite ell2|tai]");
    eprintln!(
        "                                     Verify an RFC 9381 Ed25519 ECVRF proof (offline)"
    );
    eprintln!("  kt gossip-decode <hex|base64>      Decode a KtGossipData wire blob (offline)");
    eprintln!("  focus encode <--available|--dnd> [--mode ID] [--expires SECS] [--channel ID] [--key-hex HEX]");
    eprintln!(
        "                                     Seal a StatusKit Focus availability update (offline)"
    );
    eprintln!("  focus decode --channel ID --key-hex HEX <hex|base64>");
    eprintln!(
        "                                     Decrypt and parse a StatusKit Focus update (offline)"
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if matches!(args.get(1).map(String::as_str), Some("--version" | "-V")) {
        println!("imsg {}", VERSION);
        return;
    }
    let dir = match state_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    if matches!(
        args.get(1).map(String::as_str),
        None | Some("--help" | "-h" | "help")
    ) {
        print_help(&dir);
        return;
    }
    if let Err(e) = reject_baa_token_argv(&args) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
    if let Err(e) = reject_tlk_hex_argv(&args) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
    let resolved_baa_token = match resolve_baa_token(&args) {
        Ok(token) => token,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    let _state_lock = if command_needs_state_lock(args[1].as_str()) {
        match StateDirLock::acquire(&dir) {
            Ok(lock) => Some(lock),
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
    } else {
        None
    };
    let _ = LocalStore::open(&dir);

    let result: Result<i32> = match args[1].as_str() {
        "setup" => cmd_setup(&dir).map(|_| 0),
        "doctor" => cmd_doctor(&dir),
        "verify" => {
            let cfg = load_config(&dir);
            let baa_url = flag_value(&args, "--baa-url")
                .or_else(|| std::env::var("IMSG_BAA_URL").ok())
                .or(cfg.baa_url);
            let baa_token = resolved_baa_token.clone();
            let baa_cmd = flag_value(&args, "--baa-cmd")
                .or_else(|| std::env::var("IMSG_BAA_CMD").ok())
                .or(cfg.baa_cmd);
            let baa_only = args.iter().any(|a| a == "--baa-only");
            let loopback = args.iter().any(|a| a == "--loopback");
            cmd_verify(
                &dir,
                baa_url.as_deref(),
                baa_token.as_deref(),
                baa_cmd.as_deref(),
                baa_only,
                loopback,
            )
            .map(|_| 0)
        }
        "provision" => cmd_provision(&dir).map(|_| 0),
        "approve" => match args.get(2) {
            Some(action) => cmd_approve(&dir, action).map(|_| 0),
            None => Err(IMessageError::Auth(
                "usage: imsg approve <relogin|register-force|register-slot-override|reseed-ledger>"
                    .into(),
            )),
        },
        "login" => cmd_login(&dir),
        "twofa" => match args.get(2) {
            Some(code) => cmd_twofa(&dir, code).map(|_| 0),
            None => Err(IMessageError::Auth("usage: imsg twofa <code>".into())),
        },
        "status" => cmd_status(&dir).map(|_| 0),
        "auth-cert" => {
            let force = args.iter().any(|a| a == "--force");
            cmd_auth_cert(&dir, force).map(|_| 0)
        }
        "enroll-push" => {
            let force = args.iter().any(|a| a == "--force");
            cmd_enroll_push(&dir, force).map(|_| 0)
        }
        "import-push" => match (args.get(2), args.get(3)) {
            (Some(cert), Some(key)) => {
                let connect = args.iter().any(|a| a == "--connect");
                let tok_hex = flag_value(&args, "--token-hex");
                cmd_import_push(&dir, cert, key, tok_hex.as_deref(), connect).map(|_| 0)
            }
            _ => Err(IMessageError::Apns(
                "usage: imsg import-push <cert.pem|der> <key.pem|der> [--token-hex <file>] [--connect]".into(),
            )),
        },
        "register" => match flag_value(&args, "--handle")
            .map(|h| normalize_handle(&h))
            .or_else(|| resolve_handle(&dir).ok())
        {
            Some(handle) => {
                let cfg = load_config(&dir);
                let baa_url = flag_value(&args, "--baa-url")
                    .or_else(|| std::env::var("IMSG_BAA_URL").ok())
                    .or(cfg.baa_url);
                let baa_token = resolved_baa_token.clone();
                let baa_cmd = flag_value(&args, "--baa-cmd")
                    .or_else(|| std::env::var("IMSG_BAA_CMD").ok())
                    .or(cfg.baa_cmd);
                let force = args.iter().any(|a| a == "--force");
                let skip_verify = args.iter().any(|a| a == "--skip-verify");
                cmd_register(
                    &dir,
                    &handle,
                    baa_url.as_deref(),
                    baa_token.as_deref(),
                    baa_cmd.as_deref(),
                    force,
                    skip_verify,
                    force,
                )
                .map(|_| 0)
            }
            None => Err(IMessageError::Ids(
                "usage: imsg register --handle <uri> [--baa-url URL [--baa-token-file PATH] | --baa-cmd CMD] [--force]".into(),
            )),
        },
        "zones" => cmd_zones(&dir).map(|_| 0),
        "chats" => cmd_chats(&dir).map(|_| 0),
        "history" => match args.get(2) {
            Some(chat) => cmd_history(&dir, chat).map(|_| 0),
            None => Err(IMessageError::Storage("usage: imsg history <chat_id>".into())),
        },
        "handles" => cmd_handles(&dir).map(|_| 0),
        "read" => {
            let out = flag_value(&args, "--out")
                .unwrap_or_else(|| dir.join("messages.jsonl").to_string_lossy().into_owned());
            cmd_read(&dir, &out).map(|_| 0)
        }
        "attachment" => match (args.get(2), flag_value(&args, "--out")) {
            (Some(rec), Some(out)) => {
                let zone = flag_value(&args, "--zone")
                    .unwrap_or_else(|| "attachmentManateeZone".to_string());
                let field = flag_value(&args, "--field");
                cmd_attachment(&dir, rec, &zone, field.as_deref(), &out).map(|_| 0)
            }
            _ => Err(IMessageError::CloudKit(
                "usage: imsg attachment <record_name> [--zone ZONE] [--field FIELD] --out <path>"
                    .into(),
            )),
        },
        "poll" => {
            let interval = flag_value(&args, "--interval")
                .and_then(|s| s.parse().ok())
                .unwrap_or(15);
            let out = flag_value(&args, "--out")
                .unwrap_or_else(|| dir.join("messages.jsonl").to_string_lossy().into_owned());
            cmd_poll(&dir, interval, &out).map(|_| 0)
        }
        "query" => match args.get(2) {
            Some(uri) => cmd_courier_query(&dir, &normalize_handle(uri)).map(|_| 0),
            None => Err(IMessageError::Ids("usage: imsg query <handle>".into())),
        },
        "send" | "group-send" => match args.get(2) {
            Some(uri_csv) => {
                let recipients: Vec<String> = uri_csv
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(normalize_handle)
                    .collect();
                let mut opts = SendOptions::default();
                let mut text_parts = Vec::new();
                let mut i = 3;
                while i < args.len() {
                    match args[i].as_str() {
                        "--wait" if i + 1 < args.len() => {
                            opts.wait_secs = args[i + 1].parse().unwrap_or(0);
                            i += 2;
                        }
                        "--group-id" if i + 1 < args.len() => {
                            opts.group_id = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--name" if i + 1 < args.len() => {
                            opts.group_name = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--subject" if i + 1 < args.len() => {
                            opts.subject = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--reply-to" if i + 1 < args.len() => {
                            opts.reply_to = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--reply-part" if i + 1 < args.len() => {
                            opts.reply_part = args[i + 1].parse().ok();
                            i += 2;
                        }
                        "--effect" if i + 1 < args.len() => {
                            opts.effect = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--text-effect" if i + 1 < args.len() => {
                            opts.text_effect = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--bold" => {
                            opts.bold = true;
                            i += 1;
                        }
                        "--italic" => {
                            opts.italic = true;
                            i += 1;
                        }
                        "--underline" => {
                            opts.underline = true;
                            i += 1;
                        }
                        "--strikethrough" => {
                            opts.strikethrough = true;
                            i += 1;
                        }
                        "--url-preview" if i + 1 < args.len() => {
                            opts.url_preview = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--title" if i + 1 < args.len() => {
                            opts.url_title = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--retry-5032" => {
                            opts.retry_5032 = true;
                            i += 1;
                        }
                        other => {
                            text_parts.push(other);
                            i += 1;
                        }
                    }
                }
                if text_parts.is_empty() && opts.url_preview.is_none() {
                    Err(IMessageError::Protocol(
                        "usage: imsg send <uri[,uri2]> [opts] <text>".into(),
                    ))
                } else {
                    cmd_courier_send_rich(&dir, &recipients, &text_parts.join(" "), &opts)
                        .map(|_| 0)
                }
            }
            None => Err(IMessageError::Protocol(
                "usage: imsg send <uri[,uri2]> [opts] <text>".into(),
            )),
        },
        "send-file" => match (args.get(2), args.get(3)) {
            (Some(uri), Some(path)) => {
                let caption = flag_value(&args, "--caption");
                let gid = flag_value(&args, "--group-id");
                let wait_secs = flag_value(&args, "--wait")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let verify_dl = args.iter().any(|a| a == "--verify-download");
                cmd_courier_send_file(
                    &dir,
                    uri,
                    path,
                    caption.as_deref(),
                    gid.as_deref(),
                    wait_secs,
                    verify_dl,
                )
                .map(|_| 0)
            }
            _ => Err(IMessageError::Protocol(
                "usage: imsg send-file <uri[,uri2]> <path> [--caption TEXT] [--group-id ID] [--verify-download] [--wait N]".into(),
            )),
        },
        "group-rename" => match args.get(2) {
            Some(uri_csv) => {
                let recipients: Vec<String> = uri_csv
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(normalize_handle)
                    .collect();
                let gid = flag_value(&args, "--group-id");
                let wait_secs = flag_value(&args, "--wait")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let mut name_parts = Vec::new();
                let mut i = 3;
                while i < args.len() {
                    if matches!(args[i].as_str(), "--group-id" | "--wait") {
                        i += 2;
                    } else {
                        name_parts.push(args[i].as_str());
                        i += 1;
                    }
                }
                if name_parts.is_empty() {
                    Err(IMessageError::Protocol(
                        "usage: imsg group-rename <u1,u2> [--group-id ID] [--wait N] <name>".into(),
                    ))
                } else {
                    cmd_group_rename(
                        &dir,
                        &recipients,
                        gid.as_deref(),
                        &name_parts.join(" "),
                        wait_secs,
                    )
                    .map(|_| 0)
                }
            }
            None => Err(IMessageError::Protocol(
                "usage: imsg group-rename <u1,u2> [--group-id ID] [--wait N] <name>".into(),
            )),
        },
        "group-participants" => match (args.get(2), args.get(3)) {
            (Some(old_csv), Some(new_csv)) => {
                let old_r: Vec<String> = old_csv
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(normalize_handle)
                    .collect();
                let new_r: Vec<String> = new_csv
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(normalize_handle)
                    .collect();
                let gid = flag_value(&args, "--group-id");
                let version = flag_value(&args, "--version")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(1);
                let name = flag_value(&args, "--name");
                let wait_secs = flag_value(&args, "--wait")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                cmd_group_participants(
                    &dir,
                    &old_r,
                    &new_r,
                    gid.as_deref(),
                    version,
                    name.as_deref(),
                    wait_secs,
                )
                .map(|_| 0)
            }
            _ => Err(IMessageError::Protocol(
                "usage: imsg group-participants <old_csv> <new_csv> [--group-id ID] [--version N] [--name N] [--wait N]".into(),
            )),
        },
        "group-photo" => match args.get(2) {
            Some(uri_csv) => {
                let recipients: Vec<String> = uri_csv
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(normalize_handle)
                    .collect();
                let gid = flag_value(&args, "--group-id");
                let version = flag_value(&args, "--version")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(1);
                let wait_secs = flag_value(&args, "--wait")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let mut photo_path = None;
                let mut i = 3;
                while i < args.len() {
                    if matches!(args[i].as_str(), "--group-id" | "--version" | "--wait") {
                        i += 2;
                    } else {
                        photo_path = Some(args[i].as_str());
                        break;
                    }
                }
                cmd_group_photo(&dir, &recipients, gid.as_deref(), version, photo_path, wait_secs)
                    .map(|_| 0)
            }
            None => Err(IMessageError::Protocol(
                "usage: imsg group-photo <u1,u2> [--group-id ID] [--version N] [--wait N] [path]".into(),
            )),
        },
        "react" => match (
            args.get(2),
            args.get(3),
            args.get(4).and_then(|s| s.parse::<i64>().ok()),
        ) {
            (Some(uri), Some(guid), Some(rtype)) => {
                let emoji = flag_value(&args, "--emoji");
                let wait_secs = flag_value(&args, "--wait")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                cmd_courier_react(&dir, &normalize_handle(uri), guid, rtype, emoji.as_deref(), wait_secs)
                    .map(|_| 0)
            }
            _ => Err(IMessageError::Protocol(
                "usage: imsg react <handle> <guid> <type> [--emoji E] [--wait N]".into(),
            )),
        },
        "receipt" => match (args.get(2), args.get(3), args.get(4)) {
            (Some(uri), Some(guid), Some(kind)) => {
                let wait_secs = flag_value(&args, "--wait")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                cmd_courier_receipt(&dir, &normalize_handle(uri), guid, kind, wait_secs).map(|_| 0)
            }
            _ => Err(IMessageError::Protocol(
                "usage: imsg receipt <handle> <guid> <delivered|read|played|saved> [--wait N]".into(),
            )),
        },
        "edit" => match (args.get(2), args.get(3), args.get(4)) {
            (Some(uri), Some(guid), Some(_)) => {
                let text = args[4..].join(" ");
                cmd_courier_edit(&dir, &normalize_handle(uri), guid, &text).map(|_| 0)
            }
            _ => Err(IMessageError::Protocol("usage: imsg edit <handle> <guid> <text>".into())),
        },
        "unsend" => match (args.get(2), args.get(3)) {
            (Some(uri), Some(guid)) => cmd_courier_unsend(&dir, &normalize_handle(uri), guid).map(|_| 0),
            _ => Err(IMessageError::Protocol("usage: imsg unsend <handle> <guid>".into())),
        },
        "typing" => match args.get(2) {
            Some(uri) => {
                let on = args.get(3).map(|s| s != "off").unwrap_or(true);
                cmd_courier_typing(&dir, &normalize_handle(uri), on).map(|_| 0)
            }
            None => Err(IMessageError::Protocol("usage: imsg typing <handle> [on|off]".into())),
        },
        "listen" => {
            let cfg = load_config(&dir);
            let opts = ListenOptions {
                poll_secs: flag_value(&args, "--interval")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(10),
                duration_secs: flag_value(&args, "--duration").and_then(|s| s.parse().ok()),
                auto_renew: args.iter().any(|a| a == "--auto-renew"),
                baa_url: flag_value(&args, "--baa-url")
                    .or_else(|| std::env::var("IMSG_BAA_URL").ok())
                    .or(cfg.baa_url),
                baa_token: resolved_baa_token.clone(),
                baa_cmd: flag_value(&args, "--baa-cmd")
                    .or_else(|| std::env::var("IMSG_BAA_CMD").ok())
                    .or(cfg.baa_cmd),
                download_attachments_dir: flag_value(&args, "--download-attachments")
                    .map(PathBuf::from),
            };
            cmd_listen(&dir, &opts).map(|_| 0)
        }
        "photos" => {
            let deleted = args.iter().any(|a| a == "--deleted");
            cmd_photos(&dir, deleted).map(|_| 0)
        }
        "anisette" => {
            let v3 = args.iter().any(|a| a == "--v3");
            cmd_anisette(&dir, v3).map(|_| 0)
        }
        "icloud" => match args.get(2).map(String::as_str) {
            Some("services") => {
                let as_json = args.iter().any(|a| a == "--json");
                cmd_icloud_services(&dir, as_json).map(|_| 0)
            }
            Some("zones") => {
                let container = flag_value(&args, "--container")
                    .unwrap_or_else(|| "messages".to_string());
                let bundle = flag_value(&args, "--bundle");
                cmd_icloud_zones(&dir, &container, bundle.as_deref()).map(|_| 0)
            }
            Some("keychain") => {
                let zone = flag_value(&args, "--zone")
                    .unwrap_or_else(|| "ProtectedCloudStorage".to_string());
                let tlk = match resolve_ckks_tlk(&args) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("error: {e}");
                        std::process::exit(1);
                    }
                };
                let pcs_only = args.iter().any(|a| a == "--pcs-only");
                let as_json = args.iter().any(|a| a == "--json");
                cmd_icloud_keychain(&dir, &zone, tlk.as_deref(), pcs_only, as_json).map(|_| 0)
            }
            Some("recovery-key") => cmd_icloud_recovery_key(&args).map(|_| 0),
            Some("photos") => {
                let deleted = args.iter().any(|a| a == "--deleted");
                cmd_photos(&dir, deleted).map(|_| 0)
            }
            _ => Err(IMessageError::CloudKit(
                "usage: imsg icloud <services | zones | keychain | recovery-key | photos>".into(),
            )),
        },
        "kt" => match args.get(2).map(String::as_str) {
            Some("inspect") => match args.get(3) {
                Some(uri) => cmd_kt_inspect(&dir, &normalize_handle(uri)).map(|_| 0),
                None => Err(IMessageError::Ids("usage: imsg kt inspect <handle>".into())),
            },
            Some("verify-vrf") => (|| {
                let pk = flag_value(&args, "--pubkey").ok_or_else(|| {
                    IMessageError::Crypto("missing --pubkey <64-hex>".into())
                })?;
                let proof = flag_value(&args, "--proof").ok_or_else(|| {
                    IMessageError::Crypto("missing --proof <160-hex>".into())
                })?;
                let suite = flag_value(&args, "--suite").unwrap_or_else(|| "ell2".into());
                let (alpha, is_hex) = if let Some(ah) = flag_value(&args, "--alpha-hex") {
                    (ah, true)
                } else if let Some(a) = flag_value(&args, "--alpha") {
                    (a, false)
                } else {
                    return Err(IMessageError::Crypto(
                        "missing --alpha <string> or --alpha-hex <hex>".into(),
                    ));
                };
                cmd_kt_verify_vrf(&pk, &alpha, is_hex, &proof, &suite).map(|_| 0)
            })(),
            Some("gossip-decode") => match args.get(3) {
                Some(blob) => cmd_kt_gossip_decode(blob).map(|_| 0),
                None => Err(IMessageError::Crypto(
                    "usage: imsg kt gossip-decode <hex|base64>".into(),
                )),
            },
            _ => Err(IMessageError::Crypto(
                "usage: imsg kt <inspect <handle> | verify-vrf ... | gossip-decode <blob>>".into(),
            )),
        },
        "focus" => match args.get(2).map(String::as_str) {
            Some("encode") => (|| {
                let avail = args.iter().any(|a| a == "--available");
                let dnd = args.iter().any(|a| a == "--dnd");
                if avail == dnd {
                    return Err(IMessageError::Protocol(
                        "usage: imsg focus encode <--available | --dnd> [--mode ID] [--expires SECS] [--channel ID] [--key-hex HEX]".into(),
                    ));
                }
                let mode = flag_value(&args, "--mode");
                let expires = flag_value(&args, "--expires").and_then(|s| s.parse::<u64>().ok());
                let channel = flag_value(&args, "--channel").unwrap_or_else(|| "CH-FOCUS-1".into());
                let key_hex = flag_value(&args, "--key-hex");
                cmd_focus_encode(avail, mode, expires, &channel, key_hex.as_deref()).map(|_| 0)
            })(),
            Some("decode") => (|| {
                let channel = flag_value(&args, "--channel").ok_or_else(|| {
                    IMessageError::Protocol("missing --channel <id>".into())
                })?;
                let key_hex = flag_value(&args, "--key-hex").ok_or_else(|| {
                    IMessageError::Protocol("missing --key-hex <64-hex>".into())
                })?;
                let blob = first_positional_after(&args, 3, &["--channel", "--key-hex"])
                    .ok_or_else(|| {
                        IMessageError::Protocol(
                            "usage: imsg focus decode --channel ID --key-hex HEX <hex|base64>".into(),
                        )
                    })?;
                cmd_focus_decode(&channel, &key_hex, &blob).map(|_| 0)
            })(),
            _ => Err(IMessageError::Protocol(
                "usage: imsg focus <encode | decode> ...".into(),
            )),
        },
        other => {
            eprintln!("unknown command: {other}");
            print_help(&dir);
            std::process::exit(64);
        }
    };

    match result {
        Ok(2) => std::process::exit(2),
        Ok(_) => {}
        Err(e) => {
            eprintln!("error: {}", e);
            std::process::exit(1);
        }
    }
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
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

    #[test]
    fn cli_config_round_trip() {
        let tmp = test_scratch_dir("imsg-cfg-test");
        let cfg = CliConfig {
            apple_id_email: Some("alice@example.com".into()),
            default_handle: Some("mailto:alice@example.com".into()),
            baa_url: None,
            baa_cmd: Some("ssh mac-mini /usr/local/bin/identityservicesd".into()),
        };
        save_config(&tmp, &cfg).unwrap();
        let loaded = load_config(&tmp);
        assert_eq!(loaded.apple_id_email.as_deref(), Some("alice@example.com"));
        assert_eq!(
            loaded.default_handle.as_deref(),
            Some("mailto:alice@example.com")
        );
        assert_eq!(
            loaded.baa_cmd.as_deref(),
            Some("ssh mac-mini /usr/local/bin/identityservicesd")
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn find_self_target_detects_published_vs_missing_token() {
        let id = IdsMessageIdentity::generate().unwrap();
        let pub_id = imsg::messages::IdsPublicIdentity::decode(&id.encode_public()).unwrap();
        let own_token = vec![0xAA; 32];
        let other_token = vec![0xBB; 32];
        let target_other = imsg::messages::DeviceTarget {
            participant: "mailto:alice@example.com".into(),
            push_token: other_token,
            session_token: vec![1, 2, 3],
            identity: pub_id.clone(),
            ngm: None,
            tetra: None,
            capabilities: Default::default(),
            linked_uris: vec![],
        };
        assert!(find_self_target(std::slice::from_ref(&target_other), &own_token).is_none());
        let target_self = imsg::messages::DeviceTarget {
            participant: "mailto:alice@example.com".into(),
            push_token: own_token.clone(),
            session_token: vec![4, 5, 6],
            identity: pub_id,
            ngm: None,
            tetra: None,
            capabilities: Default::default(),
            linked_uris: vec![],
        };
        assert!(find_self_target(&[target_other, target_self], &own_token).is_some());
    }

    #[test]
    fn downloaded_attachments_stay_inside_target_dir() {
        let root = test_scratch_dir("imsg-att-trav");
        let att_dir = root.join("nested").join("inbox");
        std::fs::create_dir_all(&att_dir).unwrap();
        let abs_escape = root.join("abs_escaped").to_string_lossy().into_owned();
        let long_id = "A".repeat(200);
        let long_name = format!("{}.plist", "B".repeat(200));

        let cases: Vec<(&str, &str)> = vec![
            ("../../rel_escaped", "payload.txt"),
            (&abs_escape, "agent.plist"),
            ("..\\..\\win_escaped", "..\\..\\evil.desktop"),
            ("..", ".."),
            (".", "."),
            ("", ""),
            ("///", "///"),
            (&long_id, &long_name),
        ];

        for (i, (raw_id, raw_name)) in cases.iter().enumerate() {
            let mut inner = plist::Dictionary::new();
            inner.insert("r".into(), plist::Value::String((*raw_id).into()));
            inner.insert("t".into(), plist::Value::String(String::new()));
            let msg = imsg::messages::IMMessage::from_inner_dict(
                &inner,
                "FALLBACK",
                "mailto:attacker@example.com",
            )
            .unwrap();

            let saved =
                save_downloaded_attachment(&att_dir, &msg.id, i, raw_name, b"payload").unwrap();
            assert_eq!(
                saved.parent(),
                Some(att_dir.as_path()),
                "attachment escaped att_dir for raw_id={raw_id:?}, raw_name={raw_name:?}: saved at {}",
                saved.display()
            );
            assert_eq!(
                saved.canonicalize().unwrap().parent(),
                Some(att_dir.canonicalize().unwrap().as_path())
            );
            assert_eq!(std::fs::read(&saved).unwrap(), b"payload");
        }

        // Verify nothing was written to root or root/nested outside inbox.
        assert!(!root.join("rel_escaped_0_payload.txt").exists());
        assert!(!root.join("abs_escaped_1_agent.plist").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    fn test_scratch_dir(prefix: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/home/ubuntu".into()))
            .join(".cache")
            .join("imsgd-tests");
        if let Some(parent) = root.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        match std::fs::create_dir(&root) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => panic!("create shared test root {}: {err}", root.display()),
        }
        let dir = root.join(format!("{prefix}-{}-{nanos}-{seq}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    fn temp_cli_dir(prefix: &str) -> PathBuf {
        test_scratch_dir(prefix)
    }

    fn write_valid_client_session(dir: &Path) {
        let body = serde_json::json!({
            "login": {
                "dsid": "123456",
                "adsid": "adsid",
                "idms_token": "idms",
                "pet_token": "pet",
                "session_key": "AQID",
                "cookie": "cookie",
                "service_tokens": {},
                "needs_2fa": false,
                "identity_token": "identity"
            },
            "cloudkit": null
        });
        std::fs::write(dir.join("client.json"), serde_json::to_vec(&body).unwrap()).unwrap();
    }

    #[test]
    fn baa_token_argv_is_rejected() {
        let args = vec![
            "imsg".into(),
            "register".into(),
            "--baa-token".into(),
            "secret".into(),
        ];
        let err = resolve_baa_token(&args).unwrap_err().to_string();
        assert!(err.contains("--baa-token"), "{err}");
        assert!(err.contains("IMSG_BAA_TOKEN"), "{err}");
        assert!(err.contains("--baa-token-file"), "{err}");
    }

    #[test]
    fn baa_token_file_reads_0600_and_trims_newlines() {
        let dir = temp_cli_dir("imsg-baa-token-ok");
        let path = dir.join("token");
        std::fs::write(&path, b"secret-token\r\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let args = vec![
            "imsg".into(),
            "register".into(),
            "--baa-token-file".into(),
            path.to_string_lossy().into_owned(),
        ];
        let token = resolve_baa_token(&args).unwrap();
        assert_eq!(token.as_deref(), Some("secret-token"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn baa_token_file_refuses_0644() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = temp_cli_dir("imsg-baa-token-perm");
        let path = dir.join("token");
        std::fs::write(&path, b"secret-token\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = read_baa_token_file(&path).unwrap_err().to_string();
        assert!(err.contains("0600") || err.contains("group/other"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn save_bytes_0600_sets_private_mode_on_token_files() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = temp_cli_dir("imsg-token-0600");
        let sync = dir.join("sync_token");
        let push = dir.join("push_token.bin");
        save_bytes_0600(&sync, b"sync").unwrap();
        save_bytes_0600(&push, b"push").unwrap();
        assert_eq!(
            std::fs::metadata(&sync).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&push).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn open_private_append_enforces_0600() {
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt as _;
        let dir = temp_cli_dir("imsg-append-0600");

        let fresh = dir.join("fresh.jsonl");
        {
            let mut f = open_private_append(fresh.to_str().unwrap()).unwrap();
            f.write_all(b"one\n").unwrap();
        }
        assert_eq!(
            std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let private = dir.join("private.jsonl");
        std::fs::write(&private, b"existing\n").unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).unwrap();
        {
            let mut f = open_private_append(private.to_str().unwrap()).unwrap();
            f.write_all(b"more\n").unwrap();
        }
        assert_eq!(std::fs::read(&private).unwrap(), b"existing\nmore\n");

        let open_file = dir.join("world.jsonl");
        std::fs::write(&open_file, b"secret\n").unwrap();
        std::fs::set_permissions(&open_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = open_private_append(open_file.to_str().unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("0600") || err.contains("group/other"), "{err}");
        assert_eq!(std::fs::read(&open_file).unwrap(), b"secret\n");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn login_refuses_existing_valid_session() {
        let dir = temp_cli_dir("imsg-login-session");
        write_valid_client_session(&dir);
        AttemptLedger::default().save(&dir).unwrap();
        let err = guard_fresh_login(&dir).unwrap_err().to_string();
        assert!(err.contains("already exists"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn login_failure_cooldown_blocks_retry() {
        let dir = temp_cli_dir("imsg-login-cool");
        let mut ledger = AttemptLedger::default();
        ledger.record_login_failure(now_unix_secs());
        ledger.save(&dir).unwrap();
        let err = guard_fresh_login(&dir).unwrap_err().to_string();
        assert!(err.contains("wait"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn register_force_requires_confirmation_env() {
        let dir = temp_cli_dir("imsg-reg-force");
        let err = guard_register_attempt(&dir, true).unwrap_err().to_string();
        assert!(
            err.contains("approval")
                || err.contains("force")
                || err.contains("IMSG_CONFIRM_FORCE_REGISTER"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn register_failure_cooldown_blocks_retry() {
        let dir = temp_cli_dir("imsg-reg-cool");
        let mut ledger = AttemptLedger::default();
        ledger.record_register_failure(now_unix_secs());
        ledger.save(&dir).unwrap();
        let err = guard_register_attempt(&dir, false).unwrap_err().to_string();
        assert!(err.contains("wait"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn register_serial_slot_cap_is_enforced() {
        let dir = temp_cli_dir("imsg-reg-cap");
        let mut ledger = AttemptLedger::default();
        for i in 0..imsg::store::REGISTER_SERIAL_ATTEMPT_CAP {
            ledger.record_register_attempt("default", 1_000 + i as u64);
        }
        ledger.save(&dir).unwrap();
        let err = guard_register_attempt(&dir, false).unwrap_err().to_string();
        assert!(err.contains("attempt cap"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn write_pending_2fa_session(dir: &Path) {
        let body = serde_json::json!({
            "login": {
                "dsid": "123456",
                "adsid": "adsid",
                "idms_token": "idms",
                "pet_token": "pet",
                "session_key": "AQID",
                "cookie": "cookie",
                "service_tokens": {},
                "needs_2fa": true,
                "identity_token": "identity"
            },
            "cloudkit": null
        });
        std::fs::write(dir.join("client.json"), serde_json::to_vec(&body).unwrap()).unwrap();
    }

    #[test]
    fn twofa_requires_pending_session_and_login_breaker() {
        let dir = temp_cli_dir("imsg-twofa-guard");
        let err = guard_twofa_login(&dir).unwrap_err().to_string();
        assert!(
            err.contains("2FA") || err.contains("pending") || err.contains("twofa"),
            "{err}"
        );

        write_pending_2fa_session(&dir);
        AttemptLedger::default().save(&dir).unwrap();
        guard_twofa_login(&dir).expect("pending 2FA continuation must be allowed");

        let mut cooling = AttemptLedger::default();
        cooling.record_login_failure(now_unix_secs());
        cooling.save(&dir).unwrap();
        let err = guard_twofa_login(&dir).unwrap_err().to_string();
        assert!(err.contains("wait"), "{err}");

        write_valid_client_session(&dir);
        AttemptLedger::default().save(&dir).unwrap();
        let err = guard_twofa_login(&dir).unwrap_err().to_string();
        assert!(
            err.contains("already") || err.contains("2FA") || err.contains("pending"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn initialized_state_fails_closed_when_ledger_is_missing() {
        let dir = temp_cli_dir("imsg-ledger-fail-closed");
        write_valid_client_session(&dir);
        let err = guard_fresh_login(&dir).unwrap_err().to_string();
        assert!(
            err.contains("ledger") || err.contains("missing"),
            "missing ledger after login must refuse: {err}"
        );
        let err = guard_register_attempt(&dir, false).unwrap_err().to_string();
        assert!(
            err.contains("ledger") || err.contains("missing"),
            "missing ledger after login must refuse register: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reusable_environment_overrides_are_ignored() {
        let err = refuse_retired_override_values(true, true, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("no longer honored"), "{err}");
        assert!(err.contains("imsg approve"), "{err}");
        refuse_retired_override_values(false, false, false).unwrap();

        let dir = temp_cli_dir("imsg-approval-relogin");
        write_valid_client_session(&dir);
        AttemptLedger::default().save(&dir).unwrap();
        let err = guard_fresh_login(&dir).unwrap_err().to_string();
        assert!(
            err.contains("already exists") || err.contains("approval"),
            "{err}"
        );

        write_approval_fixture(&dir, ApprovalAction::Relogin, "default");
        guard_fresh_login(&dir).expect("single-use relogin approval must be accepted once");
        let err = guard_fresh_login(&dir).unwrap_err().to_string();
        assert!(
            err.contains("already exists") || err.contains("approval"),
            "consumed approval must not be reusable: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn register_force_requires_single_use_approval_file() {
        let dir = temp_cli_dir("imsg-reg-force-approval");
        let err = guard_register_attempt(&dir, true).unwrap_err().to_string();
        assert!(err.contains("approval") || err.contains("force"), "{err}");
        write_approval_fixture(&dir, ApprovalAction::RegisterForce, "default");
        guard_register_attempt(&dir, true).expect("single-use force approval must be accepted");
        let err = guard_register_attempt(&dir, true).unwrap_err().to_string();
        assert!(
            err.contains("approval") || err.contains("force"),
            "consumed force approval must not be reusable: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn listen_auto_renew_never_calls_cmd_register_with_force() {
        let src = include_str!("imsg.rs")
            .split("mod tests {")
            .next()
            .expect("production source must precede tests");
        let listen = src
            .split("fn cmd_listen(")
            .nth(1)
            .expect("cmd_listen must exist")
            .split("\nfn ")
            .next()
            .unwrap();
        assert!(
            !listen.contains("cmd_register(") && !listen.contains("register_force"),
            "listen --auto-renew must use a dedicated renewal path, never cmd_register"
        );
        assert!(
            listen.contains("run_listen_auto_renew"),
            "listen --auto-renew must call the dedicated renewal function"
        );
        let trait_body = src
            .split("trait Registrar {")
            .nth(1)
            .expect("Registrar trait must exist")
            .split('}')
            .next()
            .unwrap();
        assert!(
            trait_body.contains("fn renew(") && !trait_body.contains("register_force"),
            "auto-renew registrar trait must expose only renew"
        );
        assert_eq!(
            trait_body.matches("fn ").count(),
            1,
            "Registrar must declare only renew: {trait_body}"
        );
        let renew = src
            .split("impl Registrar for ProductionRegistrar")
            .nth(1)
            .expect("ProductionRegistrar must exist")
            .split("\nstruct ")
            .next()
            .unwrap();
        assert!(
            !renew.contains("register_force") && !renew.contains("cmd_register("),
            "ProductionRegistrar must not contain a force-registration path"
        );
        assert!(
            renew.contains("force: false") && renew.contains("renewal: true"),
            "auto-renew must perform a non-force renewal"
        );
        assert!(
            !renew.contains("force: true") && !renew.contains("operator_force: true"),
            "auto-renew must never take the force or operator-force path"
        );
        assert!(
            !renew.contains("cmd_register(") && !renew.contains("register_force"),
            "auto-renew must never call cmd_register"
        );
        let dir = temp_cli_dir("imsg-renew-no-cert");
        AttemptLedger::default().save(&dir).unwrap();
        let err = cmd_renew_registration(&dir, "mailto:a@example.com", None, None, None, true)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("fresh registration") || err.contains("ids_cert"),
            "{err}"
        );
        let ledger = AttemptLedger::load(&dir).unwrap();
        assert!(
            !ledger.register.renew_attempts_by_serial.is_empty(),
            "refused renewal must be recorded"
        );
        let _ = std::fs::remove_dir_all(&dir);

        let force_sites: Vec<_> = src.match_indices("cmd_register(").collect();
        assert_eq!(
            force_sites.len(),
            3,
            "cmd_register must appear only as its definition, the setup call, and the interactive register CLI"
        );
        let register_cli = src
            .split("\"register\" => match flag_value(&args, \"--handle\")")
            .nth(1)
            .expect("interactive register CLI must exist")
            .split("\"zones\" =>")
            .next()
            .unwrap();
        assert!(
            register_cli.contains("let force = args.iter().any(|a| a == \"--force\")")
                && register_cli.contains("cmd_register(")
                && register_cli.contains("force,"),
            "cmd_register(force=true) must be reachable only from the interactive register CLI"
        );
        let setup_register = src
            .split("fn cmd_setup(")
            .nth(1)
            .expect("cmd_setup must exist")
            .split("\nfn ")
            .next()
            .unwrap();
        assert!(
            setup_register.contains("cmd_register(") && !setup_register.contains("--force"),
            "setup registration must not take the force path"
        );
    }

    #[derive(Clone, Copy)]
    enum StubRenewal {
        Succeed,
        Fail,
        RefreshRequired,
    }

    struct StubRegistrar {
        mode: StubRenewal,
        renew_calls: usize,
        refresh_followups: usize,
    }

    impl Registrar for StubRegistrar {
        fn renew(&mut self, _req: &RenewRequest<'_>) -> Result<RenewalSignal> {
            self.renew_calls += 1;
            match self.mode {
                StubRenewal::Succeed => Ok(RenewalSignal::Done),
                StubRenewal::Fail => Err(IMessageError::Ids("stub renewal failed".into())),
                StubRenewal::RefreshRequired => {
                    if self.refresh_followups == 0 {
                        self.refresh_followups += 1;
                        Ok(RenewalSignal::RefreshRequired)
                    } else {
                        Ok(RenewalSignal::Done)
                    }
                }
            }
        }
    }

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else {
            out.push(0x81);
            out.push(body.len() as u8);
        }
        out.extend_from_slice(body);
        out
    }

    fn utc_time(unix: u64) -> Vec<u8> {
        // Minimal UTC conversion for synthetic test certificates.
        let days = unix / 86_400;
        let tod = unix % 86_400;
        let hour = tod / 3600;
        let min = (tod % 3600) / 60;
        let sec = tod % 60;
        let mut year = 1970u64;
        let mut remaining = days;
        loop {
            let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            let year_days = if leap { 366 } else { 365 };
            if remaining < year_days {
                break;
            }
            remaining -= year_days;
            year += 1;
        }
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let month_days = [
            31,
            if leap { 29 } else { 28 },
            31,
            30,
            31,
            30,
            31,
            31,
            30,
            31,
            30,
            31,
        ];
        let mut month = 1u64;
        for dim in month_days {
            if remaining < dim {
                break;
            }
            remaining -= dim;
            month += 1;
        }
        let day = remaining + 1;
        format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            month,
            day,
            hour,
            min,
            sec
        )
        .into_bytes()
    }

    fn synthetic_cert(not_after: u64) -> Vec<u8> {
        let not_before = not_after.saturating_sub(90 * 86_400);
        let mut validity_body = der_tlv(0x17, &utc_time(not_before));
        validity_body.extend(der_tlv(0x17, &utc_time(not_after)));
        let validity = der_tlv(0x30, &validity_body);
        let mut tbs_body = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
        tbs_body.extend(der_tlv(0x02, &[0x01]));
        tbs_body.extend(der_tlv(0x30, &[]));
        tbs_body.extend(der_tlv(0x30, &[]));
        tbs_body.extend(validity);
        der_tlv(0x30, &der_tlv(0x30, &tbs_body))
    }

    fn auto_renew_opts() -> ListenOptions {
        ListenOptions {
            poll_secs: 1,
            duration_secs: Some(1),
            auto_renew: true,
            baa_url: None,
            baa_token: None,
            baa_cmd: None,
            download_attachments_dir: None,
        }
    }

    fn prepare_renew_dir(prefix: &str, cert: Option<&[u8]>, schedule_due: bool) -> PathBuf {
        let dir = temp_cli_dir(prefix);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        AttemptLedger::default().save(&dir).unwrap();
        if let Some(cert) = cert {
            std::fs::write(dir.join("ids_cert.der"), cert).unwrap();
        }
        let mut store = LocalStore::open(&dir).unwrap();
        let now = now_unix_secs();
        let renew_at = if schedule_due {
            now.saturating_sub(1)
        } else {
            now + 86_400
        };
        store.set_registration_schedule(now.saturating_sub(10), renew_at);
        store.save().unwrap();
        dir
    }

    fn drive_auto_renew(
        dir: &Path,
        stub: &mut StubRegistrar,
        refresh_required: bool,
    ) -> (AutoRenewStep, bool) {
        let store = LocalStore::open(dir).unwrap();
        let opts = auto_renew_opts();
        let mut stopped = false;
        let step = run_listen_auto_renew(
            dir,
            "mailto:a@example.com",
            &opts,
            &store,
            stub,
            refresh_required,
            &mut stopped,
        )
        .unwrap();
        (step, stopped)
    }

    #[test]
    fn listen_auto_renew_runtime_never_enters_force() {
        let now = now_unix_secs();

        // a. cert inside the 7-day window renews once and records the ledger slot.
        let inside = synthetic_cert(now + 2 * 86_400);
        let (_, na) = cert_validity_unix(&inside).expect("synthetic cert parses");
        assert!(na <= now + 7 * 86_400, "fixture must be inside the window");
        let dir = prepare_renew_dir("imsg-renew-inside", Some(&inside), true);
        let mut stub = StubRegistrar {
            mode: StubRenewal::Succeed,
            renew_calls: 0,
            refresh_followups: 0,
        };
        let (step, stopped) = drive_auto_renew(&dir, &mut stub, false);
        assert!(step.renewed && !stopped);
        assert_eq!(stub.renew_calls, 1);
        let ledger = AttemptLedger::load(&dir).unwrap();
        assert_eq!(ledger.register.renew_attempts_by_serial["default"].len(), 1);
        assert_eq!(ledger.register.attempts_by_serial["default"].len(), 1);
        assert_eq!(ledger.register.consecutive_failures, 0);
        let _ = std::fs::remove_dir_all(&dir);

        // b. cert outside the window does not call the signer.
        let outside = synthetic_cert(now + 30 * 86_400);
        let dir = prepare_renew_dir("imsg-renew-outside", Some(&outside), true);
        let mut stub = StubRegistrar {
            mode: StubRenewal::Succeed,
            renew_calls: 0,
            refresh_followups: 0,
        };
        let (step, stopped) = drive_auto_renew(&dir, &mut stub, false);
        assert!(!step.renewed && stopped);
        assert_eq!(stub.renew_calls, 0);
        assert!(step.alert.as_deref().unwrap_or("").contains("renewal_due"));
        let ledger = AttemptLedger::load(&dir).unwrap();
        assert!(
            ledger
                .register
                .attempts_by_serial
                .get("default")
                .map(Vec::len)
                .unwrap_or(0)
                == 0,
            "outside-window refusal must not consume a slot"
        );
        assert!(!ledger.register.renew_attempts_by_serial["default"].is_empty());
        let _ = std::fs::remove_dir_all(&dir);

        // c. RegistrationRefreshRequired uses the renew path only.
        let dir = prepare_renew_dir("imsg-renew-refresh", Some(&outside), false);
        let mut stub = StubRegistrar {
            mode: StubRenewal::RefreshRequired,
            renew_calls: 0,
            refresh_followups: 0,
        };
        let (step, stopped) = drive_auto_renew(&dir, &mut stub, true);
        assert!(step.renewed && !stopped);
        assert_eq!(stub.renew_calls, 2);
        let _ = std::fs::remove_dir_all(&dir);

        // d. renewal failure stops, records the ledger, and raises renewal_due.
        let dir = prepare_renew_dir("imsg-renew-fail", Some(&inside), true);
        let mut stub = StubRegistrar {
            mode: StubRenewal::Fail,
            renew_calls: 0,
            refresh_followups: 0,
        };
        let (step, stopped) = drive_auto_renew(&dir, &mut stub, false);
        assert!(!step.renewed && stopped);
        assert_eq!(stub.renew_calls, 1);
        assert!(step.alert.as_deref().unwrap_or("").contains("renewal_due"));
        let ledger = AttemptLedger::load(&dir).unwrap();
        assert_eq!(ledger.register.consecutive_failures, 1);
        assert_eq!(
            ledger.register.attempts_by_serial["default"].len(),
            1,
            "signer-contacted renewal failure must keep the reserved slot spent"
        );
        let store = LocalStore::open(&dir).unwrap();
        let mut stopped = true;
        let blocked = run_listen_auto_renew(
            &dir,
            "mailto:a@example.com",
            &auto_renew_opts(),
            &store,
            &mut stub,
            false,
            &mut stopped,
        )
        .unwrap();
        assert!(!blocked.renewed);
        assert_eq!(stub.renew_calls, 1, "stopped auto-renew must not retry");
        let _ = std::fs::remove_dir_all(&dir);

        // e. missing cert is refused, recorded, and alerted without force.
        let dir = prepare_renew_dir("imsg-renew-missing", None, true);
        let mut stub = StubRegistrar {
            mode: StubRenewal::Succeed,
            renew_calls: 0,
            refresh_followups: 0,
        };
        let (step, stopped) = drive_auto_renew(&dir, &mut stub, false);
        assert!(!step.renewed && stopped);
        assert_eq!(stub.renew_calls, 0);
        assert!(step.alert.as_deref().unwrap_or("").contains("renewal_due"));
        let ledger = AttemptLedger::load(&dir).unwrap();
        assert!(!ledger.register.renew_attempts_by_serial["default"].is_empty());
        assert_eq!(
            ledger
                .register
                .attempts_by_serial
                .get("default")
                .map(Vec::len)
                .unwrap_or(0),
            0,
            "missing-cert refusal must not consume a slot"
        );
        assert_eq!(ledger.register.consecutive_failures, 1);
        let _ = std::fs::remove_dir_all(&dir);

        // f. cooldown refusal happens before the signer and does not consume a slot.
        let dir = prepare_renew_dir("imsg-renew-cooldown", Some(&inside), true);
        let mut ledger = AttemptLedger::load(&dir).unwrap();
        ledger.record_register_failure(now);
        ledger.save(&dir).unwrap();
        let mut stub = StubRegistrar {
            mode: StubRenewal::Succeed,
            renew_calls: 0,
            refresh_followups: 0,
        };
        let (step, stopped) = drive_auto_renew(&dir, &mut stub, false);
        assert!(!step.renewed && stopped);
        assert_eq!(stub.renew_calls, 0);
        let ledger = AttemptLedger::load(&dir).unwrap();
        assert_eq!(
            ledger
                .register
                .attempts_by_serial
                .get("default")
                .map(Vec::len)
                .unwrap_or(0),
            0,
            "cooldown refusal must not consume a slot"
        );
        assert!(!ledger.register.renew_attempts_by_serial["default"].is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn write_approval_fixture(dir: &Path, action: ApprovalAction, serial: &str) {
        let record = serde_json::json!({
            "action": action.as_str(),
            "serial": serial,
            "expires_at_s": now_unix_secs().saturating_add(600),
        });
        let path = dir.join(format!("approval-{}.json", action.as_str()));
        std::fs::write(&path, serde_json::to_vec_pretty(&record).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[test]
    fn setup_relogin_approval_requires_a_terminal() {
        let dir = temp_cli_dir("imsg-setup-approval-tty");
        let err = mint_setup_relogin_approval(&dir, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("imsg approve relogin"), "{err}");
        assert!(
            !dir.join("approval-relogin.json").exists(),
            "non-terminal setup must not mint an approval file"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn approval_file_write_requires_a_terminal() {
        let dir = temp_cli_dir("imsg-approval-write-tty");
        let err = cmd_approve_with_terminal(&dir, "relogin", || false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("imsg approve"), "{err}");
        assert!(
            !dir.join("approval-relogin.json").exists(),
            "non-terminal stdin must not let imsg approve mint an approval file"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_icloud_container_maps_known_aliases_and_custom_ids() {
        assert_eq!(
            resolve_icloud_container("keychain", None),
            (
                "com.apple.security.keychain".into(),
                "com.apple.security.cuttlefish".into()
            )
        );
        assert_eq!(
            resolve_icloud_container("notes", None),
            ("com.apple.Notes".into(), "com.apple.Notes".into())
        );
        assert_eq!(
            resolve_icloud_container("com.apple.Custom", Some("com.apple.MyApp")),
            ("com.apple.Custom".into(), "com.apple.MyApp".into())
        );
    }

    #[test]
    fn generated_recovery_key_has_valid_format_and_normalizes_to_28_chars() {
        let rk = generate_recovery_key_formatted();
        assert_eq!(rk.len(), 34);
        assert_eq!(rk.split('-').count(), 7);
        assert!(rk.split('-').all(|g| g.len() == 4));
        let norm = recover::normalize_recovery_key(&rk);
        assert_eq!(norm.len(), 28);
    }

    #[test]
    fn decode_hex_or_b64_handles_both_encodings() {
        use base64::Engine as _;
        let raw = b"hello world!";
        assert_eq!(decode_hex_or_b64(&hex::encode(raw)).unwrap(), raw);
        assert_eq!(
            decode_hex_or_b64(&base64::engine::general_purpose::STANDARD.encode(raw)).unwrap(),
            raw
        );
    }

    #[test]
    fn first_positional_after_accepts_flags_before_or_after_blob() {
        let a: Vec<String> = [
            "imsg",
            "focus",
            "decode",
            "--channel",
            "CH1",
            "--key-hex",
            "AA",
            "BLOB",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let b: Vec<String> = [
            "imsg",
            "focus",
            "decode",
            "BLOB",
            "--channel",
            "CH1",
            "--key-hex",
            "AA",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            first_positional_after(&a, 3, &["--channel", "--key-hex"]).as_deref(),
            Some("BLOB")
        );
        assert_eq!(
            first_positional_after(&b, 3, &["--channel", "--key-hex"]).as_deref(),
            Some("BLOB")
        );
    }

    #[test]
    fn tlk_hex_argv_is_rejected() {
        let args = vec![
            "imsg".into(),
            "icloud".into(),
            "keychain".into(),
            "--tlk-hex".into(),
            "aa".repeat(32),
        ];
        let err = resolve_ckks_tlk(&args).unwrap_err().to_string();
        assert!(err.contains("--tlk-hex"), "{err}");
        assert!(err.contains("IMSG_CKKS_TLK_HEX"), "{err}");
        assert!(err.contains("--tlk-file"), "{err}");
    }

    #[test]
    fn tlk_file_reads_0600_and_trims_newlines() {
        let dir = temp_cli_dir("imsg-tlk-ok");
        let path = dir.join("tlk");
        std::fs::write(&path, b"abcd\r\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let args = vec![
            "imsg".into(),
            "icloud".into(),
            "keychain".into(),
            "--tlk-file".into(),
            path.to_string_lossy().into_owned(),
        ];
        let tlk = resolve_ckks_tlk(&args).unwrap();
        assert_eq!(tlk.as_deref(), Some("abcd"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn tlk_file_refuses_0644() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = temp_cli_dir("imsg-tlk-perm");
        let path = dir.join("tlk");
        std::fs::write(&path, b"abcd\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = read_private_secret_file(&path, "--tlk-file")
            .unwrap_err()
            .to_string();
        assert!(err.contains("0600") || err.contains("group/other"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kt_inspect_redacts_push_token_and_stays_unverified() {
        let target = imsg::messages::DeviceTarget {
            participant: "mailto:peer@example.com".into(),
            push_token: vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99],
            session_token: vec![],
            identity: imsg::messages::IdsPublicIdentity {
                ec_public: vec![0x04; 65],
                rsa_public_der: vec![0x30; 8],
            },
            ngm: None,
            tetra: None,
            capabilities: imsg::messages::PeerCapabilities {
                kt_version: Some(5),
                ..Default::default()
            },
            linked_uris: vec![],
        };
        let row = kt_inspect_row(&target);
        let token = row["push_token_hex"].as_str().unwrap();
        assert!(token.starts_with("11223344"), "{token}");
        assert!(token.contains("<redacted>"), "{token}");
        assert!(!token.contains("5566778899"), "{token}");
        assert!(row["kt_verified"].is_null());
        let status = row["kt_status"].as_str().unwrap();
        assert!(status.contains("unverified"), "{status}");
        assert!(!status.to_ascii_lowercase().contains("verified: true"));
        assert_eq!(redact_push_token_hex(&[0xaa, 0xbb]), "<redacted>");
    }
}
