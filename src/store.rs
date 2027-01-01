//! Persistent local client store for conversations, deduplicated messages,
//! edit/unsend/reaction/receipt history, attachments, peer target caches,
//! per-zone CloudKit sync tokens, and E2E messaging ratchet state.
//!
//! # Security & Durability
//!
//! - The store directory is created with mode `0700` on Unix.
//! - State files are written atomically via `O_EXCL` (`create_new(true)`) temp
//!   files with mode `0600`, `sync_all`, and atomic rename so crashes never
//!   leave truncated or world-readable state.
//! - Temporary serialized buffers are zeroized after write/read.

use crate::error::{IMessageError, Result};
use crate::ids::IdsServerBag;
use crate::messages::{DeviceTarget, Messenger, PeerCapabilities, ReceivedEvent};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

const STORE_SCHEMA_VERSION: u32 = 1;
const STORE_FILENAME: &str = "store.json";

/// Attachment reference persisted on a [`StoredMessage`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAttachment {
    pub guid: String,
    pub filename: Option<String>,
    pub mime_type: Option<String>,
    pub uti: Option<String>,
    pub mmcs_url: Option<String>,
    pub mmcs_owner: Option<String>,
    pub size: Option<u64>,
    pub local_path: Option<String>,
}

/// Tapback reaction entry attached to a [`StoredMessage`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredReaction {
    pub sender: Option<String>,
    pub reaction_label: String,
    pub part_index: u64,
    pub removed: bool,
    pub timestamp_ns: Option<u64>,
}

/// Edit history entry attached to a [`StoredMessage`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredEdit {
    pub text: String,
    pub part_index: u64,
    pub timestamp_ns: Option<u64>,
}

/// Deduplicated iMessage record persisted in [`LocalStore`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMessage {
    pub guid: String,
    pub chat_id: String,
    pub sender: String,
    pub text: Option<String>,
    pub subject: Option<String>,
    pub timestamp_ns: Option<u64>,
    pub is_from_me: bool,
    pub verified: Option<bool>,
    pub reply_to_guid: Option<String>,
    pub effect_id: Option<String>,
    pub is_audio_message: bool,
    pub attachments: Vec<StoredAttachment>,
    pub reactions: Vec<StoredReaction>,
    pub edits: Vec<StoredEdit>,
    pub unsent: bool,
    pub delivered_by: Vec<String>,
    pub read_by: Vec<String>,
    pub played_by: Vec<String>,
}

/// Conversation / chat thread state persisted in [`LocalStore`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredConversation {
    pub id: String,
    pub display_name: Option<String>,
    pub participants: Vec<String>,
    pub group_version: Option<u64>,
    pub group_photo_guid: Option<String>,
    pub last_message_ns: Option<u64>,
    pub unread_count: u64,
}

/// Serializable contact device metadata cached from IDS queries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredPeerDevice {
    pub participant: String,
    pub push_token_hex: String,
    pub session_token_hex: String,
    pub supports_tetra: bool,
    pub supports_ngm: bool,
    pub capabilities: StoredCapabilities,
    pub linked_uris: Vec<String>,
    pub updated_at_s: u64,
}

/// Serializable copy of [`PeerCapabilities`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCapabilities {
    pub ngm_version: Option<u64>,
    pub ec_version: Option<u64>,
    pub kt_version: Option<u64>,
    pub supports_ack_v1: bool,
    pub supports_emoji_tapbacks: bool,
    pub supports_typing: bool,
    pub supports_certified_delivery: bool,
    pub supports_media_v2: bool,
    pub supports_balloons: bool,
    pub supports_send_later: bool,
}

impl From<&PeerCapabilities> for StoredCapabilities {
    fn from(c: &PeerCapabilities) -> Self {
        Self {
            ngm_version: c.ngm_version,
            ec_version: c.ec_version,
            kt_version: c.kt_version,
            supports_ack_v1: c.supports_ack_v1,
            supports_emoji_tapbacks: c.supports_emoji_tapbacks,
            supports_typing: c.supports_typing,
            supports_certified_delivery: c.supports_certified_delivery,
            supports_media_v2: c.supports_media_v2,
            supports_balloons: c.supports_balloons,
            supports_send_later: c.supports_send_later,
        }
    }
}

/// Serialized E2E messenger ratchet & counter snapshots.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMessengerState {
    pub ec_counters: String,
    pub ec_recv_windows: String,
    pub tetra_sessions: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoreData {
    schema_version: u32,
    conversations: BTreeMap<String, StoredConversation>,
    messages: BTreeMap<String, StoredMessage>,
    /// Per-zone CloudKit sync tokens (zone name -> base64 token bytes).
    sync_tokens_b64: BTreeMap<String, String>,
    /// Cached peer devices keyed by participant URI.
    peer_devices: BTreeMap<String, Vec<StoredPeerDevice>>,
    /// Serialized NGM/Tetra ratchet state.
    messenger_state: Option<StoredMessengerState>,
    /// Cached IDS server bag.
    ids_bag: Option<IdsServerBag>,
    /// Registration renewal timestamps (unix seconds).
    registration_registered_at_s: Option<u64>,
    registration_renew_at_s: Option<u64>,
    /// Persistent conversation `group_id` UUIDs keyed by canonical sorted
    /// participant list so 1:1 and group threads stay unified across restarts.
    #[serde(default)]
    thread_group_ids: BTreeMap<String, String>,
}

impl Default for StoreData {
    fn default() -> Self {
        Self {
            schema_version: STORE_SCHEMA_VERSION,
            conversations: BTreeMap::new(),
            messages: BTreeMap::new(),
            sync_tokens_b64: BTreeMap::new(),
            peer_devices: BTreeMap::new(),
            messenger_state: None,
            ids_bag: None,
            registration_registered_at_s: None,
            registration_renew_at_s: None,
            thread_group_ids: BTreeMap::new(),
        }
    }
}

/// Persistent local store backed by an atomic `0600` JSON file inside a `0700`
/// state directory.
pub struct LocalStore {
    dir: PathBuf,
    data: StoreData,
}

impl LocalStore {
    /// Resolve the default state directory: `LIVE_STATE_DIR`, else
    /// `$XDG_DATA_HOME/imsg`, else `$HOME/.local/share/imsg`. Never defaults
    /// to `/tmp`.
    pub fn default_state_dir() -> Result<PathBuf> {
        if let Ok(explicit) = std::env::var("LIVE_STATE_DIR") {
            if !explicit.trim().is_empty() {
                return Ok(PathBuf::from(explicit));
            }
        }
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            if !xdg.trim().is_empty() {
                return Ok(PathBuf::from(xdg).join("imsg"));
            }
        }
        let home = std::env::var("HOME")
            .map_err(|_| IMessageError::Storage("HOME unset; set LIVE_STATE_DIR".into()))?;
        Ok(PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("imsg"))
    }

    /// Open (or initialize) a [`LocalStore`] in `dir`. Ensures `dir` exists
    /// with mode `0700` on Unix.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        ensure_dir_0700(&dir)?;
        let path = dir.join(STORE_FILENAME);
        let data = match std::fs::read_to_string(&path) {
            Ok(mut raw) => {
                let parsed: StoreData = serde_json::from_str(&raw)
                    .map_err(|e| IMessageError::Storage(format!("store decode: {e}")))?;
                zeroize::Zeroize::zeroize(&mut raw);
                parsed
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => StoreData::default(),
            Err(e) => return Err(IMessageError::Storage(format!("store read: {e}"))),
        };
        Ok(Self { dir, data })
    }

    /// Directory owning this store.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Persist all store state atomically (`0600` temp file + fsync + rename).
    pub fn save(&self) -> Result<()> {
        ensure_dir_0700(&self.dir)?;
        let mut text = serde_json::to_string_pretty(&self.data)
            .map_err(|e| IMessageError::Storage(format!("store encode: {e}")))?;
        let res = write_atomic_0600(&self.dir.join(STORE_FILENAME), text.as_bytes());
        zeroize::Zeroize::zeroize(&mut text);
        res
    }

    /// Insert or update a message (deduplicated by `guid`). Returns `true` if
    /// this was a new message GUID, `false` if it updated/deduplicated an
    /// existing one.
    pub fn upsert_message(&mut self, msg: StoredMessage) -> bool {
        let guid = msg.guid.to_uppercase();
        let is_new = !self.data.messages.contains_key(&guid);
        let chat_id = msg.chat_id.clone();
        let ts = msg.timestamp_ns;
        let is_from_me = msg.is_from_me;
        let sender = msg.sender.clone();

        let conv = self
            .data
            .conversations
            .entry(chat_id.clone())
            .or_insert_with(|| StoredConversation {
                id: chat_id,
                ..Default::default()
            });
        if !sender.is_empty() && !conv.participants.contains(&sender) {
            conv.participants.push(sender);
        }
        if let Some(t) = ts {
            if conv.last_message_ns.map_or(true, |prev| t > prev) {
                conv.last_message_ns = Some(t);
            }
        }
        if is_new && !is_from_me {
            conv.unread_count = conv.unread_count.saturating_add(1);
        }
        let mut stored = msg;
        stored.guid = guid.clone();
        self.data.messages.insert(guid, stored);
        is_new
    }

    /// Apply an incoming [`ReceivedEvent`] from [`Messenger::poll_messages`]
    /// into local conversation/message/receipt state. Returns `true` when the
    /// store mutated.
    pub fn apply_event(&mut self, event: &ReceivedEvent) -> bool {
        match event {
            ReceivedEvent::Message {
                msg,
                sender,
                verified,
                ..
            } => {
                let chat_id = if !msg.group_id.is_empty() && msg.participants.len() > 2 {
                    msg.group_id.clone()
                } else {
                    sender.clone()
                };
                let attachments = msg
                    .attachments
                    .iter()
                    .map(|a| StoredAttachment {
                        guid: a.name.clone(),
                        filename: Some(a.name.clone()),
                        mime_type: a.mime_type.clone(),
                        uti: a.uti_type.clone(),
                        mmcs_url: Some(a.mmcs_url.clone()),
                        mmcs_owner: Some(a.mmcs_owner.clone()),
                        size: Some(a.file_size),
                        local_path: None,
                    })
                    .collect();
                let stored = StoredMessage {
                    guid: msg.id.to_uppercase(),
                    chat_id: chat_id.clone(),
                    sender: sender.clone(),
                    text: if msg.text.is_empty() {
                        None
                    } else {
                        Some(msg.text.clone())
                    },
                    subject: msg.subject.clone(),
                    timestamp_ns: None,
                    is_from_me: false,
                    verified: *verified,
                    reply_to_guid: msg.reply_to_guid.clone(),
                    effect_id: msg.effect.clone(),
                    is_audio_message: msg.is_audio_message,
                    attachments,
                    ..Default::default()
                };
                self.upsert_message(stored);
                if let Some(name) = &msg.group_name {
                    if let Some(conv) = self.data.conversations.get_mut(&chat_id) {
                        conv.display_name = Some(name.clone());
                    }
                }
                if msg.group_version > 0 {
                    if let Some(conv) = self.data.conversations.get_mut(&chat_id) {
                        conv.group_version = Some(msg.group_version);
                    }
                }
                true
            }
            ReceivedEvent::Reaction { payload, meta } => {
                let key = payload.target_guid.to_uppercase();
                if let Some(m) = self.data.messages.get_mut(&key) {
                    m.reactions.push(StoredReaction {
                        sender: meta.sender.clone(),
                        reaction_label: format!("{:?}", payload.reaction),
                        part_index: payload.target_part.unwrap_or(0),
                        removed: !payload.enable,
                        timestamp_ns: meta.timestamp_ns,
                    });
                    return true;
                }
                false
            }
            ReceivedEvent::Edit { payload, meta } => {
                let key = payload.target_guid.to_uppercase();
                if let Some(m) = self.data.messages.get_mut(&key) {
                    m.text = Some(payload.new_text.clone());
                    m.edits.push(StoredEdit {
                        text: payload.new_text.clone(),
                        part_index: payload.part_index,
                        timestamp_ns: meta.timestamp_ns,
                    });
                    return true;
                }
                false
            }
            ReceivedEvent::Unsend { payload, .. } => {
                let key = payload.target_guid.to_uppercase();
                if let Some(m) = self.data.messages.get_mut(&key) {
                    m.unsent = true;
                    m.text = None;
                    return true;
                }
                false
            }
            ReceivedEvent::Rename { payload, meta } => {
                let chat_id = payload
                    .sender_guid
                    .clone()
                    .or_else(|| meta.sender.clone())
                    .unwrap_or_else(|| "group".into());
                let conv = self
                    .data
                    .conversations
                    .entry(chat_id.clone())
                    .or_insert_with(|| StoredConversation {
                        id: chat_id,
                        ..Default::default()
                    });
                conv.display_name = Some(payload.new_name.clone());
                if !payload.participants.is_empty() {
                    conv.participants = payload.participants.clone();
                }
                true
            }
            ReceivedEvent::Participants { payload, meta } => {
                let chat_id = payload
                    .sender_guid
                    .clone()
                    .or_else(|| meta.sender.clone())
                    .unwrap_or_else(|| "group".into());
                let conv = self
                    .data
                    .conversations
                    .entry(chat_id.clone())
                    .or_insert_with(|| StoredConversation {
                        id: chat_id,
                        ..Default::default()
                    });
                conv.participants = payload.new_participants.clone();
                conv.group_version = Some(payload.group_version);
                if let Some(name) = &payload.group_name {
                    conv.display_name = Some(name.clone());
                }
                true
            }
            ReceivedEvent::GroupPhoto { payload, meta } => {
                let chat_id = payload
                    .group_id
                    .clone()
                    .or_else(|| meta.sender.clone())
                    .unwrap_or_else(|| "group".into());
                let conv = self
                    .data
                    .conversations
                    .entry(chat_id.clone())
                    .or_insert_with(|| StoredConversation {
                        id: chat_id,
                        ..Default::default()
                    });
                conv.group_photo_guid = payload.photo.as_ref().map(|p| p.name.clone());
                conv.group_version = Some(payload.group_version);
                true
            }
            ReceivedEvent::Delivered { uuid, sender, .. } => {
                if let Some(u) = uuid {
                    if let Some(m) = self.data.messages.get_mut(&u.to_uppercase()) {
                        let who = sender.clone().unwrap_or_else(|| "peer".into());
                        if !m.delivered_by.contains(&who) {
                            m.delivered_by.push(who);
                        }
                        return true;
                    }
                }
                false
            }
            ReceivedEvent::Read { uuid, sender, .. } => {
                if let Some(u) = uuid {
                    if let Some(m) = self.data.messages.get_mut(&u.to_uppercase()) {
                        let who = sender.clone().unwrap_or_else(|| "peer".into());
                        if !m.read_by.contains(&who) {
                            m.read_by.push(who);
                        }
                        return true;
                    }
                }
                false
            }
            ReceivedEvent::Played { uuid, sender, .. } => {
                if let Some(u) = uuid {
                    if let Some(m) = self.data.messages.get_mut(&u.to_uppercase()) {
                        let who = sender.clone().unwrap_or_else(|| "peer".into());
                        if !m.played_by.contains(&who) {
                            m.played_by.push(who);
                        }
                        return true;
                    }
                }
                false
            }
            _ => false,
        }
    }

    /// List all tracked conversations.
    pub fn conversations(&self) -> Vec<&StoredConversation> {
        self.data.conversations.values().collect()
    }

    /// Look up one message by GUID (case-insensitive).
    pub fn get_message(&self, guid: &str) -> Option<&StoredMessage> {
        self.data.messages.get(&guid.to_uppercase())
    }

    /// Return all messages belonging to `chat_id`, ordered by timestamp then GUID.
    pub fn messages_for_chat(&self, chat_id: &str) -> Vec<&StoredMessage> {
        let mut list: Vec<&StoredMessage> = self
            .data
            .messages
            .values()
            .filter(|m| m.chat_id == chat_id)
            .collect();
        list.sort_by(|a, b| {
            a.timestamp_ns
                .cmp(&b.timestamp_ns)
                .then_with(|| a.guid.cmp(&b.guid))
        });
        list
    }

    /// Total stored message count.
    pub fn message_count(&self) -> usize {
        self.data.messages.len()
    }

    /// Mark a conversation read (resets `unread_count` to 0).
    pub fn mark_chat_read(&mut self, chat_id: &str) {
        if let Some(c) = self.data.conversations.get_mut(chat_id) {
            c.unread_count = 0;
        }
    }

    /// Save a CloudKit zone continuation token.
    pub fn set_sync_token(&mut self, zone_name: &str, token: &[u8]) {
        let b64 = base64::engine::general_purpose::STANDARD.encode(token);
        self.data.sync_tokens_b64.insert(zone_name.to_string(), b64);
    }

    /// Load a previously saved CloudKit zone continuation token.
    pub fn sync_token(&self, zone_name: &str) -> Option<Vec<u8>> {
        self.data
            .sync_tokens_b64
            .get(zone_name)
            .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
    }

    /// Cache resolved IDS device targets for a set of participants.
    pub fn cache_peer_targets(&mut self, targets: &[DeviceTarget], now_s: u64) {
        let mut by_uri: HashMap<String, Vec<StoredPeerDevice>> = HashMap::new();
        for t in targets {
            by_uri
                .entry(t.participant.clone())
                .or_default()
                .push(StoredPeerDevice {
                    participant: t.participant.clone(),
                    push_token_hex: hex::encode(&t.push_token),
                    session_token_hex: hex::encode(&t.session_token),
                    supports_tetra: t.tetra.is_some(),
                    supports_ngm: t.ngm.is_some(),
                    capabilities: StoredCapabilities::from(&t.capabilities),
                    linked_uris: t.linked_uris.clone(),
                    updated_at_s: now_s,
                });
        }
        for (uri, devs) in by_uri {
            self.data.peer_devices.insert(uri, devs);
        }
    }

    /// Return cached peer device summaries for `participant`.
    pub fn cached_peer_devices(&self, participant: &str) -> Option<&[StoredPeerDevice]> {
        self.data.peer_devices.get(participant).map(Vec::as_slice)
    }

    /// Snapshot NGM counters, replay windows, and Tetra sessions from `messenger`.
    pub fn snapshot_messenger(&mut self, messenger: &Messenger) -> Result<()> {
        let tetra_sessions = messenger.dump_tetra_sessions()?;
        self.data.messenger_state = Some(StoredMessengerState {
            ec_counters: messenger.dump_ec_counters(),
            ec_recv_windows: messenger.dump_ec_recv_windows(),
            tetra_sessions,
        });
        Ok(())
    }

    /// Restore previously snapshotted NGM/Tetra ratchet state into `messenger`.
    pub fn restore_messenger(&self, messenger: &mut Messenger) -> Result<bool> {
        let Some(state) = &self.data.messenger_state else {
            return Ok(false);
        };
        messenger.load_ec_counters(&state.ec_counters);
        messenger.load_ec_recv_windows(&state.ec_recv_windows)?;
        if !state.tetra_sessions.is_empty() {
            messenger.load_tetra_sessions(&state.tetra_sessions)?;
        }
        Ok(true)
    }

    /// Cache an `IdsServerBag`.
    pub fn set_ids_bag(&mut self, bag: IdsServerBag) {
        self.data.ids_bag = Some(bag);
    }

    /// Retrieve the cached `IdsServerBag`, if any.
    pub fn ids_bag(&self) -> Option<&IdsServerBag> {
        self.data.ids_bag.as_ref()
    }

    /// Record the IDS registration renewal schedule.
    pub fn set_registration_schedule(&mut self, registered_at_s: u64, renew_at_s: u64) {
        self.data.registration_registered_at_s = Some(registered_at_s);
        self.data.registration_renew_at_s = Some(renew_at_s);
    }

    /// Return `(registered_at_s, renew_at_s)` if persisted.
    pub fn registration_schedule(&self) -> Option<(u64, u64)> {
        Some((
            self.data.registration_registered_at_s?,
            self.data.registration_renew_at_s?,
        ))
    }

    /// Canonical thread key for a set of participant URIs (lowercased,
    /// deduplicated, sorted, comma-joined).
    pub fn thread_key(participants: &[String]) -> String {
        let mut norm: Vec<String> = participants
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect();
        norm.sort();
        norm.dedup();
        norm.join(",")
    }

    /// Return the persistent `group_id` UUID for `participants`, minting and
    /// recording a new uppercase UUIDv4 if this thread has not been seen yet.
    pub fn get_or_create_group_id(&mut self, participants: &[String]) -> String {
        let key = Self::thread_key(participants);
        if let Some(existing) = self.data.thread_group_ids.get(&key) {
            return existing.clone();
        }
        let mut b = [0u8; 16];
        use rand::RngCore as _;
        rand::rngs::OsRng.fill_bytes(&mut b);
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        let uuid = format!(
            "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
        );
        self.data.thread_group_ids.insert(key, uuid.clone());
        uuid
    }

    /// Explicitly associate a `group_id` UUID with a participant set.
    pub fn set_group_id(&mut self, participants: &[String], group_id: &str) {
        let key = Self::thread_key(participants);
        self.data.thread_group_ids.insert(key, group_id.to_string());
    }
}

fn ensure_dir_0700(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        use std::os::unix::fs::PermissionsExt;
        if !dir.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| IMessageError::Storage(format!("create store dir: {e}")))?;
        }
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
            .map_err(|e| IMessageError::Storage(format!("create store dir: {e}")))?;
    }
    Ok(())
}

/// Atomically write `bytes` to `path` with mode `0600` on Unix.
pub fn save_bytes_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_0600(path, bytes)
}

/// `O_NOFOLLOW` for lock, ledger, and approval opens. Numeric so this crate
/// does not need `libc` or `unsafe`. Returns 0 on platforms without the flag.
pub fn unix_nofollow_flag() -> i32 {
    #[cfg(not(unix))]
    {
        return 0;
    }
    #[cfg(unix)]
    {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            0x20000
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        {
            0x100
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )))]
        {
            0
        }
    }
}

fn refuse_symlink(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(IMessageError::Storage(format!(
            "refusing symlink {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(IMessageError::Storage(format!(
            "stat {}: {e}",
            path.display()
        ))),
    }
}

/// Exclusive non-blocking advisory lock on `<state_dir>/.imsg.lock`.
///
/// Held for the lifetime of this guard so two concurrent `imsg` processes
/// cannot mutate PQ3 ratchet or auth state at the same time.
#[derive(Debug)]
pub struct StateDirLock {
    _file: std::fs::File,
}

impl StateDirLock {
    /// Acquire an exclusive lock for `dir`. Fails immediately if another
    /// process already holds the lock.
    pub fn acquire(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref();
        ensure_dir_0700(dir)?;
        let path = dir.join(".imsg.lock");
        refuse_symlink(&path)?;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(unix_nofollow_flag());
        }
        let file = opts.open(&path).map_err(|e| {
            IMessageError::Storage(format!("open state lock {}: {e}", path.display()))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    IMessageError::Storage(format!("chmod state lock {}: {e}", path.display()))
                })?;
        }
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => Err(IMessageError::Storage(format!(
                "state directory {} is locked by another imsg process",
                dir.display()
            ))),
            Err(std::fs::TryLockError::Error(e)) => Err(IMessageError::Storage(format!(
                "state directory lock {}: {e}",
                path.display()
            ))),
        }
    }
}

/// Login attempt counters persisted in `attempt_ledger.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginAttemptRecord {
    /// Unix timestamp of the most recent login attempt.
    #[serde(default)]
    pub last_attempt_s: Option<u64>,
    /// Unix timestamp of the most recent failed login attempt.
    #[serde(default)]
    pub last_failure_s: Option<u64>,
    /// Consecutive failed login attempts since the last success.
    #[serde(default)]
    pub consecutive_failures: u32,
}

/// Registration attempt counters persisted in `attempt_ledger.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterAttemptRecord {
    /// Attempt timestamps keyed by hardware serial (`"default"` if unknown).
    #[serde(default)]
    pub attempts_by_serial: BTreeMap<String, Vec<u64>>,
    /// Renewal timestamps keyed by hardware serial.
    #[serde(default)]
    pub renew_attempts_by_serial: BTreeMap<String, Vec<u64>>,
    /// Unix timestamp of the most recent failed registration attempt.
    #[serde(default)]
    pub last_failure_s: Option<u64>,
    /// Consecutive failed registration attempts since the last success.
    #[serde(default)]
    pub consecutive_failures: u32,
}

/// Persisted circuit-breaker ledger for login and IDS registration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptLedger {
    /// Login attempt history.
    #[serde(default)]
    pub login: LoginAttemptRecord,
    /// Registration attempt history.
    #[serde(default)]
    pub register: RegisterAttemptRecord,
}

/// Cooldown after a failed login or registration attempt.
pub const ATTEMPT_FAILURE_COOLDOWN_SECS: u64 = 60;
/// Maximum recorded registration attempts per hardware serial before refusing.
pub const REGISTER_SERIAL_ATTEMPT_CAP: usize = 8;

impl AttemptLedger {
    const FILENAME: &'static str = "attempt_ledger.json";

    /// Load the ledger from `dir`.
    ///
    /// A missing file is treated as an empty ledger only when the state
    /// directory has never been initialized (`client.json` and `ids_cert.der`
    /// are both absent). After initialization, a missing or corrupt ledger
    /// fails closed so deleting the file cannot reset the circuit breakers.
    pub fn load(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref();
        let path = dir.join(Self::FILENAME);
        refuse_symlink(&path)?;
        match read_nofollow(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| IMessageError::Storage(format!("attempt ledger decode: {e}"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if state_dir_initialized(dir) {
                    Err(IMessageError::Storage(
                        "attempt ledger missing in an initialized state directory; refusing login/register until an operator re-seeds it"
                            .into(),
                    ))
                } else {
                    Ok(Self::default())
                }
            }
            Err(e) => Err(IMessageError::Storage(format!("attempt ledger read: {e}"))),
        }
    }

    /// Persist the ledger atomically at `0600`.
    pub fn save(&self, dir: impl AsRef<Path>) -> Result<()> {
        let dir = dir.as_ref();
        ensure_dir_0700(dir)?;
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| IMessageError::Storage(format!("attempt ledger encode: {e}")))?;
        save_bytes_0600(&dir.join(Self::FILENAME), &bytes)
    }

    /// Refuse login while a failure cooldown is active.
    pub fn check_login_cooldown(&self, now_s: u64) -> Result<()> {
        if let Some(failed_at) = self.login.last_failure_s {
            let elapsed = now_s.saturating_sub(failed_at);
            if elapsed < ATTEMPT_FAILURE_COOLDOWN_SECS {
                let wait = ATTEMPT_FAILURE_COOLDOWN_SECS - elapsed;
                return Err(IMessageError::Auth(format!(
                    "login failed recently; wait {wait}s before retrying to protect Anisette machine IDs"
                )));
            }
        }
        Ok(())
    }

    /// Record a login attempt timestamp.
    pub fn record_login_attempt(&mut self, now_s: u64) {
        self.login.last_attempt_s = Some(now_s);
    }

    /// Record a failed login and start the cooldown.
    pub fn record_login_failure(&mut self, now_s: u64) {
        self.login.last_attempt_s = Some(now_s);
        self.login.last_failure_s = Some(now_s);
        self.login.consecutive_failures = self.login.consecutive_failures.saturating_add(1);
    }

    /// Clear consecutive login failures after a successful login.
    pub fn record_login_success(&mut self, now_s: u64) {
        self.login.last_attempt_s = Some(now_s);
        self.login.consecutive_failures = 0;
    }

    /// Refuse registration while a failure cooldown is active.
    pub fn check_register_cooldown(&self, now_s: u64) -> Result<()> {
        if let Some(failed_at) = self.register.last_failure_s {
            let elapsed = now_s.saturating_sub(failed_at);
            if elapsed < ATTEMPT_FAILURE_COOLDOWN_SECS {
                let wait = ATTEMPT_FAILURE_COOLDOWN_SECS - elapsed;
                return Err(IMessageError::Ids(format!(
                    "registration failed recently; wait {wait}s before retrying to protect Apple's per-serial slot limit"
                )));
            }
        }
        Ok(())
    }

    /// Refuse when this serial already has [`REGISTER_SERIAL_ATTEMPT_CAP`] attempts.
    pub fn check_register_slot_cap(&self, serial: &str, allow_override: bool) -> Result<()> {
        let key = if serial.trim().is_empty() {
            "default"
        } else {
            serial.trim()
        };
        let count = self
            .register
            .attempts_by_serial
            .get(key)
            .map(Vec::len)
            .unwrap_or(0);
        if count >= REGISTER_SERIAL_ATTEMPT_CAP && !allow_override {
            return Err(IMessageError::Ids(format!(
                "registration attempt cap reached for serial {key} ({count} >= {REGISTER_SERIAL_ATTEMPT_CAP}); \
                 refusing to protect Apple's ~10 registrations per serial \
                 (write a single-use operator approval file to override)"
            )));
        }
        Ok(())
    }

    /// Record a renewal attempt. The attempt also occupies a per-serial slot.
    pub fn record_renew_attempt(&mut self, serial: &str, now_s: u64) {
        self.record_register_attempt(serial, now_s);
        self.record_renew_refusal(serial, now_s);
    }

    /// Record a refused renewal. This is an event only and does not consume a slot.
    pub fn record_renew_refusal(&mut self, serial: &str, now_s: u64) {
        let key = if serial.trim().is_empty() {
            "default".to_string()
        } else {
            serial.trim().to_string()
        };
        self.register
            .renew_attempts_by_serial
            .entry(key)
            .or_default()
            .push(now_s);
    }

    /// Record a registration attempt for `serial`.
    pub fn record_register_attempt(&mut self, serial: &str, now_s: u64) {
        let key = if serial.trim().is_empty() {
            "default".to_string()
        } else {
            serial.trim().to_string()
        };
        self.register
            .attempts_by_serial
            .entry(key)
            .or_default()
            .push(now_s);
    }

    /// Record a failed registration and start the cooldown.
    pub fn record_register_failure(&mut self, now_s: u64) {
        self.register.last_failure_s = Some(now_s);
        self.register.consecutive_failures = self.register.consecutive_failures.saturating_add(1);
    }

    /// Clear consecutive registration failures after a successful register.
    pub fn record_register_success(&mut self) {
        self.register.consecutive_failures = 0;
    }
}

/// True when this state directory already holds a login session or IDS cert.
pub fn state_dir_initialized(dir: &Path) -> bool {
    dir.join("client.json").exists() || dir.join("ids_cert.der").exists()
}

/// Single-use operator approval actions for circuit-breaker overrides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalAction {
    Relogin,
    RegisterForce,
    RegisterSlotOverride,
    ReseedLedger,
}

impl ApprovalAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Relogin => "relogin",
            Self::RegisterForce => "register-force",
            Self::RegisterSlotOverride => "register-slot-override",
            Self::ReseedLedger => "reseed-ledger",
        }
    }

    pub fn parse(name: &str) -> Result<Self> {
        match name {
            "relogin" => Ok(Self::Relogin),
            "register-force" => Ok(Self::RegisterForce),
            "register-slot-override" => Ok(Self::RegisterSlotOverride),
            "reseed-ledger" => Ok(Self::ReseedLedger),
            other => Err(IMessageError::Auth(format!(
                "unknown approval action {other:?}; expected relogin, register-force, register-slot-override, or reseed-ledger"
            ))),
        }
    }

    fn filename(self) -> String {
        format!("approval-{}.json", self.as_str())
    }
}

/// Approval files expire 10 minutes after they are written.
pub const APPROVAL_TTL_SECS: u64 = 600;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ApprovalRecord {
    action: String,
    serial: String,
    expires_at_s: u64,
}

/// Write a `0600` single-use approval file into `dir`.
///
/// Refuses unless stdin is a terminal, so piped or scripted input cannot mint
/// an approval. Operators create approvals with interactive `imsg approve`.
/// A pseudo-terminal counts as a terminal; that is the expected limit of a TTY check.
pub fn write_operator_approval(dir: &Path, action: ApprovalAction, serial: &str) -> Result<()> {
    use std::io::IsTerminal;
    write_operator_approval_with_terminal(dir, action, serial, || std::io::stdin().is_terminal())
}

/// Inner approval writer. `is_terminal` is injected so tests can cover both branches.
/// Private to this crate: linking crates cannot supply `|| true`.
fn write_operator_approval_with_terminal(
    dir: &Path,
    action: ApprovalAction,
    serial: &str,
    is_terminal: impl Fn() -> bool,
) -> Result<()> {
    if !is_terminal() {
        return Err(IMessageError::Auth(
            "approval files require an interactive terminal; piped or scripted input cannot mint them. Run `imsg approve` on a terminal"
                .into(),
        ));
    }
    write_operator_approval_file(dir, action, serial)
}

fn write_operator_approval_file(dir: &Path, action: ApprovalAction, serial: &str) -> Result<()> {
    ensure_dir_0700(dir)?;
    let now = unix_now_secs();
    let record = ApprovalRecord {
        action: action.as_str().to_string(),
        serial: normalize_serial(serial),
        expires_at_s: now.saturating_add(APPROVAL_TTL_SECS),
    };
    let bytes = serde_json::to_vec_pretty(&record)
        .map_err(|e| IMessageError::Storage(format!("approval encode: {e}")))?;
    save_bytes_0600(&dir.join(action.filename()), &bytes)
}

/// Consume a matching approval file. The file is claimed by atomic rename,
/// re-validated on the claimed path, then unlinked before the caller proceeds.
pub fn consume_operator_approval(dir: &Path, action: ApprovalAction, serial: &str) -> Result<()> {
    let path = dir.join(action.filename());
    refuse_symlink(&path).map_err(|e| IMessageError::Auth(e.to_string()))?;
    validate_consumed_approval(&path, action, serial)?;
    let consumed = dir.join(format!(
        ".{}.consumed.{}",
        action.filename(),
        std::process::id()
    ));
    std::fs::rename(&path, &consumed).map_err(|e| {
        IMessageError::Auth(format!(
            "missing or unreadable single-use approval file {}: {e}",
            path.display()
        ))
    })?;
    let claimed = validate_consumed_approval(&consumed, action, serial);
    std::fs::remove_file(&consumed).map_err(|e| {
        IMessageError::Storage(format!(
            "unlink consumed approval {}: {e}",
            consumed.display()
        ))
    })?;
    claimed
}

fn validate_consumed_approval(path: &Path, action: ApprovalAction, serial: &str) -> Result<()> {
    let bytes = read_approval_nofollow(path)?;
    let record: ApprovalRecord = serde_json::from_slice(&bytes).map_err(|e| {
        IMessageError::Auth(format!("approval file {} is corrupt: {e}", path.display()))
    })?;
    if record.action != action.as_str() {
        return Err(IMessageError::Auth(format!(
            "approval file action {:?} does not match {}",
            record.action,
            action.as_str()
        )));
    }
    if record.serial != normalize_serial(serial) {
        return Err(IMessageError::Auth(
            "approval file serial does not match this device".into(),
        ));
    }
    let now = unix_now_secs();
    if now > record.expires_at_s {
        return Err(IMessageError::Auth(
            "approval file has expired; create a new one with `imsg approve`".into(),
        ));
    }
    if record.expires_at_s > now.saturating_add(APPROVAL_TTL_SECS) {
        return Err(IMessageError::Auth(
            "approval file expiry is more than 10 minutes away".into(),
        ));
    }
    Ok(())
}

fn read_nofollow(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_nofollow_flag());
    }
    let mut file = opts.open(path)?;
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut bytes)?;
    Ok(bytes)
}

fn normalize_serial(serial: &str) -> String {
    let trimmed = serial.trim();
    if trimmed.is_empty() {
        "default".into()
    } else {
        trimmed.to_string()
    }
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn read_approval_nofollow(path: &Path) -> Result<Vec<u8>> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_nofollow_flag());
    }
    let file = opts.open(path).map_err(|e| {
        IMessageError::Auth(format!(
            "missing or unreadable single-use approval file {}: {e}",
            path.display()
        ))
    })?;
    let meta = file
        .metadata()
        .map_err(|e| IMessageError::Storage(format!("stat approval {}: {e}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o777 != 0o600 {
            return Err(IMessageError::Auth(format!(
                "approval file {} must be 0600 (got {:o})",
                path.display(),
                meta.permissions().mode() & 0o777
            )));
        }
        if !meta.file_type().is_file() {
            return Err(IMessageError::Auth(format!(
                "approval file {} must be a regular file",
                path.display()
            )));
        }
        if meta.uid() != current_uid()? {
            return Err(IMessageError::Auth(format!(
                "approval file {} is not owned by the current user",
                path.display()
            )));
        }
    }
    let mut bytes = Vec::new();
    use std::io::Read;
    (&file)
        .take(4096)
        .read_to_end(&mut bytes)
        .map_err(|e| IMessageError::Storage(format!("read approval {}: {e}", path.display())))?;
    Ok(bytes)
}

#[cfg(unix)]
fn current_uid() -> Result<u32> {
    use std::os::unix::fs::MetadataExt;
    let mut suffix = [0u8; 4];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut suffix);
    let probe = std::env::temp_dir().join(format!(
        "imsg-uid-{}-{}",
        std::process::id(),
        hex::encode(suffix)
    ));
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.open(&probe)
            .map_err(|e| IMessageError::Storage(format!("uid probe: {e}")))?;
    }
    let uid = std::fs::metadata(&probe)
        .map_err(|e| IMessageError::Storage(format!("uid probe stat: {e}")))?
        .uid();
    let _ = std::fs::remove_file(&probe);
    Ok(uid)
}

/// Read a `0600` secret file without following symlinks.
pub fn read_private_nofollow(path: &Path) -> Result<Vec<u8>> {
    refuse_symlink(path)?;
    let bytes = read_nofollow(path)
        .map_err(|e| IMessageError::Storage(format!("read {}: {e}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| IMessageError::Storage(format!("stat {}: {e}", path.display())))?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(IMessageError::Auth(format!(
                "refusing to read {}: mode {:04o} is group/other-accessible; chmod 0600",
                path.display(),
                meta.permissions().mode() & 0o777
            )));
        }
        if meta.uid() != current_uid()? {
            return Err(IMessageError::Auth(format!(
                "refusing to read {}: not owned by the current user",
                path.display()
            )));
        }
    }
    Ok(bytes)
}

fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use rand::RngCore;
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        let mut suffix = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let tmp = path.with_extension(format!(
            "store-{}-{}.tmp",
            std::process::id(),
            hex::encode(suffix)
        ));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| IMessageError::Storage(format!("store open tmp: {e}")))?;
        file.write_all(bytes)
            .map_err(|e| IMessageError::Storage(format!("store write tmp: {e}")))?;
        file.sync_all()
            .map_err(|e| IMessageError::Storage(format!("store sync tmp: {e}")))?;
        std::fs::rename(&tmp, path)
            .map_err(|e| IMessageError::Storage(format!("store rename: {e}")))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)
            .map_err(|e| IMessageError::Storage(format!("store write: {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message_ops::{
        EditPayload, Reaction, ReactionPayload, RenamePayload, UnsendPayload,
    };
    use crate::messages::{EventMeta, IMMessage};

    #[test]
    fn store_persists_events_deduplicates_and_sets_0700_0600() {
        let dir = std::env::temp_dir().join(format!("imsg-localstore-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = LocalStore::open(&dir).unwrap();

        let msg = IMMessage::new_text(
            "hello",
            vec![
                "mailto:alice@example.com".into(),
                "mailto:bob@example.com".into(),
            ],
            "mailto:alice@example.com".into(),
        );
        let ev = ReceivedEvent::Message {
            msg: msg.clone(),
            sender: "mailto:alice@example.com".into(),
            verified: Some(true),
            wants_delivered: true,
        };
        assert!(store.apply_event(&ev));
        // Re-applying same GUID deduplicates (message_count stays 1, unread stays 1)
        assert!(store.apply_event(&ev));
        assert_eq!(store.message_count(), 1);
        assert_eq!(store.conversations()[0].unread_count, 1);

        let meta = EventMeta {
            sender: Some("mailto:bob@example.com".into()),
            uuid: Some("22222222-2222-4222-8222-222222222222".into()),
            timestamp_ns: Some(500),
            verified: Some(true),
        };
        assert!(store.apply_event(&ReceivedEvent::Reaction {
            payload: ReactionPayload {
                target_guid: msg.id.clone(),
                target_part: Some(0),
                target_text: "hello".into(),
                reaction: Reaction::from_index(0, None).unwrap(),
                enable: true,
                participants: vec![],
                after_guid: None,
                sender_guid: None,
                group_name: None,
                sticker_attachment: None,
            },
            meta: meta.clone(),
        }));
        assert!(store.apply_event(&ReceivedEvent::Edit {
            payload: EditPayload {
                target_guid: msg.id.clone(),
                new_text: "hello edited".into(),
                new_html: None,
                part_index: 0,
            },
            meta: meta.clone(),
        }));
        assert!(store.apply_event(&ReceivedEvent::Read {
            uuid: Some(msg.id.clone()),
            sender: Some("mailto:bob@example.com".into()),
            timestamp_ns: Some(600),
        }));
        assert!(store.apply_event(&ReceivedEvent::Rename {
            payload: RenamePayload {
                new_name: "Team".into(),
                old_name: None,
                participants: vec![],
                sender_guid: Some("G1".into()),
            },
            meta: meta.clone(),
        }));

        store.set_sync_token("messageManateeZone", b"tok-123");
        store.set_registration_schedule(1000, 4600);
        store.save().unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dmode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let fmode = std::fs::metadata(dir.join(STORE_FILENAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dmode, 0o700);
            assert_eq!(fmode, 0o600);
        }

        let mut reloaded = LocalStore::open(&dir).unwrap();
        let m = reloaded.get_message(&msg.id).unwrap();
        assert_eq!(m.text.as_deref(), Some("hello edited"));
        assert_eq!(m.edits.len(), 1);
        assert_eq!(m.reactions.len(), 1);
        assert_eq!(m.read_by, vec!["mailto:bob@example.com"]);
        assert_eq!(
            reloaded.sync_token("messageManateeZone").as_deref(),
            Some(&b"tok-123"[..])
        );
        assert_eq!(reloaded.registration_schedule(), Some((1000, 4600)));

        // Unsend clears text and marks unsent
        assert!(reloaded.apply_event(&ReceivedEvent::Unsend {
            payload: UnsendPayload {
                target_guid: msg.id.clone(),
                part_index: 0,
            },
            meta,
        }));
        assert!(reloaded.get_message(&msg.id).unwrap().unsent);
        assert!(reloaded.get_message(&msg.id).unwrap().text.is_none());

        // Persistent group_id is order/case-insensitive and survives reload.
        let gid1 = reloaded.get_or_create_group_id(&[
            "mailto:Bob@Example.com".into(),
            "mailto:alice@example.com".into(),
        ]);
        let gid2 = reloaded.get_or_create_group_id(&[
            "mailto:alice@example.com".into(),
            "mailto:bob@example.com".into(),
        ]);
        assert_eq!(gid1, gid2);
        reloaded.save().unwrap();
        let mut reloaded2 = LocalStore::open(&dir).unwrap();
        assert_eq!(
            reloaded2.get_or_create_group_id(&[
                "mailto:bob@example.com".into(),
                "mailto:alice@example.com".into(),
            ]),
            gid1
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn temp_state_dir(prefix: &str) -> PathBuf {
        let mut suffix = [0u8; 6];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut suffix);
        std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(suffix)))
    }

    #[test]
    fn state_dir_lock_is_exclusive_and_released_on_drop() {
        let dir = temp_state_dir("imsg-lock-test");
        let _ = std::fs::remove_dir_all(&dir);
        let first = StateDirLock::acquire(&dir).unwrap();
        let second = StateDirLock::acquire(&dir);
        assert!(second.is_err(), "second concurrent lock must fail");
        let msg = second.unwrap_err().to_string();
        assert!(
            msg.contains("locked"),
            "lock error should mention the held lock: {msg}"
        );
        drop(first);
        let third = StateDirLock::acquire(&dir).unwrap();
        drop(third);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(".imsg.lock"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn attempt_ledger_round_trip_0600_and_circuit_breakers() {
        let dir = temp_state_dir("imsg-ledger-test");
        let _ = std::fs::remove_dir_all(&dir);
        let mut ledger = AttemptLedger::default();
        ledger.record_login_failure(1_000);
        ledger.record_register_attempt("default", 1_000);
        ledger.record_register_failure(1_000);
        ledger.save(&dir).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("attempt_ledger.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = AttemptLedger::load(&dir).unwrap();
        assert_eq!(loaded.login.consecutive_failures, 1);
        assert!(loaded.check_login_cooldown(1_030).is_err());
        assert!(loaded.check_login_cooldown(1_060).is_ok());
        assert!(loaded.check_register_cooldown(1_030).is_err());
        assert!(loaded.check_register_cooldown(1_060).is_ok());

        let mut capped = AttemptLedger::default();
        for i in 0..REGISTER_SERIAL_ATTEMPT_CAP {
            capped.record_register_attempt("C02TEST", 2_000 + i as u64);
        }
        assert!(capped.check_register_slot_cap("C02TEST", false).is_err());
        assert!(capped.check_register_slot_cap("C02TEST", true).is_ok());
        assert!(capped.check_register_slot_cap("other", false).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn operator_approval_is_single_use_and_expires() {
        let dir = temp_state_dir("imsg-approval-test");
        let _ = std::fs::remove_dir_all(&dir);
        write_operator_approval_file(&dir, ApprovalAction::Relogin, "default").unwrap();
        consume_operator_approval(&dir, ApprovalAction::Relogin, "default").unwrap();
        assert!(consume_operator_approval(&dir, ApprovalAction::Relogin, "default").is_err());
        assert!(
            !dir.join("approval-relogin.json").exists(),
            "consumed approval file must be gone"
        );

        write_operator_approval_file(&dir, ApprovalAction::RegisterForce, "default").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                dir.join("approval-register-force.json"),
                std::fs::Permissions::from_mode(0o644),
            )
            .unwrap();
        }
        assert!(
            consume_operator_approval(&dir, ApprovalAction::RegisterForce, "default").is_err(),
            "group/other-readable approval files must be refused"
        );

        write_operator_approval_file(&dir, ApprovalAction::Relogin, "default").unwrap();
        let path = dir.join("approval-relogin.json");
        let mut record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        record["expires_at_s"] = serde_json::json!(1);
        std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let err = consume_operator_approval(&dir, ApprovalAction::Relogin, "default")
            .unwrap_err()
            .to_string();
        assert!(err.contains("expired"), "{err}");

        write_operator_approval_file(&dir, ApprovalAction::Relogin, "default").unwrap();
        let path = dir.join("approval-relogin.json");
        let mut record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        record["action"] = serde_json::json!("register-force");
        std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let err = consume_operator_approval(&dir, ApprovalAction::Relogin, "default")
            .unwrap_err()
            .to_string();
        assert!(err.contains("action"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn ledger_save_failure_is_returned() {
        let dir = temp_state_dir("imsg-ledger-save-fail");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ledger = AttemptLedger::default();
        ledger.save(&dir).unwrap();
        let ledger_path = dir.join("attempt_ledger.json");
        std::fs::remove_file(&ledger_path).unwrap();
        std::fs::create_dir(&ledger_path).unwrap();
        let err = ledger.save(&dir).unwrap_err().to_string();
        assert!(
            err.contains("store") || err.contains("rename") || err.contains("directory"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_ledger_is_empty_only_before_state_is_initialized() {
        let dir = temp_state_dir("imsg-ledger-missing");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let fresh =
            AttemptLedger::load(&dir).expect("uninitialized dir may start with an empty ledger");
        assert_eq!(fresh, AttemptLedger::default());

        std::fs::write(dir.join("client.json"), b"{}").unwrap();
        let err = AttemptLedger::load(&dir).unwrap_err().to_string();
        assert!(
            err.contains("missing") || err.contains("ledger"),
            "initialized state dir must fail closed on a missing ledger: {err}"
        );

        let _ = std::fs::remove_file(dir.join("client.json"));
        std::fs::write(dir.join("ids_cert.der"), b"cert").unwrap();
        let err = AttemptLedger::load(&dir).unwrap_err().to_string();
        assert!(
            err.contains("missing") || err.contains("ledger"),
            "ids_cert.der without a ledger must fail closed: {err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_ledger_fails_closed() {
        let dir = temp_state_dir("imsg-ledger-corrupt");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("attempt_ledger.json"), b"{not-json").unwrap();
        assert!(AttemptLedger::load(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn state_dir_lock_and_approval_refuse_symlinks() {
        let dir = temp_state_dir("imsg-nofollow");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("elsewhere");
        std::fs::write(&target, b"x").unwrap();
        std::os::unix::fs::symlink(&target, dir.join(".imsg.lock")).unwrap();
        let err = StateDirLock::acquire(&dir).unwrap_err().to_string();
        assert!(err.contains("symlink"), "{err}");
        let _ = std::fs::remove_file(dir.join(".imsg.lock"));

        write_operator_approval_file(&dir, ApprovalAction::Relogin, "OTHER").unwrap();
        let err = consume_operator_approval(&dir, ApprovalAction::Relogin, "default")
            .unwrap_err()
            .to_string();
        assert!(err.contains("serial"), "{err}");

        let link = dir.join("approval-relogin.json");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = consume_operator_approval(&dir, ApprovalAction::Relogin, "default")
            .unwrap_err()
            .to_string();
        assert!(err.contains("symlink"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn renew_attempt_is_recorded_separately() {
        let mut ledger = AttemptLedger::default();
        ledger.record_renew_attempt("default", 42);
        assert_eq!(
            ledger.register.renew_attempts_by_serial["default"],
            vec![42]
        );
        assert_eq!(ledger.register.attempts_by_serial["default"], vec![42]);
    }

    #[test]
    fn approval_write_requires_a_terminal() {
        let dir = temp_state_dir("imsg-approval-tty");
        let _ = std::fs::remove_dir_all(&dir);
        let err =
            write_operator_approval_with_terminal(&dir, ApprovalAction::Relogin, "default", || {
                false
            })
            .unwrap_err()
            .to_string();
        assert!(err.contains("imsg approve"), "{err}");
        assert!(
            !dir.join("approval-relogin.json").exists(),
            "non-terminal stdin must not mint an approval file"
        );

        write_operator_approval_with_terminal(&dir, ApprovalAction::Relogin, "default", || true)
            .expect("terminal stdin must be allowed to mint an approval");
        assert!(
            dir.join("approval-relogin.json").exists(),
            "terminal branch must write the approval file"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn renew_refusal_does_not_consume_a_slot() {
        let mut ledger = AttemptLedger::default();
        ledger.record_renew_refusal("default", 7);
        assert_eq!(ledger.register.renew_attempts_by_serial["default"], vec![7]);
        assert!(ledger
            .register
            .attempts_by_serial
            .get("default")
            .map(Vec::is_empty)
            .unwrap_or(true));
    }
}
