//! Minimal headless listener bot example: connects to Apple's APNs courier
//! using a registered `imsg` state directory, prints incoming PQ3/NGM events,
//! and auto-replies to messages prefixed with `/ping`.
//!
//! Run after completing `imsg setup`:
//! ```bash
//! IMSG_HANDLE=mailto:me@example.com cargo run --example listen_bot
//! ```

use imsg::apns::{CourierLifecycle, PushIdentity, RsaPrivateKey};
use imsg::error::{IMessageError, Result};
use imsg::messages::{
    IdSigningKey, IdsMessageIdentity, IMMessage, Messenger, ReceivedEvent, TOPIC_MADRID,
    TOPIC_PRIVATE_IDS,
};
use imsg::ngm::NgmIdentity;
use imsg::store::LocalStore;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

fn main() -> Result<()> {
    let self_handle = std::env::var("IMSG_HANDLE")
        .map_err(|_| IMessageError::Auth("set IMSG_HANDLE=mailto:you@example.com".into()))?;
    let state_dir = match std::env::var("IMSG_STATE_DIR") {
        Ok(p) => PathBuf::from(p),
        Err(_) => LocalStore::default_state_dir()?,
    };

    let push = PushIdentity::load_json(&state_dir.join("push_identity.json"))?
        .ok_or_else(|| IMessageError::Apns("missing push_identity.json; run imsg setup".into()))?;
    let ids_cert = std::fs::read(state_dir.join("ids_cert.der"))?;
    let ids_key = RsaPrivateKey::from_pkcs1_der(&std::fs::read(state_dir.join("ids_key.der"))?)?;
    let msg_id = IdsMessageIdentity::from_der(
        &std::fs::read(state_dir.join("msg_ec.der"))?,
        &std::fs::read(state_dir.join("msg_rsa.der"))?,
    )?;

    let mut lifecycle = CourierLifecycle::new(push.cert_der, push.key, Some(push.token));
    lifecycle.set_topics(&[TOPIC_MADRID.into(), TOPIC_PRIVATE_IDS.into()]);
    let courier = lifecycle.connect()?;

    let mut store = LocalStore::open(&state_dir)?;
    let mut messenger = Messenger::new(courier, msg_id, self_handle.clone())?;
    if let Some(ngm) = NgmIdentity::load_json(&state_dir.join("ngm_identity.json"))? {
        messenger.set_ngm(ngm);
    }
    let _ = store.restore_messenger(&mut messenger);

    let signer = IdSigningKey::Rsa {
        key: &ids_key,
        cert_der: &ids_cert,
    };

    println!("listen_bot connected as {self_handle}; waiting for messages...");
    loop {
        let events = messenger.poll_messages_with_signer(
            Duration::from_secs(10),
            &HashMap::new(),
            Some(&signer),
        )?;
        for ev in events {
            store.apply_event(&ev);
            if let ReceivedEvent::Message {
                msg,
                sender,
                verified,
                ..
            } = ev
            {
                let from = if msg.sender.is_empty() {
                    sender
                } else {
                    msg.sender.clone()
                };
                println!("[msg verified={verified:?}] {from}: {}", msg.text);
                if msg.text.trim() == "/ping" && !from.is_empty() && from != self_handle {
                    let uris = vec![from.clone(), self_handle.clone()];
                    let reply = IMMessage::new_text("pong", uris.clone(), self_handle.clone());
                    messenger.send_with_5032_retry(&reply, &uris, &signer, Duration::from_secs(5))?;
                    println!("[replied] -> {from}: pong");
                }
            }
        }
        store.snapshot_messenger(&messenger)?;
        store.save()?;
    }
}
