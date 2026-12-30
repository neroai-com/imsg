//! Standalone ClearADI Anisette example (zero Apple binaries, zero emulators).
//!
//! By default this runs an offline demonstration using a synthetic provisioned
//! state to show how `DirectAnisette` mints per-request `X-Apple-I-MD` /
//! `X-Apple-I-MD-M` headers. Pass `--state-dir <DIR>` to read a live
//! `device.json` + `direct-state.json` provisioned via `imsg provision` or
//! `clearadi-server provision`.
//!
//! ```bash
//! cargo run --example anisette_only
//! cargo run --example anisette_only -- --state-dir ~/.local/share/imsg
//! ```

use imsg::adi_provision::DirectProvisioned;
use imsg::anisette::{AnisetteConfig, AnisetteProvider, DirectAnisette};
use imsg::error::{IMessageError, Result};
use std::path::PathBuf;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let state_dir = args
        .windows(2)
        .find(|w| w[0] == "--state-dir")
        .map(|w| PathBuf::from(&w[1]));

    let mut provider = if let Some(dir) = state_dir {
        let dev: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(
            dir.join("device.json"),
        )?)
        .map_err(|e| IMessageError::Storage(format!("parse device.json: {e}")))?;
        let text = |k: &str| dev[k].as_str().unwrap_or_default().to_string();
        let cfg = AnisetteConfig {
            adi_identifier: text("adi_identifier"),
            ds_id: -2,
            routing_info: text("rinfo"),
            local_user_uuid: text("local_user_uuid"),
            device_id: text("unique_device_id"),
            serial_number: String::new(),
            timezone: "UTC".into(),
            locale: "en_US".into(),
            client_info: text("server_friendly_description"),
        };
        DirectAnisette::load_state(&dir.join("direct-state.json"), cfg)?
            .ok_or_else(|| IMessageError::Anisette("missing direct-state.json".into()))?
    } else {
        // Offline synthetic ClearADI state (for testing & API demonstration)
        let cfg = AnisetteConfig {
            adi_identifier: "0102030405060708".into(),
            ds_id: -2,
            routing_info: "17106176".into(),
            local_user_uuid: "AA".repeat(32),
            device_id: "11111111-2222-4333-8444-555555555555".into(),
            serial_number: String::new(),
            timezone: "UTC".into(),
            locale: "en_US".into(),
            client_info: "<Mac16,9> <macOS;26.5.2;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
                .into(),
        };
        let prov = DirectProvisioned {
            metadata: vec![0x11; 16],
            client_secret: [0x22; 32],
            mid: [0x33; 60],
            rinfo: "17106176".into(),
        };
        DirectAnisette::new(cfg, prov)
    };

    let data = provider.get_data()?;
    println!("X-Apple-I-MD       = {}", data.one_time_password);
    println!("X-Apple-I-MD-M     = {}", data.machine_id);
    println!("X-Apple-I-MD-RINFO = {}", data.routing_info_decimal());
    println!("X-Apple-I-MD-LU    = {}", data.local_user_uuid);
    println!("X-Mme-Device-Id    = {}", data.device_id);
    println!("X-Apple-I-Client-Time = {}", data.client_time);
    Ok(())
}
