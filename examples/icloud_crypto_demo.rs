//! Offline demonstration of the non-iMessage Apple cryptographic subsystems
//! shipped inside `imsg`:
//! 1. CloudKit PCS zone + record key wrapping/unwrapping (`pcs`, `pcs_zone`)
//! 2. Octagon Cuttlefish peer identity establishment & verification (`octagon_join`)
//! 3. Key Transparency RFC 9381 ECVRF + RFC 6962 Merkle proofs (`kt`)
//! 4. StatusKit Focus Availability AEAD encryption (`statuskit`)
//!
//! Runs 100% offline with zero credentials or network access:
//! ```bash
//! cargo run --example icloud_crypto_demo
//! ```

use imsg::error::Result;
use imsg::kt::{
    build_log_consistency_proof, build_log_inclusion_proof, ecvrf_prove, ecvrf_verify,
    merkle_leaf_hash, merkle_root_from_leaves, verify_log_consistency_proof,
    verify_log_inclusion_proof,
};
use imsg::octagon_join::{
    build_establish_request, verify_cuttlefish_peer, EstablishParams, OctagonPeerIdentity,
};
use imsg::pcs;
use imsg::statuskit::{
    open_status_update, seal_status_update, AvailabilityStatus, StatusChannelKey,
    StatusPublishRequest, STATUS_TYPE_AVAILABILITY,
};

fn main() -> Result<()> {
    // 1. PCS AES-SIV field encryption/decryption (used across CloudKit records)
    let pcs_key = [0x42u8; 32];
    let pt = b"Encrypted CloudKit record field payload";
    let ct = pcs::encrypt(&pcs_key, pt, b"encryptedData")?;
    let dec = pcs::decrypt(&pcs_key, &ct, b"encryptedData")?;
    assert_eq!(dec, pt);
    println!("[1/4] PCS AES-SIV round-trip OK ({} B -> {} B)", pt.len(), ct.len());

    // 2. Octagon Cuttlefish P-384 peer identity & signature verification
    let peer_identity = OctagonPeerIdentity::generate()?;
    let (peer_id, establish_req) = build_establish_request(
        &peer_identity,
        &EstablishParams {
            epoch: 1,
            machine_id: "MID-EXAMPLE".into(),
            model_id: "Mac16,9".into(),
            os_version: "macOS 26.5.2".into(),
            device_name: "DemoMac".into(),
            serial_number: "C02DEMO0001".into(),
            creation_time: 1_735_000_000,
            bottle_id: "bottle-demo".into(),
            bottle_entropy: vec![0xA5; 32],
            view_keys: vec![],
            shares: vec![],
        },
    )?;
    let verified = verify_cuttlefish_peer(establish_req.peer.as_ref().unwrap())?;
    println!(
        "[2/4] Octagon Cuttlefish peer verified: {} (model={:?})",
        &peer_id[..24],
        verified.model_id
    );

    // 3. Key Transparency ECVRF-ED25519-SHA512-ELL2 + RFC 6962 Merkle proofs
    let (proof, vrf_pk) = ecvrf_prove(&[0x11; 32], b"mailto:alice@example.com")?;
    let beta = ecvrf_verify(&vrf_pk, &proof, b"mailto:alice@example.com")?;
    let leaves: Vec<[u8; 32]> = (0..4)
        .map(|i| merkle_leaf_hash(format!("kt-entry-{i}").as_bytes()))
        .collect();
    let root4 = merkle_root_from_leaves(&leaves);
    let root2 = merkle_root_from_leaves(&leaves[..2]);
    let inc = build_log_inclusion_proof(&leaves, 1)?;
    verify_log_inclusion_proof(&leaves[1], 1, 4, &inc, &root4)?;
    let cons = build_log_consistency_proof(&leaves, 2)?;
    verify_log_consistency_proof(2, 4, &root2, &root4, &cons)?;
    println!(
        "[3/4] Key Transparency ECVRF + Merkle verified (map_index={}..)",
        hex::encode(&beta[..8])
    );

    // 4. StatusKit Focus Availability AEAD round-trip
    let channel = StatusChannelKey::generate("CH-DEMO");
    let dnd = AvailabilityStatus::silenced(
        Some("com.apple.donotdisturb.mode.default".into()),
        Some(1_790_000_000),
    );
    let req = StatusPublishRequest {
        status_unique_id: "STATUS-DEMO-1".into(),
        status_type: STATUS_TYPE_AVAILABILITY.into(),
        date_created_s: 1_789_990_000,
        is_scheduled_request: false,
        is_secondary_device_republish: false,
        payload_bytes: dnd.to_bplist(),
    };
    let sealed = seal_status_update(&channel, &req)?;
    let opened = AvailabilityStatus::from_bplist(&open_status_update(&channel, &sealed)?)?;
    assert_eq!(opened, dnd);
    println!(
        "[4/4] StatusKit Focus sealed & verified (available={}, mode={:?})",
        opened.is_available, opened.focus_mode_id
    );
    Ok(())
}
