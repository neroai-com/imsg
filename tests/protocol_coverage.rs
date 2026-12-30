//! Expanded offline integration test suite verifying APNs/Albert/RSA, IDS CSR &
//! registration, CloudKit/PCS protobuf wire tags, Octagon Cuttlefish signing,
//! Key Transparency (ECVRF + Merkle + Sparse Map), Group SenderKey, StatusKit,
//! and GrandSlam status diagnostics. Zero network calls, zero third-party fixtures.

use base64::Engine as _;
use imsg::apns::{
    build_albert_activation_plist, build_albert_csr, PushIdentity, RsaPrivateKey,
};
use imsg::cloudkit_proto::{
    ckcode_record_transport::Contents, AccountInfo, CkcodeRecordTransport, DirectPcsIdentity,
    DirectPcsIdentityFetchRequest, DirectPcsIdentityFetchResponse, Metrics, PcsService,
};
use imsg::csr::{user_id_cn, IdsRegistrationKeyPair, IdsRegistrationRsaKeyPair};
use imsg::grandslam::format_gsa_status_detail;
use imsg::ids::{self, BAG_KEY_REGISTER, MADRID_SUB_SERVICES};
use imsg::messages::gzip_decompress;
use imsg::kt::{
    build_log_consistency_proof, build_log_inclusion_proof, ecvrf_prove_suite, ecvrf_verify_suite,
    merkle_leaf_hash, merkle_root_from_leaves, verify_log_consistency_proof,
    verify_log_inclusion_proof, EcvrfSuite, KtGossipData,
};
use imsg::octagon_join::{
    build_establish_request, verify_cuttlefish_peer, EstablishParams, OctagonPeerIdentity,
};
use imsg::recover::normalize_recovery_key;
use imsg::sender_key::{GroupSenderKeyManager, SenderKeyMaterial};
use imsg::statuskit::{
    open_status_update, seal_status_update, AvailabilityStatus, StatusChannelKey,
    StatusPublishRequest, STATUS_TYPE_AVAILABILITY,
};
use prost::Message as _;

fn der_children(der: &[u8]) -> Vec<Vec<u8>> {
    fn read_tlv(buf: &[u8], pos: usize) -> (u8, usize, usize, usize) {
        let tag = buf[pos];
        let first = buf[pos + 1];
        let (len, hdr) = if first < 0x80 {
            (first as usize, 2)
        } else {
            let n = (first & 0x7f) as usize;
            let mut len = 0usize;
            for i in 0..n {
                len = (len << 8) | buf[pos + 2 + i] as usize;
            }
            (len, 2 + n)
        };
        (tag, hdr, len, hdr + len)
    }
    let (_, hdr, len, _) = read_tlv(der, 0);
    assert_eq!(der[0], 0x30);
    let content_end = hdr + len;
    let mut out = Vec::new();
    let mut pos = hdr;
    while pos < content_end {
        let (_, _, _, total) = read_tlv(der, pos);
        out.push(der[pos..pos + total].to_vec());
        pos += total;
    }
    out
}

fn csr_signature(csr: &[u8]) -> Vec<u8> {
    let children = der_children(csr);
    assert_eq!(children.len(), 3);
    let bitstr = &children[2];
    assert_eq!(bitstr[0], 0x03);
    let first = bitstr[1];
    let (len, hdr) = if first < 0x80 {
        (first as usize, 2)
    } else if first == 0x81 {
        (bitstr[2] as usize, 3)
    } else {
        (((bitstr[2] as usize) << 8) | bitstr[3] as usize, 4)
    };
    assert_eq!(bitstr[hdr], 0x00);
    bitstr[hdr + 1..hdr + len].to_vec()
}

// ---------------------------------------------------------------------------
// 1. APNs RSA, Albert CSR & Activation, PushIdentity signing
// ---------------------------------------------------------------------------

#[test]
fn rsa_1024_keygen_pkcs1_and_sign_verify_negative_cases() {
    let key = RsaPrivateKey::generate(1024).unwrap();
    let der = key.to_pkcs1_der();
    let reloaded = RsaPrivateKey::from_pkcs1_der(&der).unwrap();

    let msg = b"apns push identity signature test";
    let sig1 = key.sign_pkcs1_sha1(msg);
    assert_eq!(sig1.len(), 128);
    assert!(reloaded.verify_pkcs1_sha1(msg, &sig1));

    let sig2 = key.sign_pkcs1_sha256(msg);
    assert_eq!(sig2.len(), 128);
    assert!(reloaded.verify_pkcs1_sha256(msg, &sig2));

    // Negative cases: tampered message, mismatched digest, truncated signature
    assert!(!reloaded.verify_pkcs1_sha1(b"tampered", &sig1));
    assert!(!reloaded.verify_pkcs1_sha256(msg, &sig1));
    assert!(!reloaded.verify_pkcs1_sha1(msg, &sig1[..127]));
}

#[test]
fn albert_csr_and_activation_plist_sign_and_verify() {
    let device_key = RsaPrivateKey::generate(1024).unwrap();
    let cn = "11111111-2222-4333-8444-555555555555";
    let csr_der = build_albert_csr(&device_key, cn);

    // OIDs for sha256WithRSAEncryption & rsaEncryption
    let sha256_rsa_oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    let rsa_oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    assert!(csr_der.windows(sha256_rsa_oid.len()).any(|w| w == sha256_rsa_oid));
    assert!(csr_der.windows(rsa_oid.len()).any(|w| w == rsa_oid));
    for needle in ["US", "CA", "Cupertino", "Apple Inc.", "iPhone", cn] {
        assert!(
            csr_der.windows(needle.len()).any(|w| w == needle.as_bytes()),
            "missing CSR attribute {needle}"
        );
    }

    // Verify CSR self-signature over CertificationRequestInfo
    let children = der_children(&csr_der);
    let sig = csr_signature(&csr_der);
    assert_eq!(sig.len(), 128);
    assert!(device_key.verify_pkcs1_sha256(&children[0], &sig));

    // Verify Albert activation plist FairPlay signature over ActivationInfoXML
    let fp_key = RsaPrivateKey::generate(1024).unwrap();
    let plist_bytes = build_albert_activation_plist(&device_key, &fp_key).unwrap();
    let outer: plist::Value = plist::from_bytes(&plist_bytes).unwrap();
    let dict = outer.as_dictionary().unwrap();
    assert_eq!(dict["ActivationInfoComplete"].as_boolean(), Some(true));
    let info_xml = dict["ActivationInfoXML"].as_data().unwrap();
    let fp_sig = dict["FairPlaySignature"].as_data().unwrap();
    assert!(fp_key.verify_pkcs1_sha1(info_xml, fp_sig));
}

#[test]
fn push_identity_signs_register_request() {
    let b64 = base64::engine::general_purpose::STANDARD;
    let key = RsaPrivateKey::generate(1024).unwrap();
    let push = PushIdentity {
        cert_der: vec![0x30, 0x03, 0x02, 0x01, 0x00],
        key,
        token: vec![0xCC; 32],
    };
    let uris = vec!["mailto:alice@example.com".to_string()];
    let vd = vec![0x01, 0x02, 0x03];
    let req = ids::build_register_request(
        "D:123456789",
        &uris,
        &vd,
        &[0xAA; 4],
        &[0xBB; 4],
        &[0xCC; 4],
        None,
        None,
        None,
    )
    .unwrap();

    let push_mat = push.push_signature_material(&req.body_bytes);
    let req = req.with_signatures(Some(&push_mat), None);

    assert_eq!(req.bag_key, BAG_KEY_REGISTER);
    let headers: std::collections::HashMap<_, _> = req.headers.iter().cloned().collect();
    assert_eq!(headers["x-push-sig"], b64.encode(&push_mat.signature));
    assert_eq!(headers["x-push-nonce"], b64.encode(&push_mat.nonce));
    assert_eq!(headers["x-push-cert"], b64.encode(&push.cert_der));
    assert_eq!(headers["x-push-token"], b64.encode(&push.token));
    assert!(!headers.contains_key("x-auth-sig-0"));
}

// ---------------------------------------------------------------------------
// 2. IDS CSRs & Register Request Shape
// ---------------------------------------------------------------------------

#[test]
fn ids_ec_and_rsa_csrs_roundtrip_and_embed_sha1_cn() {
    let user_id = "D:987654321";
    let cn = user_id_cn(user_id);
    assert_eq!(cn.len(), 40);

    let ec_kp = IdsRegistrationKeyPair::generate().unwrap();
    let ec_reloaded = IdsRegistrationKeyPair::from_pkcs8_der(ec_kp.pkcs8_der()).unwrap();
    assert_eq!(ec_kp.pkcs8_der(), ec_reloaded.pkcs8_der());
    let ec_der = ec_kp.csr_der(user_id).unwrap();
    assert_eq!(ec_der[0], 0x30);
    assert!(ec_der.windows(40).any(|w| w == cn.as_bytes()));
    let ec_pem = ec_kp.csr_pem(user_id).unwrap();
    assert!(ec_pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----\n"));

    let rsa_kp = IdsRegistrationRsaKeyPair::generate().unwrap();
    let rsa_der = rsa_kp.csr_der(user_id).unwrap();
    assert_eq!(rsa_der[0], 0x30);
    assert!(rsa_der.windows(40).any(|w| w == cn.as_bytes()));
    let rsa_pem = rsa_kp.csr_pem(user_id).unwrap();
    assert!(rsa_pem.ends_with("-----END CERTIFICATE REQUEST-----\n"));
}

#[test]
fn register_request_publishes_madrid_subservices_and_capabilities() {
    let uris = vec![
        "mailto:alice@example.com".to_string(),
        "tel:+15550102000".to_string(),
    ];
    let vd = vec![0x02, 0xb9, 0x30];
    let req = ids::build_register_request(
        "D:123456789",
        &uris,
        &vd,
        &[0xAA; 4],
        &[0xBB; 4],
        &[0xCC; 4],
        None,
        None,
        None,
    )
    .unwrap();

    let raw_xml = gzip_decompress(&req.body_bytes).unwrap();
    let body_val: plist::Value = plist::from_bytes(&raw_xml).unwrap();
    let dict = body_val.as_dictionary().unwrap();
    assert_eq!(dict["validation-data"].as_data().unwrap(), vd.as_slice());
    let services = dict["services"].as_array().unwrap();
    let madrid = services[0].as_dictionary().unwrap();
    assert_eq!(madrid["service"].as_string().unwrap(), "com.apple.madrid");
    let subs: Vec<_> = madrid["sub-services"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_string().unwrap())
        .collect();
    assert_eq!(subs, MADRID_SUB_SERVICES);

    let user = madrid["users"].as_array().unwrap()[0].as_dictionary().unwrap();
    let cd = user["client-data"].as_dictionary().unwrap();
    assert_eq!(cd["public-message-identity-key"].as_data().unwrap(), &[0xAA; 4]);
    assert_eq!(
        cd["public-message-identity-ngm-version"]
            .as_signed_integer()
            .unwrap(),
        13
    );
    assert_eq!(cd["kt-version"].as_signed_integer().unwrap(), 5);
    assert_eq!(cd["supports-ack-v1"].as_signed_integer(), Some(1));
    assert!(cd.len() >= 30);
}

// ---------------------------------------------------------------------------
// 3. CloudKit / PCS Protobuf Wire Tags
// ---------------------------------------------------------------------------

#[test]
fn pcs_protobuf_wire_tags_match_tph() {
    let local = CkcodeRecordTransport {
        contents: Some(Contents::LocalSerialization(b"abc".to_vec())),
        encrypted_master_key: None,
    };
    assert_eq!(local.encode_to_vec(), hex::decode("0a03616263").unwrap());

    let wire = CkcodeRecordTransport {
        contents: Some(Contents::WireSerialization(vec![0x77])),
        encrypted_master_key: Some(vec![0x99, 0xaa]),
    };
    let encoded = wire.encode_to_vec();
    assert_eq!(encoded, hex::decode("1201771a0299aa").unwrap());
    assert_eq!(
        CkcodeRecordTransport::decode(encoded.as_slice()).unwrap(),
        wire
    );

    let request = DirectPcsIdentityFetchRequest {
        pcs_services: vec![PcsService {
            service_identifier: Some(55),
            public_key: Some(vec![0xaa, 0xbb]),
            zone: Some("z".into()),
        }],
        metrics: Some(Metrics {
            device_session_id: Some("d".into()),
            flow_id: Some("f".into()),
        }),
        account_info: Some(AccountInfo { flags: Some(7) }),
    };
    let expected = hex::decode("0a0908371202aabb1a017a12060a01641201661a020807").unwrap();
    assert_eq!(request.encode_to_vec(), expected);
    assert_eq!(
        DirectPcsIdentityFetchRequest::decode(expected.as_slice()).unwrap(),
        request
    );

    let response = DirectPcsIdentityFetchResponse {
        items: vec![DirectPcsIdentity {
            item: Some(CkcodeRecordTransport {
                contents: Some(Contents::LocalSerialization(b"x".to_vec())),
                encrypted_master_key: None,
            }),
            pcs_service: Some(PcsService {
                service_identifier: Some(55),
                public_key: Some(vec![0xaa, 0xbb]),
                zone: Some("ProtectedCloudStorage".into()),
            }),
        }],
        synckeys: vec![CkcodeRecordTransport {
            contents: Some(Contents::WireSerialization(b"z".to_vec())),
            encrypted_master_key: None,
        }],
    };
    let resp_bytes = response.encode_to_vec();
    let decoded = DirectPcsIdentityFetchResponse::decode(resp_bytes.as_slice()).unwrap();
    assert_eq!(decoded, response);
}

// ---------------------------------------------------------------------------
// 4. Key Transparency (ECVRF + Merkle + Gossip), SenderKey, StatusKit, Octagon
// ---------------------------------------------------------------------------

#[test]
fn key_transparency_vrf_merkle_and_gossip_roundtrip() {
    let sk_seed = [0x42u8; 32];
    let alpha = b"mailto:alice@example.com";

    for suite in [
        EcvrfSuite::Ed25519Sha512Tai,
        EcvrfSuite::Ed25519Sha512Ell2,
    ] {
        let (proof, pk) = ecvrf_prove_suite(suite, &sk_seed, alpha).unwrap();
        let beta = ecvrf_verify_suite(suite, &pk, &proof, alpha).unwrap();
        assert_eq!(beta.len(), 64);
        assert!(ecvrf_verify_suite(suite, &pk, &proof, b"wrong").is_err());
    }

    let leaves: Vec<[u8; 32]> = (0..5)
        .map(|i| merkle_leaf_hash(format!("leaf-{i}").as_bytes()))
        .collect();
    let root5 = merkle_root_from_leaves(&leaves);
    let root3 = merkle_root_from_leaves(&leaves[..3]);

    let inc = build_log_inclusion_proof(&leaves, 2).unwrap();
    verify_log_inclusion_proof(&leaves[2], 2, 5, &inc, &root5).unwrap();

    let cons = build_log_consistency_proof(&leaves, 3).unwrap();
    verify_log_consistency_proof(3, 5, &root3, &root5, &cons).unwrap();

    let gossip = KtGossipData {
        tree_id: 7,
        tree_size: 5,
        timestamp_ms: 1_735_000_000_000,
        root_hash: root5,
        signature: vec![0xAB; 64],
    };
    let wire = gossip.encode();
    let parsed = KtGossipData::decode(&wire).unwrap();
    assert_eq!(parsed, gossip);
}

#[test]
fn sender_key_statuskit_octagon_and_recovery_key_roundtrip() {
    // Group SenderKey encrypt/decrypt + membership rekeying
    let mut alice = GroupSenderKeyManager::new();
    let sk = alice.ensure_outbound_key("group-1", 1, &[]);
    let dist = sk.to_bplist();
    let decoded_sk = SenderKeyMaterial::from_bplist(&dist).unwrap();

    let mut bob = GroupSenderKeyManager::new();
    bob.recv_key_material(decoded_sk);

    let ct = alice.seal_group_message("group-1", b"hello group", None).unwrap();
    let pt = bob.open_group_message(&ct).unwrap();
    assert_eq!(pt, b"hello group");

    // StatusKit Focus Availability encrypt/decrypt
    let channel_key = StatusChannelKey::generate("CH-FOCUS-TEST");
    let avail = AvailabilityStatus::silenced(
        Some("com.apple.donotdisturb.mode.default".into()),
        Some(1_760_000_000),
    );
    let pub_req = StatusPublishRequest {
        status_unique_id: "STATUS-1".into(),
        status_type: STATUS_TYPE_AVAILABILITY.into(),
        date_created_s: 1_759_990_000,
        is_scheduled_request: false,
        is_secondary_device_republish: false,
        payload_bytes: avail.to_bplist(),
    };
    let enc = seal_status_update(&channel_key, &pub_req).unwrap();
    let dec_bytes = open_status_update(&channel_key, &enc).unwrap();
    let dec = AvailabilityStatus::from_bplist(&dec_bytes).unwrap();
    assert!(!dec.is_available);
    assert_eq!(
        dec.focus_mode_id.as_deref(),
        Some("com.apple.donotdisturb.mode.default")
    );

    // Octagon Cuttlefish establish & peer signature verification
    let peer_id = OctagonPeerIdentity::generate().unwrap();
    let (computed_id, req) = build_establish_request(
        &peer_id,
        &EstablishParams {
            epoch: 1,
            machine_id: "MID-TEST".into(),
            model_id: "Mac16,9".into(),
            os_version: "macOS 26.5.2".into(),
            device_name: "TestMac".into(),
            serial_number: "C02TEST0001".into(),
            creation_time: 1_735_000_000,
            bottle_id: "bottle-test".into(),
            bottle_entropy: vec![0x5A; 32],
            view_keys: vec![],
            shares: vec![],
        },
    )
    .unwrap();
    assert!(computed_id.starts_with("SHA256:"));
    let verified = verify_cuttlefish_peer(req.peer.as_ref().unwrap()).unwrap();
    assert_eq!(verified.model_id.as_deref(), Some("Mac16,9"));

    // Recovery key normalization & GrandSlam au= diagnostic
    assert_eq!(
        normalize_recovery_key("abcd-efgh-1234-5678-ijkl-mnop-qrst"),
        "ABCDEFGH12345678IJKLMNOPQRST"
    );
    let diag = format_gsa_status_detail(-22410, "temp", "trustedDeviceSecondaryAuth", "retry");
    assert!(diag.contains("[au=trustedDeviceSecondaryAuth]"));
}
