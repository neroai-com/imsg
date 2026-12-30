//! Self-contained RFC 8017 EME-OAEP-SHA1 encoding (MGF1-SHA1) used by
//! [`crate::direct`] for NAC RSA-2048 session-request encryption.

use crate::{NacError, Result};
use sha1::{Digest, Sha1};

fn mgf1_sha1(seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len + 20);
    let mut counter: u32 = 0;
    while out.len() < out_len {
        let mut h = Sha1::new();
        h.update(seed);
        h.update(counter.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(out_len);
    out
}

/// RFC 8017 §7.1.1 EME-OAEP-SHA1 encoding with an explicit 20-byte `seed`.
pub fn oaep_sha1_encode(message: &[u8], seed: &[u8], em_len: usize) -> Result<Vec<u8>> {
    const HLEN: usize = 20;
    if seed.len() != HLEN {
        return Err(NacError::Crypto(format!(
            "OAEP-SHA1 seed must be {HLEN} bytes (got {})",
            seed.len()
        )));
    }
    if em_len < 2 * HLEN + 2 {
        return Err(NacError::Crypto("OAEP-SHA1 em_len too small".into()));
    }
    let max_msg = em_len - 2 * HLEN - 2;
    if message.len() > max_msg {
        return Err(NacError::Crypto(format!(
            "OAEP-SHA1 message ({} B) exceeds max ({max_msg} B)",
            message.len()
        )));
    }

    let l_hash: [u8; HLEN] = Sha1::digest([]).into();
    let db_len = em_len - HLEN - 1;
    let ps_len = db_len - HLEN - 1 - message.len();

    let mut db = Vec::with_capacity(db_len);
    db.extend_from_slice(&l_hash);
    db.resize(db.len() + ps_len, 0x00);
    db.push(0x01);
    db.extend_from_slice(message);

    let db_mask = mgf1_sha1(seed, db_len);
    let mut masked_db = vec![0u8; db_len];
    for i in 0..db_len {
        masked_db[i] = db[i] ^ db_mask[i];
    }

    let seed_mask = mgf1_sha1(&masked_db, HLEN);
    let mut masked_seed = [0u8; HLEN];
    for i in 0..HLEN {
        masked_seed[i] = seed[i] ^ seed_mask[i];
    }

    let mut em = Vec::with_capacity(em_len);
    em.push(0x00);
    em.extend_from_slice(&masked_seed);
    em.extend_from_slice(&masked_db);
    Ok(em)
}
