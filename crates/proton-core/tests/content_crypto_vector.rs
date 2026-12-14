//! File-content decryption against a vector produced by gopenpgp (Proton's
//! own OpenPGP library) with the exact calls Proton-API-Bridge uses — see
//! `fixtures/gopenpgp_drive_blocks.go.txt`.

use base64::{engine::general_purpose::STANDARD, Engine};
use proton_core::crypto::{
    decrypt_content_block, decrypt_content_session_key, verify_block_signature,
    verify_content_key_signature,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn vector() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/gopenpgp_drive_blocks.json"
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap()
}

#[test]
fn session_key_matches_gopenpgp() {
    let v = vector();
    let sk = decrypt_content_session_key(
        s(&v, "ContentKeyPacket"),
        s(&v, "NodeKey"),
        s(&v, "NodePassphrase").as_bytes(),
    )
    .expect("session key");
    assert_eq!(hex::encode(sk.key_bytes()), s(&v, "SessionKeyHex"));
}

#[test]
fn content_key_signature_verifies_and_rejects_tampering() {
    let v = vector();
    let sk = decrypt_content_session_key(
        s(&v, "ContentKeyPacket"),
        s(&v, "NodeKey"),
        s(&v, "NodePassphrase").as_bytes(),
    )
    .unwrap();
    verify_content_key_signature(&sk, s(&v, "ContentKeyPacketSignature"), s(&v, "NodeKey"))
        .expect("signature must verify");

    let mut other = sk.clone();
    other.tamper_for_test();
    assert!(verify_content_key_signature(
        &other,
        s(&v, "ContentKeyPacketSignature"),
        s(&v, "NodeKey")
    )
    .is_err());
}

#[test]
fn blocks_decrypt_to_original_plaintext() {
    let v = vector();
    let sk = decrypt_content_session_key(
        s(&v, "ContentKeyPacket"),
        s(&v, "NodeKey"),
        s(&v, "NodePassphrase").as_bytes(),
    )
    .unwrap();
    let mut plain = Vec::new();
    for b in v["Blocks"].as_array().unwrap() {
        let data = STANDARD.decode(s(b, "Data")).unwrap();
        plain.extend(decrypt_content_block(&data, &sk, s(b, "Hash")).expect("block"));
    }
    assert_eq!(
        hex::encode(Sha256::digest(&plain)),
        s(&v, "PlaintextSHA256")
    );
}

#[test]
fn block_hash_mismatch_is_rejected() {
    let v = vector();
    let sk = decrypt_content_session_key(
        s(&v, "ContentKeyPacket"),
        s(&v, "NodeKey"),
        s(&v, "NodePassphrase").as_bytes(),
    )
    .unwrap();
    let b = &v["Blocks"][0];
    let data = STANDARD.decode(s(b, "Data")).unwrap();
    let wrong = STANDARD.encode([0u8; 32]);
    assert!(decrypt_content_block(&data, &sk, &wrong).is_err());
}

#[test]
fn block_signature_verifies_with_address_key() {
    let v = vector();
    let sk = decrypt_content_session_key(
        s(&v, "ContentKeyPacket"),
        s(&v, "NodeKey"),
        s(&v, "NodePassphrase").as_bytes(),
    )
    .unwrap();
    let b = &v["Blocks"][0];
    let data = STANDARD.decode(s(b, "Data")).unwrap();
    let plain = decrypt_content_block(&data, &sk, s(b, "Hash")).unwrap();

    verify_block_signature(
        &plain,
        s(b, "EncSignature"),
        s(&v, "NodeKey"),
        s(&v, "NodePassphrase").as_bytes(),
        &[s(&v, "AddressPublicKey")],
    )
    .expect("block signature must verify");

    assert!(verify_block_signature(
        b"tampered",
        s(b, "EncSignature"),
        s(&v, "NodeKey"),
        s(&v, "NodePassphrase").as_bytes(),
        &[s(&v, "AddressPublicKey")],
    )
    .is_err());
}
