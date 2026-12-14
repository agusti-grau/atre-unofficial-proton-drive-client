//! `SyncEngine::download_file` end-to-end against a mock API serving data in
//! the official format: link/revision JSON shaped like go-proton-api and
//! file content produced by gopenpgp (`fixtures/gopenpgp_drive_blocks.json`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use proton_core::api::drive_types::{LinkState, LinkType};
use proton_core::api::{ApiClient, Session};
use proton_core::crypto::{generate_node_keypair, pgp_encrypt};
use proton_core::db::StateDb;
use proton_core::drive::keyring::DriveKeyring;
use proton_core::drive::DriveNode;
use proton_core::sync::SyncEngine;

const SHARE: &str = "share-1";
const ROOT: &str = "root-1";
const FILE: &str = "file-1";
const REV: &str = "rev-1";

fn vector() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/gopenpgp_drive_blocks.json"
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

struct Setup {
    server: MockServer,
    kr: DriveKeyring,
    node: DriveNode,
    plaintext_sha256: String,
}

/// Mount link, revision, addresses and blocks.  `corrupt_block` flips a byte
/// in block 2 (so its Hash no longer matches).
async fn setup(corrupt_block: bool) -> Setup {
    let v = vector();
    let server = MockServer::start().await;

    // Keyring: share → root folder (the file key is NOT pre-unlocked).
    let (addr_key, addr_pass) = generate_node_keypair().unwrap();
    let (share_key, share_pass) = generate_node_keypair().unwrap();
    let (root_key, root_pass) = generate_node_keypair().unwrap();
    let share = proton_core::api::drive_types::Share {
        metadata: proton_core::api::drive_types::ShareMetadata {
            share_id: SHARE.into(),
            link_id: ROOT.into(),
            volume_id: "vol".into(),
            share_type: proton_core::api::drive_types::ShareType::Main,
            state: proton_core::api::drive_types::ShareState::Active,
            flags: proton_core::api::drive_types::ShareFlags::Primary,
            creator: "me@proton.me".into(),
            locked: false,
        },
        address_id: "addr".into(),
        address_key_id: "addr-key".into(),
        key: share_key.clone(),
        passphrase: pgp_encrypt(hex::encode(&share_pass).as_bytes(), &addr_key).unwrap(),
        passphrase_signature: String::new(),
    };
    let mut kr = DriveKeyring::new();
    kr.init_share(&share, &addr_key, hex::encode(&addr_pass).as_bytes())
        .unwrap();
    let root_pass_enc = pgp_encrypt(hex::encode(&root_pass).as_bytes(), &share_key).unwrap();
    kr.unlock_with_parent(ROOT, SHARE, &root_key, &root_pass_enc)
        .unwrap();

    // The file's node key/passphrase come from the gopenpgp vector.
    let node_key = v["NodeKey"].as_str().unwrap().to_string();
    let node_pass_enc =
        pgp_encrypt(v["NodePassphrase"].as_str().unwrap().as_bytes(), &root_key).unwrap();

    let link = json!({
        "Code": 1000,
        "Link": {
            "LinkID": FILE, "ParentLinkID": ROOT, "Type": 2,
            "Name": "-----BEGIN PGP MESSAGE-----", "Hash": "h", "Size": 10, "State": 1,
            "MIMEType": "text/plain", "CreateTime": 1, "ModifyTime": 2, "ExpirationTime": 0,
            "NodeKey": node_key, "NodePassphrase": node_pass_enc, "NodePassphraseSignature": "",
            "FileProperties": {
                "ContentKeyPacket": v["ContentKeyPacket"],
                "ContentKeyPacketSignature": v["ContentKeyPacketSignature"],
                "ActiveRevision": {"ID": REV, "CreateTime": 1, "Size": 10, "State": 1,
                    "ManifestSignature": "", "SignatureEmail": "me@proton.me",
                    "Thumbnail": 0, "ThumbnailHash": ""}
            },
            "FolderProperties": null
        }
    });
    Mock::given(method("GET"))
        .and(path(format!("/drive/shares/{SHARE}/links/{FILE}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(link))
        .mount(&server)
        .await;

    // Blocks served out of order to check sorting by Index.
    let mut blocks = Vec::new();
    for b in v["Blocks"].as_array().unwrap().iter().rev() {
        let idx = b["Index"].as_u64().unwrap();
        let mut data = STANDARD.decode(b["Data"].as_str().unwrap()).unwrap();
        if corrupt_block && idx == 2 {
            let last = data.len() - 1;
            data[last] ^= 0x01;
        }
        let token = format!("token-{idx}");
        Mock::given(method("GET"))
            .and(path(format!("/storage/block-{idx}")))
            .and(header("pm-storage-token", token.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(data))
            .mount(&server)
            .await;
        blocks.push(json!({
            "Index": idx,
            "BareURL": format!("{}/storage/block-{idx}", server.uri()),
            "Token": token,
            "Hash": b["Hash"], "EncSignature": b["EncSignature"],
            "SignatureEmail": "me@proton.me"
        }));
    }
    let revision = json!({
        "Code": 1000,
        "Revision": {"ID": REV, "CreateTime": 1, "Size": 10, "State": 1,
            "ManifestSignature": "", "SignatureEmail": "me@proton.me",
            "Thumbnail": 0, "ThumbnailHash": "", "Blocks": blocks}
    });
    Mock::given(method("GET"))
        .and(path(format!(
            "/drive/shares/{SHARE}/files/{FILE}/revisions/{REV}"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(revision))
        .mount(&server)
        .await;

    // The signer address, with the public key that signed the blocks.
    let addresses = json!({
        "Code": 1000,
        "Addresses": [{"ID": "addr", "Email": "me@proton.me", "Keys": [{
            "ID": "addr-key", "PrivateKey": v["AddressPublicKey"],
            "Primary": 1, "Active": 1, "Flags": 3
        }]}]
    });
    Mock::given(method("GET"))
        .and(path("/core/v4/addresses"))
        .respond_with(ResponseTemplate::new(200).set_body_json(addresses))
        .mount(&server)
        .await;

    let node = DriveNode {
        share_id: SHARE.into(),
        link_id: FILE.into(),
        parent_link_id: Some(ROOT.into()),
        link_type: LinkType::File,
        encrypted_name: "x".into(),
        hash: "h".into(),
        size: 10,
        state: LinkState::Active,
        mime_type: "text/plain".into(),
        create_time: 1,
        modify_time: 2,
        node_key: String::new(),
        node_passphrase: String::new(),
        node_hash_key: String::new(),
    };
    Setup {
        server,
        kr,
        node,
        plaintext_sha256: v["PlaintextSHA256"].as_str().unwrap().into(),
    }
}

fn engine(uri: &str, dir: &Path) -> SyncEngine {
    let api = ApiClient::with_base_url(uri)
        .unwrap()
        .with_session(Session {
            uid: "uid".into(),
            access_token: "at".into(),
            refresh_token: "rt".into(),
            username: "me".into(),
        });
    let db = Arc::new(StateDb::open(&dir.join("db")).unwrap());
    SyncEngine::new(api, db, dir.join("sync"))
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("proton-dl-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("sync")).unwrap();
    d
}

#[tokio::test]
async fn downloads_official_format_file() {
    let s = setup(false).await;
    let dir = tmp("ok");
    let mut eng = engine(&s.server.uri(), &dir);
    let rel = PathBuf::from("hello.txt");

    eng.download_file(&s.node, &rel, &s.kr)
        .await
        .expect("download_file");

    let got = std::fs::read(dir.join("sync").join(&rel)).unwrap();
    assert_eq!(hex::encode(Sha256::digest(&got)), s.plaintext_sha256);
    assert!(!dir.join("sync/hello.protondrive-part").exists());
}

#[tokio::test]
async fn corrupted_block_fails_and_leaves_no_file() {
    let s = setup(true).await;
    let dir = tmp("bad");
    let mut eng = engine(&s.server.uri(), &dir);
    let rel = PathBuf::from("hello.txt");

    let err = eng
        .download_file(&s.node, &rel, &s.kr)
        .await
        .expect_err("corrupted block must fail");
    assert!(err.to_string().contains("hash mismatch"), "{err}");
    assert!(!dir.join("sync").join(&rel).exists());
    assert!(!dir.join("sync/hello.protondrive-part").exists());
}
