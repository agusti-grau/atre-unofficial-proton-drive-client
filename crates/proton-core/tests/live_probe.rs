//! F0 live probe — READ-ONLY compatibility check against the real Proton API.
//!
//! Answers one question: can this crate download and decrypt a file that was
//! uploaded with an official Proton client?  It never creates, modifies or
//! deletes anything on the account.
//!
//! Setup (use a throwaway account, never your main one):
//! 1. In the Proton Drive web app, upload a small text file to the ROOT
//!    folder, e.g. `f0-probe.txt` (keep it under 4 MB = one block).
//! 2. Locally: `sha256sum f0-probe.txt`
//! 3. Run:
//!
//! ```bash
//! read -rp 'user: ' PROTON_USER; read -rsp 'pass: ' PROTON_PASS; echo
//! export PROTON_USER PROTON_PASS
//! export PROTON_PROBE_FILE=f0-probe.txt PROTON_PROBE_SHA256=<hash>
//! # export PROTON_TOTP=123456   # only if the account has 2FA
//! cargo test -p proton-core --test live_probe -- --ignored --nocapture
//! ```
//!
//! If Proton asks for human verification (API code 9001), the probe prints a
//! verify.proton.me URL and waits for ENTER after you solve it in a browser.
//! That URL contains a short-lived token: do not paste it back.
//!
//! The rest of the output contains only step results, HTTP status codes, JSON field
//! *names*, lengths and the first byte of the encrypted block — no tokens,
//! URLs, keys or file contents — so it is safe to paste back.

use std::io::Cursor;

use base64::{engine::general_purpose::STANDARD, Engine};
use pgp::{Deserializable, Message, SignedSecretKey};
use proton_core::api::ApiClient;
use proton_core::auth::{self, LoginResult};
use proton_core::crypto;
use proton_core::drive::DriveClient;
use serde_json::Value;
use sha2::{Digest, Sha256};

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} not set"))
}

fn keys_of(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut k: Vec<_> = m.keys().cloned().collect();
            k.sort();
            k.join(",")
        }
        other => format!("<{}>", type_name(other)),
    }
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn step(n: &str, ok: bool, detail: impl std::fmt::Display) {
    println!("[F0] {n:<28} {} {detail}", if ok { "PASS" } else { "FAIL" });
}

#[tokio::test]
#[ignore = "requires a real (throwaway) Proton account and network access"]
async fn f0_download_compat_probe() {
    let user = env("PROTON_USER");
    let pass = env("PROTON_PASS");
    let probe_name = env("PROTON_PROBE_FILE");
    let expected = env("PROTON_PROBE_SHA256").to_lowercase();

    // ── 1. Login (reuse the keyring session if there is one) ──────────────
    // Every fresh SRP login counts towards Proton's abuse limits (API 2028),
    // so a successful session is saved and reused across probe runs.
    let saved = proton_core::keyring::load_session()
        .await
        .ok()
        .flatten()
        .filter(|s| s.username == user);
    let session = if let Some(s) = saved {
        step("1 login", true, "(reused keyring session, no SRP)");
        s
    } else {
        let mut result = auth::login(&user, &pass).await;
        if let Err(proton_core::Error::HumanVerification(hv)) = &result {
            println!(
                "[F0] human verification requested: open this URL, solve it, then press ENTER\n\n{}\n",
                auth::hv_url(hv)
            );
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).ok();
            let hv = hv.clone();
            result = auth::login_with_hv(&user, &pass, Some(&hv)).await;
        }
        let session = match result {
            Ok(LoginResult::Success(s)) => s,
            Ok(LoginResult::TwoFactorRequired(client)) => {
                let code = env("PROTON_TOTP");
                auth::complete_2fa(&client, &code)
                    .await
                    .expect("2FA failed")
            }
            Err(e) => {
                step("1 login (SRP)", false, &e);
                panic!("cannot continue without login");
            }
        };
        step("1 login (SRP)", true, "");
        if let Err(e) = proton_core::keyring::save_session(&session).await {
            println!("[F0]   warn: could not save session to keyring: {e}");
        }
        session
    };

    let api = ApiClient::new().unwrap().with_session(session.clone());
    let drive = DriveClient::new(ApiClient::new().unwrap().with_session(session.clone()));

    // ── 2. Key chain + decrypted walk ─────────────────────────────────────
    let (items, kr) = match drive.walk_all_decrypted(&pass).await {
        Ok(r) => r,
        Err(e) => {
            step("2 keyring + name decrypt", false, &e);
            panic!("cannot continue");
        }
    };
    step(
        "2 keyring + name decrypt",
        true,
        format!("{} nodes", items.len()),
    );

    // ── 3. Find probe file ────────────────────────────────────────────────
    let Some((node, _)) = items.iter().find(|(_, n)| n == &probe_name) else {
        step("3 find probe file", false, "not found by decrypted name");
        panic!("probe file missing");
    };
    step("3 find probe file", true, format!("size={}", node.size));

    // ── 4. Typed get_link (exercises current deserialisation) ─────────────
    match api.get_link(&node.share_id, &node.link_id).await {
        Ok(_) => step("4 typed get_link", true, ""),
        Err(e) => step("4 typed get_link", false, &e),
    }

    // Raw link JSON for the fields we need.
    let link_raw: Value = serde_json::from_str(
        &api.raw_get(&format!(
            "/drive/shares/{}/links/{}",
            node.share_id, node.link_id
        ))
        .await
        .unwrap(),
    )
    .unwrap();
    let link = &link_raw["Link"];
    let fp = &link["FileProperties"];
    println!("[F0]   Link keys: {}", keys_of(link));
    println!("[F0]   FileProperties keys: {}", keys_of(fp));
    let ckp_b64 = fp["ContentKeyPacket"].as_str().unwrap_or_default();
    let rev_id = fp["ActiveRevision"]["ID"].as_str().unwrap_or_default();

    // ── 5. Session key via current helper ─────────────────────────────────
    // walk_decrypted() only unlocks FOLDER keys; SyncEngine::sync() relies on
    // that keyring, so record whether the file key is present before fixing it.
    let mut kr = kr;
    let present = kr.get_key(&node.link_id).is_some();
    step("5a file key from walk", present, "(sync() depends on this)");
    if !present {
        let parent = node.parent_link_id.clone().unwrap_or_default();
        if let Err(e) = kr.unlock_with_parent(
            &node.link_id,
            &parent,
            &node.node_key,
            &node.node_passphrase,
        ) {
            step("5a' unlock file key", false, &e);
            panic!("cannot continue");
        }
    }
    let (node_key, node_pass) = kr.get_key(&node.link_id).expect("file node key");
    match crypto::decrypt_session_key(ckp_b64, node_key, node_pass) {
        Ok(k) => step(
            "5 decrypt_session_key()",
            true,
            format!("{} bytes", k.len()),
        ),
        Err(e) => step("5 decrypt_session_key()", false, &e),
    }

    // ── 6. Revision endpoint: /links vs /files ────────────────────────────
    let mut revision: Option<Value> = None;
    for kind in ["links", "files"] {
        let path = format!(
            "/drive/shares/{}/{kind}/{}/revisions/{rev_id}",
            node.share_id, node.link_id
        );
        let v: Value =
            serde_json::from_str(&api.raw_get(&path).await.unwrap()).unwrap_or(Value::Null);
        let code = v["Code"].as_i64().unwrap_or(-1);
        println!("[F0]   GET .../{kind}/.../revisions/... Code={code}");
        if code == 1000 && revision.is_none() {
            revision = Some(v["Revision"].clone());
        }
    }
    let Some(rev) = revision else {
        step("6 get revision", false, "no endpoint returned Code=1000");
        panic!("cannot continue");
    };
    step("6 get revision", true, "");
    println!("[F0]   Revision keys: {}", keys_of(&rev));
    let blocks = rev["Blocks"].as_array().cloned().unwrap_or_default();
    if let Some(b0) = blocks.first() {
        println!("[F0]   Block keys: {}", keys_of(b0));
    }
    match api
        .get_revision(&node.share_id, &node.link_id, rev_id)
        .await
    {
        Ok(_) => step("6b typed get_revision", true, ""),
        Err(e) => step("6b typed get_revision", false, &e),
    }

    // ── 7. Download blocks (URL, or BareURL + pm-storage-token) ───────────
    let http = reqwest::Client::new();
    let mut enc_blocks = Vec::new();
    for b in &blocks {
        let req = if let Some(url) = b["URL"].as_str() {
            http.get(url)
        } else {
            http.get(b["BareURL"].as_str().unwrap_or_default())
                .header("pm-storage-token", b["Token"].as_str().unwrap_or_default())
        };
        let resp = req.send().await.expect("block request");
        let status = resp.status();
        let bytes = resp.bytes().await.unwrap().to_vec();
        if !status.is_success() {
            step("7 download block", false, format!("HTTP {status}"));
            panic!("cannot continue");
        }
        // Verify the server-advertised Hash (base64 SHA-256 of ciphertext).
        let h = STANDARD.encode(Sha256::digest(&bytes));
        let hash_ok = b["Hash"].as_str() == Some(h.as_str());
        println!(
            "[F0]   block idx={} len={} first_byte=0x{:02x} hash_matches={hash_ok}",
            b["Index"],
            bytes.len(),
            bytes.first().copied().unwrap_or(0)
        );
        enc_blocks.push((b["Index"].as_u64().unwrap_or(0) as u32, bytes));
    }
    step(
        "7 download blocks",
        true,
        format!("{} blocks", enc_blocks.len()),
    );

    // ── 8a. Current approach: AES-256-CBC with derived IV ─────────────────
    let result_a = crypto::decrypt_session_key(ckp_b64, node_key, node_pass).and_then(|sk| {
        let mut out = Vec::new();
        for (idx, enc) in &enc_blocks {
            out.extend(crypto::decrypt_block(enc, &sk, *idx)?);
        }
        Ok(out)
    });
    match result_a {
        Ok(pt) => {
            let got = hex::encode(Sha256::digest(&pt));
            step(
                "8a AES-CBC (current code)",
                got == expected,
                format!("sha256={got}"),
            );
        }
        Err(e) => step("8a AES-CBC (current code)", false, &e),
    }

    // ── 8b. OpenPGP approach: PKESK ‖ SEIPD per block ─────────────────────
    let result_b = (|| -> Result<Vec<u8>, String> {
        let pkesk = STANDARD.decode(ckp_b64).map_err(|e| e.to_string())?;
        let (key, _) = SignedSecretKey::from_armor_single(Cursor::new(node_key.as_bytes()))
            .map_err(|e| e.to_string())?;
        let pw = String::from_utf8_lossy(node_pass).into_owned();
        let mut out = Vec::new();
        for (_, enc) in &enc_blocks {
            let mut msg_bytes = pkesk.clone();
            msg_bytes.extend_from_slice(enc);
            let msg = Message::from_bytes(Cursor::new(msg_bytes)).map_err(|e| e.to_string())?;
            let (dec, _) = msg
                .decrypt(|| pw.clone(), &[&key])
                .map_err(|e| e.to_string())?;
            out.extend(
                dec.get_content()
                    .map_err(|e| e.to_string())?
                    .ok_or("no content")?,
            );
        }
        Ok(out)
    })();
    match result_b {
        Ok(pt) => {
            let got = hex::encode(Sha256::digest(&pt));
            step("8b OpenPGP SEIPD", got == expected, format!("sha256={got}"));
        }
        Err(e) => step("8b OpenPGP SEIPD", false, e),
    }

    println!("[F0] expected sha256={expected}");
}
