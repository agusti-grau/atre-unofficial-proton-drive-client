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
//! The rest of the output contains only step results, API codes, JSON field
//! *names*, counts and hashes — no tokens, URLs, keys or file contents — so
//! it is safe to paste back.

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

    // ── 4. Raw shapes (field names only) for anything that fails below ────
    let link_raw: Value = serde_json::from_str(
        &api.raw_get(&format!(
            "/drive/shares/{}/links/{}",
            node.share_id, node.link_id
        ))
        .await
        .unwrap(),
    )
    .unwrap_or(Value::Null);
    println!("[F0]   Link keys: {}", keys_of(&link_raw["Link"]));
    println!(
        "[F0]   FileProperties keys: {}",
        keys_of(&link_raw["Link"]["FileProperties"])
    );
    let rev_id = link_raw["Link"]["FileProperties"]["ActiveRevision"]["ID"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let rev_raw: Value = serde_json::from_str(
        &api.raw_get(&format!(
            "/drive/shares/{}/files/{}/revisions/{rev_id}",
            node.share_id, node.link_id
        ))
        .await
        .unwrap(),
    )
    .unwrap_or(Value::Null);
    println!(
        "[F0]   GET .../files/.../revisions/... Code={}",
        rev_raw["Code"]
    );
    println!("[F0]   Revision keys: {}", keys_of(&rev_raw["Revision"]));
    println!(
        "[F0]   Block keys: {}",
        keys_of(&rev_raw["Revision"]["Blocks"][0])
    );

    // ── 5. Typed API calls used by the download path ──────────────────────
    let link = match api.get_link(&node.share_id, &node.link_id).await {
        Ok(l) => {
            step("5a typed get_link", true, "");
            l
        }
        Err(e) => {
            step("5a typed get_link", false, &e);
            panic!("cannot continue");
        }
    };
    match api
        .get_revision(&node.share_id, &node.link_id, &rev_id)
        .await
    {
        Ok(r) => step(
            "5b typed get_revision",
            true,
            format!("{} blocks", r.blocks.len()),
        ),
        Err(e) => step("5b typed get_revision", false, &e),
    }

    // ── 6. Session key + its signature ────────────────────────────────────
    let parent = link.parent_link_id.clone().unwrap_or_default();
    let (nk, np) = kr
        .key_or_unlock(
            &node.link_id,
            &parent,
            &link.node_key,
            &link.node_passphrase,
        )
        .expect("file node key");
    let fp = link.file_properties.clone().expect("file properties");
    match crypto::decrypt_content_session_key(&fp.content_key_packet, &nk, &np) {
        Ok(sk) => {
            step("6a content session key", true, "");
            match crypto::verify_content_key_signature(&sk, &fp.content_key_packet_signature, &nk) {
                Ok(()) => step("6b content key signature", true, ""),
                Err(e) => step("6b content key signature", false, &e),
            }
        }
        Err(e) => step("6a content session key", false, &e),
    }

    // ── 7. Full download through SyncEngine (the real code path) ──────────
    let dir = std::env::temp_dir().join(format!("proton-f0-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("sync")).unwrap();
    let db = std::sync::Arc::new(proton_core::db::StateDb::open(&dir.join("db")).unwrap());
    let mut engine = proton_core::sync::SyncEngine::new(
        ApiClient::new().unwrap().with_session(session.clone()),
        db,
        dir.join("sync"),
    );
    let rel = std::path::PathBuf::from("probe.bin");
    match engine.download_file(node, &rel, &kr).await {
        Ok(()) => {
            let got = hex::encode(Sha256::digest(
                std::fs::read(dir.join("sync").join(&rel)).unwrap(),
            ));
            step(
                "7 SyncEngine::download_file",
                got == expected,
                format!("sha256={got}"),
            );
        }
        Err(e) => step("7 SyncEngine::download_file", false, &e),
    }
    let _ = std::fs::remove_dir_all(&dir);
    println!("[F0] expected sha256={expected}");
}
