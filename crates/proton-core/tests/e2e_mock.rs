//! End-to-end integration tests using wiremock to simulate the Proton API.
//!
//! These tests verify that the API client and sync engine correctly handle
//! HTTP request/response cycles without needing a real Proton server.
//! They use [`wiremock::MockServer`] to provide controlled JSON responses
//! matching the Proton API format.

use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use proton_core::api::drive_types::{BlockEntry, CreateFolderReq, CreateRevisionReq};
use proton_core::api::{ApiClient, Session};

// ── Helpers ─────────────────────────────────────────────────────────────────

/// Create a minimal `ApiClient` pointing at the mock server with a test session.
fn mock_client(uri: &str) -> ApiClient {
    let session = Session {
        uid: "test-uid-001".into(),
        access_token: "test-access-token".into(),
        refresh_token: "test-refresh-token".into(),
        username: "e2e-test-user".into(),
    };
    ApiClient::with_base_url(uri)
        .expect("ApiClient::with_base_url")
        .with_session(session)
}

// ── Test: Auth Info ─────────────────────────────────────────────────────────

/// Verify that `ApiClient::get_auth_info` correctly parses a mock SRP-info
/// response.
#[tokio::test]
async fn mock_api_auth_info_returns_valid_params() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/auth/v4/info"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "Code": 1000,
            "Modulus": "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nwyIECQM...",
            "ServerEphemeral": "w+4BcD3Xk8R5...",
            "Version": 4,
            "Salt": "dGhpcyBpcyBhIHNhbHQ=",
            "SRPSession": "mock-srp-session-42"
        })))
        .mount(&mock_server)
        .await;

    let client = ApiClient::with_base_url(&mock_server.uri()).expect("ApiClient::with_base_url");
    let info = client
        .get_auth_info("testuser")
        .await
        .expect("get_auth_info");

    assert_eq!(info.code, 1000, "API response code must be 1000");
    assert_eq!(info.version, 4, "auth version must be 4");
    assert_eq!(info.srp_session, "mock-srp-session-42");
    assert!(!info.modulus.is_empty(), "modulus must be present");
    assert!(
        !info.server_ephemeral.is_empty(),
        "server ephemeral must be present"
    );
    assert!(!info.salt.is_empty(), "salt must be present");
}

// ── Test: Create folder ─────────────────────────────────────────────────────

/// Verify that `ApiClient::create_link` correctly creates a folder via the
/// mock API.
#[tokio::test]
async fn mock_api_create_folder() {
    let mock_server = MockServer::start().await;

    let share_id = "share-folder-test-001";
    let expected_link_id = "new-folder-link-abc123";

    Mock::given(method("POST"))
        .and(path(format!("/drive/shares/{share_id}/links")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "Code": 1000,
            "ID": expected_link_id
        })))
        .mount(&mock_server)
        .await;

    let client = mock_client(&mock_server.uri());

    let req = CreateFolderReq {
        parent_link_id: "parent-root-000".into(),
        name: "-----BEGIN PGP MESSAGE-----\nencrypted-name".into(),
        hash: "aabbccddee".into(),
        node_key: "-----BEGIN PGP PRIVATE KEY BLOCK-----\nkey-material".into(),
        node_hash_key: "-----BEGIN PGP MESSAGE-----\nhash-key".into(),
        node_passphrase: "-----BEGIN PGP MESSAGE-----\nencrypted-passphrase".into(),
        node_passphrase_signature: "-----BEGIN PGP SIGNATURE-----\nsignature".into(),
        signature_address: "testuser@proton.me".into(),
    };

    let created_id = client
        .create_link(share_id, &req)
        .await
        .expect("create_link");
    assert_eq!(created_id, expected_link_id, "returned link ID must match");
}

// SyncEngine download is covered by tests/download_e2e.rs (official block format).

// ── Test: Upload flow (API level) ───────────────────────────────────────────

/// Verify the upload-related API methods that `SyncEngine` uses internally:
/// `create_revision`, `upload_block`, and `complete_revision`.
///
/// This test confirms the HTTP integration works correctly for the upload
/// code path without needing the full crypto walk.
#[tokio::test]
async fn mock_sync_engine_upload() {
    let mock_server = MockServer::start().await;

    let share_id = "share-upload-001";
    let link_id = "link-upload-001";
    let revision_id = "rev-upload-001";

    // ── 1. Create revision ─────────────────────────────────────────────────

    // Pre-signed upload URL that points back to the mock server.
    let block_upload_url = format!("{}/blocks/upload-block-0", mock_server.uri());

    Mock::given(method("POST"))
        .and(path(format!(
            "/drive/shares/{share_id}/links/{link_id}/revisions"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "Code": 1000,
            "Revision": {
                "ID": revision_id,
                "BlockList": [
                    {
                        "Index": 0,
                        "Url": block_upload_url
                    }
                ]
            }
        })))
        .mount(&mock_server)
        .await;

    let client = mock_client(&mock_server.uri());

    let create_req = CreateRevisionReq {
        block_list: vec![BlockEntry {
            hash: "test-plaintext-hash".into(),
            enc_signature: "test-signature".into(),
            size: 13,
            index: 0,
        }],
        manifest_signature: "".into(),
        signature_address: "test@proton.me".into(),
        x_attr: r#"{"contentKeyPacket":"test","contentKeyPacketSignature":"test"}"#.into(),
    };

    let rev = client
        .create_revision(share_id, link_id, &create_req)
        .await
        .expect("create_revision should succeed");

    assert_eq!(rev.id, revision_id);
    assert_eq!(rev.block_list.len(), 1);
    assert_eq!(rev.block_list[0].index, 0);
    assert!(
        !rev.block_list[0].url.is_empty(),
        "upload URL must be present"
    );

    // ── 2. Upload block (PUT pre-signed URL) ───────────────────────────────

    let block_data = b"encrypted-block-data";
    Mock::given(method("PUT"))
        .and(path("/blocks/upload-block-0"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&mock_server)
        .await;

    client
        .upload_block(&rev.block_list[0].url, block_data)
        .await
        .expect("upload_block should succeed");

    // ── 3. Complete revision (mark as active) ──────────────────────────────

    Mock::given(method("PUT"))
        .and(path(format!(
            "/drive/shares/{share_id}/links/{link_id}/revisions/{revision_id}/state"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "code": 1000
        })))
        .mount(&mock_server)
        .await;

    client
        .complete_revision(share_id, link_id, revision_id)
        .await
        .expect("complete_revision should succeed");

    // All three upload steps completed successfully.
}
