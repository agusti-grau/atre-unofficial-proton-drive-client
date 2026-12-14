//! Wire-format contract tests.
//!
//! The JSON in `tests/fixtures/go-proton-api/` was produced by marshalling
//! the structs of ProtonMail/go-proton-api (the library Proton Bridge uses)
//! — see `generate.go.txt` there.  Go encodes struct field names verbatim,
//! so these files carry the exact field names the real API uses
//! (`LinkID`, `MIMEType`, `BareURL`, ...).
//!
//! Each test serves a fixture from a mock server and calls the real
//! `ApiClient` method, so both the envelope and the typed body are checked.

use proton_core::api::{ApiClient, Session};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn fixture(name: &str) -> String {
    let p = format!(
        "{}/tests/fixtures/go-proton-api/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {p}: {e}"))
}

async fn serve(p: &str, name: &str) -> (MockServer, ApiClient) {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(p))
        .respond_with(ResponseTemplate::new(200).set_body_string(fixture(name)))
        .mount(&server)
        .await;
    let api = ApiClient::with_base_url(&server.uri())
        .unwrap()
        .with_session(Session {
            uid: "uid".into(),
            access_token: "at".into(),
            refresh_token: "rt".into(),
            username: "me".into(),
        });
    (server, api)
}

#[tokio::test]
async fn volumes() {
    let (_s, api) = serve("/drive/volumes", "volume").await;
    let v = api.list_volumes().await.expect("list_volumes");
    assert_eq!(v[0].volume_id, "vol-id");
    assert_eq!(v[0].share.share_id, "share-id");
    assert_eq!(v[0].share.link_id, "root-link-id");
}

#[tokio::test]
async fn shares() {
    let (_s, api) = serve("/drive/shares", "shares").await;
    let s = api.list_shares().await.expect("list_shares");
    assert_eq!(s[0].share_id, "share-id");
    assert_eq!(s[0].link_id, "root-link-id");
    assert_eq!(s[0].volume_id, "vol-id");
}

#[tokio::test]
async fn share_is_flattened_at_top_level() {
    let (_s, api) = serve("/drive/shares/share-id", "share").await;
    let s = api.get_share("share-id").await.expect("get_share");
    assert_eq!(s.metadata.share_id, "share-id");
    assert_eq!(s.address_id, "addr-id");
    assert_eq!(s.address_key_id, "addr-key-id");
}

#[tokio::test]
async fn file_link() {
    let (_s, api) = serve("/drive/shares/share-id/links/file-link-id", "link_file").await;
    let l = api
        .get_link("share-id", "file-link-id")
        .await
        .expect("get_link");
    assert_eq!(l.link_id, "file-link-id");
    assert_eq!(l.parent_link_id.as_deref(), Some("root-link-id"));
    assert_eq!(l.mime_type, "text/plain");
    let fp = l.file_properties.expect("file properties");
    assert_eq!(fp.content_key_packet, "wcBMA...");
    assert_eq!(fp.active_revision.id, "rev-id");
}

#[tokio::test]
async fn children_file_and_folder() {
    let (_s, api) = serve(
        "/drive/shares/share-id/folders/root-link-id/children",
        "children",
    )
    .await;
    let links = api
        .list_children("share-id", "root-link-id", 0, 150)
        .await
        .expect("list_children");
    assert_eq!(links.len(), 2);
    assert!(links[0].file_properties.is_some());
    assert!(links[1].folder_properties.is_some());
}

#[tokio::test]
async fn revision_with_blocks() {
    let (_s, api) = serve(
        "/drive/shares/share-id/files/file-link-id/revisions/rev-id",
        "revision",
    )
    .await;
    let r = api
        .get_revision("share-id", "file-link-id", "rev-id")
        .await
        .expect("get_revision");
    assert_eq!(r.id, "rev-id");
    assert_eq!(r.signature_email, "me@proton.me");
    let b = &r.blocks[0];
    assert_eq!(b.index, 1);
    assert_eq!(b.bare_url, "https://storage/block");
    assert_eq!(b.token, "tok");
    assert_eq!(b.hash, "aGFzaA==");
}

#[tokio::test]
async fn addresses_user_and_salts() {
    let (_s, api) = serve("/core/v4/addresses", "addresses").await;
    let a = api.get_addresses().await.expect("get_addresses");
    assert_eq!(a[0].keys[0].id, "addr-key-id");
    assert!(a[0].keys[0].token.is_some());

    let (_s, api) = serve("/core/v4/users", "user").await;
    let u = api.get_user().await.expect("get_user");
    assert_eq!(u.keys[0].id, "user-key-id");

    let (_s, api) = serve("/core/v4/keys/salts", "salts").await;
    let s = api.get_key_salts().await.expect("get_key_salts");
    assert_eq!(s[0].id, "user-key-id");
}
