use serde::{Deserialize, Serialize};

// ── Auth info ──────────────────────────────────────────────────────────────

/// Response from `POST /auth/v4/info`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AuthInfoResponse {
    pub code: i32,
    /// PGP-signed, base64-encoded 2048-bit prime (N) used for SRP.
    pub modulus: String,
    /// Base64-encoded server ephemeral value B.
    pub server_ephemeral: String,
    /// Auth version — we require 4.
    pub version: u32,
    /// Base64-encoded 16-byte salt (used for both bcrypt and SRP x computation).
    pub salt: String,
    /// Opaque session identifier echoed back in the auth request.
    #[serde(rename = "SRPSession")]
    pub srp_session: String,
}

// ── Auth request / response ────────────────────────────────────────────────

/// Body for `POST /auth/v4`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct AuthRequest {
    pub username: String,
    /// Base64-encoded client ephemeral A (little-endian, 256 bytes).
    pub client_ephemeral: String,
    /// Base64-encoded client proof M1.
    pub client_proof: String,
    #[serde(rename = "SRPSession")]
    pub srp_session: String,
}

/// Response from `POST /auth/v4`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AuthResponse {
    pub code: i32,
    #[serde(rename = "UID")]
    pub uid: String,
    pub access_token: String,
    pub refresh_token: String,
    /// Not sent by the current API; kept optional for older responses.
    #[serde(default)]
    pub token_type: Option<String>,
    #[serde(default)]
    pub scope: String,
    /// Base64-encoded server proof M2 — must be verified before trusting the session.
    /// Absent in `/auth/v4/refresh` responses.
    #[serde(default)]
    pub server_proof: String,
    #[serde(rename = "2FA", default)]
    pub two_factor: TwoFactorInfo,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TwoFactorInfo {
    /// Bitmask: 0 = none, 1 = TOTP, 2 = FIDO2, 3 = both.
    pub enabled: u32,
}

// ── Human verification ────────────────────────────────────────────────────

/// `Details` of an API error with code 9001 (go-proton-api `APIHVDetails`).
#[derive(Clone, Deserialize)]
pub struct HvDetails {
    #[serde(rename = "HumanVerificationMethods", default)]
    pub methods: Vec<String>,
    #[serde(rename = "HumanVerificationToken")]
    pub token: String,
}

impl std::fmt::Debug for HvDetails {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HvDetails")
            .field("methods", &self.methods)
            .field("token", &"<redacted>")
            .finish()
    }
}

// ── 2FA ───────────────────────────────────────────────────────────────────

/// Body for `POST /auth/v4/2fa`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct TwoFactorRequest {
    #[serde(rename = "TwoFactorCode")]
    pub code: String,
}

// ── Token refresh ─────────────────────────────────────────────────────────

/// Body for `POST /auth/v4/refresh`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct RefreshRequest {
    #[serde(rename = "UID")]
    pub uid: String,
    pub refresh_token: String,
    pub grant_type: String, // "refresh_token"
    #[serde(rename = "RedirectURI")]
    pub redirect_uri: String, // "https://proton.me"
    pub response_type: String, // "token"
}

// ── Address keys ──────────────────────────────────────────────────────────

/// A single PGP key attached to an address.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AddressKey {
    #[serde(rename = "ID")]
    pub id: String,
    /// PGP-armored encrypted private key.
    pub private_key: String,
    /// 1 = this is the primary key for the address.
    pub primary: u32,
    /// 1 = active (usable).
    pub active: u32,
    /// For migrated keys: PGP-armored token (encrypted with user key).
    pub token: Option<String>,
    /// For migrated keys: PGP-armored signature of the token.
    pub signature: Option<String>,
}

/// A Proton mail/drive address with its associated keys.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Address {
    #[serde(rename = "ID")]
    pub id: String,
    pub email: String,
    pub keys: Vec<AddressKey>,
}

// ── User ──────────────────────────────────────────────────────────────────

/// A user (account-level) private key. Same wire shape as an address key.
pub type UserKey = AddressKey;

/// Response body of `GET /core/v4/users` (only the fields we need).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct User {
    #[serde(rename = "ID")]
    pub id: String,
    pub keys: Vec<UserKey>,
}

// ── Key salts ─────────────────────────────────────────────────────────────

/// Per-key bcrypt salt used to derive the key password.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct KeySalt {
    #[serde(rename = "ID")]
    pub id: String,
    /// Base64-encoded salt.  `None` means use the raw password directly.
    pub key_salt: Option<String>,
}

// ── Stored session ────────────────────────────────────────────────────────

/// Credentials stored in the system keyring after a successful login.
#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    pub uid: String,
    pub access_token: String,
    pub refresh_token: String,
    pub username: String,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("uid", &self.uid)
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field("username", &self.username)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Shapes taken from ProtonMail/go-proton-api manager_auth_types.go.

    #[test]
    fn auth_info_parses_official_shape() {
        let json = r#"{"Code":1000,"Version":4,"Modulus":"m","ServerEphemeral":"b",
            "Salt":"s","SRPSession":"sess","2FA":{"Enabled":0,"FIDO2":{}}}"#;
        let r: AuthInfoResponse = serde_json::from_str(json).unwrap();
        assert_eq!(r.srp_session, "sess");
    }

    #[test]
    fn auth_request_serialises_srp_session_uppercase() {
        let req = AuthRequest {
            username: "u".into(),
            client_ephemeral: "a".into(),
            client_proof: "p".into(),
            srp_session: "sess".into(),
        };
        let v = serde_json::to_value(&req).unwrap();
        assert_eq!(v["SRPSession"], "sess");
    }

    #[test]
    fn auth_response_parses_official_shape_without_token_type() {
        let json = r#"{"Code":1000,"UserID":"x","UID":"uid","AccessToken":"at",
            "RefreshToken":"rt","ServerProof":"sp","Scope":"full",
            "2FA":{"Enabled":1,"FIDO2":{}},"PasswordMode":1}"#;
        let r: AuthResponse = serde_json::from_str(json).unwrap();
        assert_eq!(r.uid, "uid");
        assert_eq!(r.two_factor.enabled, 1);
    }

    #[test]
    fn refresh_response_parses_without_server_proof_or_2fa() {
        let json = r#"{"Code":1000,"UID":"uid","AccessToken":"at","RefreshToken":"rt"}"#;
        let r: AuthResponse = serde_json::from_str(json).unwrap();
        assert_eq!(r.access_token, "at");
    }

    #[test]
    fn refresh_request_uses_pascal_case_keys() {
        let req = RefreshRequest {
            uid: "u".into(),
            refresh_token: "r".into(),
            grant_type: "refresh_token".into(),
            redirect_uri: "https://proton.me".into(),
            response_type: "token".into(),
        };
        let v = serde_json::to_value(&req).unwrap();
        for k in [
            "UID",
            "RefreshToken",
            "GrantType",
            "RedirectURI",
            "ResponseType",
        ] {
            assert!(v.get(k).is_some(), "missing {k}");
        }
    }
}
