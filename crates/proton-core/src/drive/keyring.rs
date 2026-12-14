//! Drive-level key management.
//!
//! ## Key hierarchy in Proton Drive
//!
//! ```text
//! [user password]
//!       │  bcrypt + key salt
//!       ▼
//! [key password]  ──unlocks──►  [address private key]
//!                                      │
//!                           decrypt share.passphrase
//!                                      │
//!                                      ▼
//!                              [share key passphrase]
//!                              ──unlocks──►  [share private key]
//!                                                  │
//!                                    decrypt root_link.node_passphrase
//!                                                  │
//!                                                  ▼
//!                                     [root node key passphrase]
//!                                     ──unlocks──►  [root node private key]
//!                                                         │
//!                                           decrypt child.node_passphrase / name
//!                                                         ▼
//!                                                        ...
//! ```
//!
//! `DriveKeyring` holds the decrypted key material for an entire subtree.
//! Keys are stored as `(armored_key, passphrase_bytes)` pairs and parsed
//! on each use to avoid lifetime complexity.
//!
//! All keys — share keys and node keys alike — live in a single map keyed by
//! their respective ID (share_id for share keys, link_id for node keys).
//! This lets the low-level primitives use the same lookup path regardless of
//! whether the parent is a share or another node.

use std::collections::HashMap;

use crate::api::drive_types::Share;
use crate::api::types::{AddressKey, KeySalt, UserKey};
use crate::auth::password::mailbox_password;
use crate::crypto::{pgp_decrypt, pgp_encrypt};
use crate::{Error, Result};

/// Stored representation of one PGP private key.
#[derive(Debug, Clone)]
struct KeyEntry {
    /// PGP-armored private key (locked with `passphrase`).
    armored_key: String,
    /// Passphrase that unlocks `armored_key`.
    passphrase: Vec<u8>,
}

/// Holds the chain of unlocked keys for one share subtree.
///
/// Keys are indexed by their own ID — either a `share_id` (for the share key)
/// or a `link_id` (for node keys).  The caller is responsible for providing the
/// correct parent ID when unlocking a new key.
#[derive(Debug, Clone)]
pub struct DriveKeyring {
    keys: HashMap<String, KeyEntry>,
}

impl Default for DriveKeyring {
    fn default() -> Self {
        Self::new()
    }
}

impl DriveKeyring {
    /// Create an empty keyring.
    pub fn new() -> Self {
        Self {
            keys: HashMap::new(),
        }
    }

    // ── Initialisation ─────────────────────────────────────────────────────

    /// Bootstrap from a share and its address key.
    ///
    /// Stores the share private key under the share's own ID so it can later
    /// be used as the "parent" when unlocking the root link's node key.
    ///
    /// # Arguments
    /// - `share`                 — Full share (contains `key` + `passphrase`).
    /// - `address_key_armored`   — PGP-armored address private key.
    /// - `address_key_passphrase` — Passphrase that unlocks the address key
    ///   (the "key password" derived from the user's password).
    pub fn init_share(
        &mut self,
        share: &Share,
        address_key_armored: &str,
        address_key_passphrase: &[u8],
    ) -> Result<()> {
        let share_passphrase = pgp_decrypt(
            &share.passphrase,
            address_key_armored,
            address_key_passphrase,
        )?;

        self.keys.insert(
            share.metadata.share_id.clone(),
            KeyEntry {
                armored_key: share.key.clone(),
                passphrase: share_passphrase,
            },
        );
        Ok(())
    }

    /// Unlock a node key given its cryptographic material and the ID of its parent key.
    ///
    /// `parent_id` can be either a `share_id` (for the root link) or a `link_id`
    /// (for any other link) — both are looked up in the same map.
    ///
    /// # Arguments
    /// - `link_id`               — The ID under which to store the unlocked key.
    /// - `parent_id`             — ID of the key that encrypts `node_passphrase_armored`.
    /// - `node_key_armored`      — PGP-armored encrypted private key for this node.
    /// - `node_passphrase_armored` — PGP-armored passphrase for `node_key_armored`.
    pub fn unlock_with_parent(
        &mut self,
        link_id: &str,
        parent_id: &str,
        node_key_armored: &str,
        node_passphrase_armored: &str,
    ) -> Result<()> {
        let parent = self
            .keys
            .get(parent_id)
            .ok_or_else(|| Error::Crypto(format!("no key found for parent id '{parent_id}'")))?;

        let node_passphrase = pgp_decrypt(
            node_passphrase_armored,
            &parent.armored_key,
            &parent.passphrase,
        )?;

        self.keys.insert(
            link_id.to_string(),
            KeyEntry {
                armored_key: node_key_armored.to_string(),
                passphrase: node_passphrase,
            },
        );
        Ok(())
    }

    /// Key material for `link_id`: from the keyring if already unlocked,
    /// otherwise by decrypting `node_passphrase_armored` with `parent_id`'s
    /// key — without inserting it (files do not need to stay in the ring).
    ///
    /// Returns `(armored_key, passphrase)`.
    pub fn key_or_unlock(
        &self,
        link_id: &str,
        parent_id: &str,
        node_key_armored: &str,
        node_passphrase_armored: &str,
    ) -> Result<(String, Vec<u8>)> {
        if let Some(e) = self.keys.get(link_id) {
            return Ok((e.armored_key.clone(), e.passphrase.clone()));
        }
        let parent = self
            .keys
            .get(parent_id)
            .ok_or_else(|| Error::Crypto(format!("no key found for parent id '{parent_id}'")))?;
        let pass = pgp_decrypt(
            node_passphrase_armored,
            &parent.armored_key,
            &parent.passphrase,
        )?;
        Ok((node_key_armored.to_string(), pass))
    }

    // ── Access ─────────────────────────────────────────────────────────────

    /// Borrow the key material for a given ID (share_id or link_id).
    ///
    /// Returns `(armored_key, passphrase)`.
    pub fn get_key(&self, id: &str) -> Option<(&str, &[u8])> {
        self.keys
            .get(id)
            .map(|e| (e.armored_key.as_str(), e.passphrase.as_slice()))
    }

    // ── Decryption ─────────────────────────────────────────────────────────

    /// Decrypt an armored name string using the key stored under `parent_id`.
    ///
    /// `parent_id` is the `link_id` of the parent folder (or `share_id` for the
    /// root link's children if the share key was used to encrypt them directly).
    pub fn decrypt_name_raw(&self, encrypted_name: &str, parent_id: &str) -> Result<String> {
        let parent = self
            .keys
            .get(parent_id)
            .ok_or_else(|| Error::Crypto(format!("no key found for parent id '{parent_id}'")))?;

        let plaintext = pgp_decrypt(encrypted_name, &parent.armored_key, &parent.passphrase)?;
        String::from_utf8(plaintext)
            .map_err(|e| Error::Crypto(format!("decrypted name is not valid UTF-8: {e}")))
    }

    // ── Encryption ───────────────────────────────────────────────────────────

    /// Encrypt a plaintext name string using the key stored under `parent_id`.
    ///
    /// Returns the PGP-armored ciphertext. `parent_id` must refer to a key that
    /// has been previously unlocked (a share_id or link_id).
    ///
    /// The passphrase is **not** needed for encryption — PGP encryption uses
    /// the public-key material of the secret key, which is available without
    /// unlocking.
    pub fn encrypt_name_raw(&self, plaintext_name: &str, parent_id: &str) -> Result<String> {
        let parent = self
            .keys
            .get(parent_id)
            .ok_or_else(|| Error::Crypto(format!("no key found for parent id '{parent_id}'")))?;

        pgp_encrypt(plaintext_name.as_bytes(), &parent.armored_key)
    }
}

// ── Key-password derivation ────────────────────────────────────────────────

/// Derive a key passphrase from the login password and the key's salt.
///
/// With a salt: go-proton-api `SaltForKey` (see
/// [`crate::auth::password::mailbox_password`]). Without one (very old
/// accounts): the raw password.
pub fn derive_key_password(user_password: &str, key_salt_b64: Option<&str>) -> Result<Vec<u8>> {
    match key_salt_b64 {
        Some(salt) if !salt.is_empty() => mailbox_password(user_password, salt)
            .map_err(|e| Error::Crypto(format!("key password derivation failed: {e}"))),
        _ => Ok(user_password.as_bytes().to_vec()),
    }
}

/// Passphrase that unlocks `address_key`.
///
/// - Migrated accounts (address key has a `Token`): the token is PGP-encrypted
///   to the user key; its plaintext is the address key passphrase.  The user
///   key passphrase is derived with the user key's salt.
/// - Legacy accounts (no token): derived directly with the address key's salt.
pub fn address_key_passphrase(
    user_password: &str,
    address_key: &AddressKey,
    user_keys: &[UserKey],
    salts: &[KeySalt],
) -> Result<Vec<u8>> {
    let salt_for = |id: &str| {
        salts
            .iter()
            .find(|s| s.id == id)
            .and_then(|s| s.key_salt.as_deref())
    };

    let Some(token) = address_key.token.as_deref().filter(|t| !t.is_empty()) else {
        return derive_key_password(user_password, salt_for(&address_key.id));
    };

    // Primary active user key first, then any other active one.
    let mut candidates: Vec<&UserKey> = user_keys.iter().filter(|k| k.active == 1).collect();
    candidates.sort_by_key(|k| std::cmp::Reverse(k.primary));

    let mut last_err = Error::Crypto("no active user key to decrypt address key token".into());
    for uk in candidates {
        let user_pass = derive_key_password(user_password, salt_for(&uk.id))?;
        match pgp_decrypt(token, &uk.private_key, &user_pass) {
            Ok(pt) => return Ok(pt),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

#[cfg(test)]
mod address_key_tests {
    use super::*;
    use crate::crypto::{generate_node_keypair, pgp_encrypt};

    fn key(id: &str, armored: &str, token: Option<String>) -> AddressKey {
        AddressKey {
            id: id.into(),
            private_key: armored.into(),
            primary: 1,
            active: 1,
            token,
            signature: None,
        }
    }

    #[test]
    fn migrated_account_decrypts_token_with_user_key() {
        // The generated key is locked with hex(passphrase); with no salt the
        // login password is used as-is, so use that hex string as "password".
        let (user_armored, raw_pass) = generate_node_keypair().unwrap();
        let password = hex::encode(raw_pass);
        let token = pgp_encrypt(b"address-key-passphrase", &user_armored).unwrap();

        let addr_key = key("addr", "unused", Some(token));
        let user_keys = vec![key("user", &user_armored, None)];
        let got = address_key_passphrase(&password, &addr_key, &user_keys, &[]).unwrap();
        assert_eq!(got, b"address-key-passphrase");
    }

    #[test]
    fn migrated_account_wrong_password_fails() {
        let (user_armored, _) = generate_node_keypair().unwrap();
        let token = pgp_encrypt(b"x", &user_armored).unwrap();
        let addr_key = key("addr", "unused", Some(token));
        let user_keys = vec![key("user", &user_armored, None)];
        assert!(address_key_passphrase("wrong", &addr_key, &user_keys, &[]).is_err());
    }

    #[test]
    fn legacy_account_uses_address_key_salt() {
        let addr_key = key("addr", "unused", None);
        let salts = vec![KeySalt {
            id: "addr".into(),
            key_salt: Some("AAECAwQFBgcICQoLDA0ODw==".into()),
        }];
        let got = address_key_passphrase("abc123", &addr_key, &[], &salts).unwrap();
        assert_eq!(got, b"W/2BN2I.XxcPPIkJQpte3ZIV7CbhcpW");
    }
}
