//! Cryptographic helpers for Proton Drive.
//!
//! Proton Drive uses OpenPGP (via rpgp) for:
//! - Encrypting the share-key passphrase with the address key.
//! - Encrypting each node-key passphrase with the parent node key.
//! - Encrypting file/folder names with the parent node key.
//!
//! File content (see [`decrypt_content_session_key`]): the link's
//! `ContentKeyPacket` is a bare OpenPGP PKESK packet encrypted to the node
//! key; each block is a bare SEIPD packet encrypted with that session key
//! (gopenpgp `SessionKey.Encrypt`).  Verified against a gopenpgp vector in
//! `tests/content_crypto_vector.rs`.

use std::io::Cursor;

use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
use base64::{engine::general_purpose::STANDARD, Engine};
use pgp::composed::cleartext::CleartextSignedMessage;
use pgp::composed::KeyType;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::{ArmorOptions, Deserializable, Message, SignedPublicKey, SignedSecretKey};
use rand::rngs::OsRng;

use crate::{Error, Result};

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;

// ── File content (Proton Drive blocks) ───────────────────────────────────

/// The decrypted per-file session key (from `ContentKeyPacket`).
#[derive(Clone)]
pub struct ContentSessionKey(pgp::PlainSessionKey);

impl std::fmt::Debug for ContentSessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ContentSessionKey(<redacted>)")
    }
}

impl ContentSessionKey {
    /// Raw symmetric key bytes (what `ContentKeyPacketSignature` signs).
    pub fn key_bytes(&self) -> &[u8] {
        match &self.0 {
            pgp::PlainSessionKey::V3_4 { key, .. } => key,
            pgp::PlainSessionKey::V5 { key } => key,
            pgp::PlainSessionKey::V6 { key } => key,
        }
    }

    #[doc(hidden)]
    pub fn tamper_for_test(&mut self) {
        if let pgp::PlainSessionKey::V3_4 { key, .. } = &mut self.0 {
            key[0] ^= 0xff;
        }
    }
}

/// Decrypt a file's `ContentKeyPacket` (base64 PKESK) with its node key.
///
/// Equivalent of gopenpgp `nodeKR.DecryptSessionKey(packet)`.
pub fn decrypt_content_session_key(
    b64_key_packet: &str,
    node_armored_key: &str,
    node_passphrase: &[u8],
) -> Result<ContentSessionKey> {
    use pgp::packet::{Packet, PacketParser};
    use pgp::types::{EskType, PkeskVersion};

    let bytes = STANDARD
        .decode(b64_key_packet.trim())
        .map_err(|e| Error::Crypto(format!("decode key packet: {e}")))?;
    let pkesk = PacketParser::new(Cursor::new(bytes))
        .find_map(|p| match p {
            Ok(Packet::PublicKeyEncryptedSessionKey(k)) => Some(k),
            _ => None,
        })
        .ok_or_else(|| Error::Crypto("ContentKeyPacket has no PKESK packet".into()))?;
    let typ = match pkesk.version() {
        PkeskVersion::V3 => EskType::V3_4,
        PkeskVersion::V6 => EskType::V6,
        PkeskVersion::Other(v) => {
            return Err(Error::Crypto(format!("unsupported PKESK version {v}")))
        }
    };
    let values = pkesk
        .values()
        .map_err(|e| Error::Crypto(format!("PKESK values: {e}")))?;

    let (key, _) = SignedSecretKey::from_armor_single(Cursor::new(node_armored_key.as_bytes()))
        .map_err(|e| Error::Crypto(format!("node key parse: {e}")))?;
    let pw = String::from_utf8_lossy(node_passphrase).into_owned();

    let sk = if pkesk.match_identity(&key.primary_key) {
        pgp::decrypt_session_key(&key.primary_key, || pw.clone(), values, typ)
    } else if let Some(sub) = key
        .secret_subkeys
        .iter()
        .find(|sub| pkesk.match_identity(&sub.key))
    {
        pgp::decrypt_session_key(sub, || pw.clone(), values, typ)
    } else {
        return Err(Error::Crypto(
            "ContentKeyPacket is not encrypted to this node key".into(),
        ));
    }
    .map_err(|e| Error::Crypto(format!("decrypt session key: {e}")))?;
    Ok(ContentSessionKey(sk))
}

/// Verify `ContentKeyPacketSignature`: a detached signature by the node key
/// over the raw session key bytes (gopenpgp `nodeKR.SignDetached(sk.Key)`).
pub fn verify_content_key_signature(
    sk: &ContentSessionKey,
    armored_signature: &str,
    node_armored_key: &str,
) -> Result<()> {
    let (key, _) = SignedSecretKey::from_armor_single(Cursor::new(node_armored_key.as_bytes()))
        .map_err(|e| Error::Crypto(format!("node key parse: {e}")))?;
    let (sig, _) =
        pgp::StandaloneSignature::from_armor_single(Cursor::new(armored_signature.as_bytes()))
            .map_err(|e| Error::Crypto(format!("parse key packet signature: {e}")))?;
    sig.verify(&key, sk.key_bytes())
        .map_err(|e| Error::Crypto(format!("content key signature invalid: {e}")))
}

/// Decrypt one downloaded block (a bare SEIPD packet) with the file's
/// session key, after checking `expected_hash_b64` = base64(SHA-256(block)).
pub fn decrypt_content_block(
    block: &[u8],
    sk: &ContentSessionKey,
    expected_hash_b64: &str,
) -> Result<Vec<u8>> {
    use sha2::{Digest, Sha256};

    let got = STANDARD.encode(Sha256::digest(block));
    if got != expected_hash_b64 {
        return Err(Error::Crypto("block hash mismatch".into()));
    }
    // A bare SEIPD packet is not a complete OpenPGP message (no ESK), so
    // parse the packet itself rather than going through `Message`.
    let edata = pgp::packet::PacketParser::new(Cursor::new(block))
        .find_map(|p| match p {
            Ok(pgp::packet::Packet::SymEncryptedProtectedData(d)) => {
                Some(pgp::Edata::SymEncryptedProtectedData(d))
            }
            _ => None,
        })
        .ok_or_else(|| Error::Crypto("block is not a SEIPD packet".into()))?;
    let inner = edata
        .decrypt(sk.0.clone())
        .map_err(|e| Error::Crypto(format!("decrypt block: {e}")))?;
    inner
        .get_content()
        .map_err(|e| Error::Crypto(format!("block content: {e}")))?
        .ok_or_else(|| Error::Crypto("block has no literal data".into()))
}

/// Verify a block's `EncSignature`: a detached signature of the plaintext by
/// the signer's address key, itself PGP-encrypted to the node key
/// (gopenpgp `addrKR.SignDetachedEncrypted(block, nodeKR)`).
///
/// `signer_public_keys` are the armored keys of the revision's
/// `SignatureEmail` address; any one verifying is enough.
pub fn verify_block_signature(
    plaintext: &[u8],
    enc_signature: &str,
    node_armored_key: &str,
    node_passphrase: &[u8],
    signer_public_keys: &[&str],
) -> Result<()> {
    let sig_bytes = pgp_decrypt(enc_signature, node_armored_key, node_passphrase)?;
    let sig = pgp::StandaloneSignature::from_bytes(Cursor::new(sig_bytes))
        .map_err(|e| Error::Crypto(format!("parse block signature: {e}")))?;
    for armored in signer_public_keys {
        if verify_with_any_key(&sig, armored, plaintext) {
            return Ok(());
        }
    }
    Err(Error::Crypto("block signature invalid".into()))
}

/// Try a signature against an armored public *or* secret key (primary and
/// subkeys).
fn verify_with_any_key(sig: &pgp::StandaloneSignature, armored: &str, data: &[u8]) -> bool {
    if let Ok((k, _)) = SignedPublicKey::from_armor_single(Cursor::new(armored.as_bytes())) {
        return sig.verify(&k, data).is_ok()
            || k.public_subkeys
                .iter()
                .any(|s| sig.verify(&s.key, data).is_ok());
    }
    if let Ok((k, _)) = SignedSecretKey::from_armor_single(Cursor::new(armored.as_bytes())) {
        return sig.verify(&k, data).is_ok()
            || k.secret_subkeys
                .iter()
                .any(|s| sig.verify(&s.key, data).is_ok());
    }
    false
}

/// Decrypt a PGP-armored message using the supplied key.
///
/// # Arguments
/// - `armored_msg`  — PGP-armored ciphertext (the message to decrypt).
/// - `armored_key`  — PGP-armored secret key that the message is encrypted to.
/// - `key_passphrase` — Passphrase that unlocks `armored_key`.
///   Pass an empty slice if the key has no passphrase.
///
/// # Returns
/// The raw plaintext bytes of the decrypted message.
pub fn pgp_decrypt(armored_msg: &str, armored_key: &str, key_passphrase: &[u8]) -> Result<Vec<u8>> {
    let (key, _) = SignedSecretKey::from_armor_single(Cursor::new(armored_key.as_bytes()))
        .map_err(|e| Error::Crypto(format!("key parse: {e}")))?;

    let (msg, _) = Message::from_armor_single(Cursor::new(armored_msg.as_bytes()))
        .map_err(|e| Error::Crypto(format!("message parse: {e}")))?;

    let pw = String::from_utf8_lossy(key_passphrase).into_owned();
    let (decrypted, _) = msg
        .decrypt(|| pw.clone(), &[&key])
        .map_err(|e| Error::Crypto(format!("decrypt: {e}")))?;

    decrypted
        .get_content()
        .map_err(|e| Error::Crypto(format!("get content: {e}")))?
        .ok_or_else(|| Error::Crypto("decrypted message has no literal content".into()))
}

/// PGP-encrypt plaintext bytes to an armored (public or secret) key.
///
/// Tries parsing the key as a [`SignedPublicKey`] first, falling back to
/// [`SignedSecretKey`] — the latter is needed because [`DriveKeyring`] stores
/// private keys and [`SignedSecretKey`] implements [`PublicKeyTrait`].
pub fn pgp_encrypt(plaintext: &[u8], armored_key: &str) -> Result<String> {
    use rand::rngs::OsRng;

    let msg = Message::new_literal_bytes("", plaintext);

    // Try as public key first, then as secret key.
    if let Ok((pk, _)) = SignedPublicKey::from_armor_single(Cursor::new(armored_key.as_bytes())) {
        let encrypted = msg
            .encrypt_to_keys_seipdv1(OsRng, SymmetricKeyAlgorithm::AES256, &[&pk])
            .map_err(|e| Error::Crypto(format!("encrypt: {e}")))?;
        return encrypted
            .to_armored_string(ArmorOptions::default())
            .map_err(|e| Error::Crypto(format!("armor: {e}")));
    }

    let (sk, _) = SignedSecretKey::from_armor_single(Cursor::new(armored_key.as_bytes()))
        .map_err(|e| Error::Crypto(format!("secret key parse: {e}")))?;
    let encrypted = msg
        .encrypt_to_keys_seipdv1(OsRng, SymmetricKeyAlgorithm::AES256, &[&sk])
        .map_err(|e| Error::Crypto(format!("encrypt: {e}")))?;
    encrypted
        .to_armored_string(ArmorOptions::default())
        .map_err(|e| Error::Crypto(format!("armor: {e}")))
}

/// PGP-encrypt plaintext using an already-parsed secret key (from the keyring).
pub fn pgp_encrypt_to_key(plaintext: &[u8], key: &SignedSecretKey) -> Result<String> {
    use rand::rngs::OsRng;

    let msg = Message::new_literal_bytes("", plaintext);
    let encrypted = msg
        .encrypt_to_keys_seipdv1(OsRng, SymmetricKeyAlgorithm::AES256, &[key])
        .map_err(|e| Error::Crypto(format!("encrypt: {e}")))?;
    encrypted
        .to_armored_string(ArmorOptions::default())
        .map_err(|e| Error::Crypto(format!("armor: {e}")))
}

/// Encrypt a single block of file data with AES-256-CBC.
///
/// IV is derived as `SHA-256(session_key ‖ decimal(block_index))[:16]`.
/// PKCS7 padding is applied automatically.
pub fn encrypt_block(plaintext: &[u8], session_key: &[u8], block_index: u32) -> Result<Vec<u8>> {
    use sha2::{Digest, Sha256};

    let iv = {
        let mut hasher = Sha256::new();
        hasher.update(session_key);
        hasher.update(block_index.to_string().as_bytes());
        let hash = hasher.finalize();
        hash[..16].to_vec()
    };

    let pt_len = plaintext.len();
    // Allocate buffer with extra space for PKCS7 padding (max 16 bytes).
    let block_size = 16usize;
    let pad_max = block_size;
    let mut buf = plaintext.to_vec();
    buf.resize(pt_len + pad_max, 0);

    let ct = Aes256CbcEnc::new_from_slices(session_key, &iv)
        .map_err(|e| Error::Crypto(format!("init cipher: {e}")))?
        .encrypt_padded_mut::<Pkcs7>(&mut buf, pt_len)
        .map_err(|_| Error::Crypto("block encrypt: padding error".into()))?;

    Ok(ct.to_vec())
}

/// Generate a random 32-byte AES session key.
pub fn generate_session_key() -> Vec<u8> {
    use rand::Rng;
    rand::rngs::OsRng.gen::<[u8; 32]>().to_vec()
}

/// Create a base64-encoded content key packet by PGP-encrypting the session
/// key with the node's key (public or private, armored).
pub fn create_content_key_packet(session_key: &[u8], armored_node_key: &str) -> Result<String> {
    use rand::rngs::OsRng;

    // Try as public key first, then as secret key.
    let encrypted = if let Ok((pk, _)) =
        SignedPublicKey::from_armor_single(Cursor::new(armored_node_key.as_bytes()))
    {
        let msg = Message::new_literal_bytes("", session_key);
        msg.encrypt_to_keys_seipdv1(OsRng, SymmetricKeyAlgorithm::AES256, &[&pk])
            .map_err(|e| Error::Crypto(format!("encrypt session key: {e}")))?
    } else {
        let (sk, _) = SignedSecretKey::from_armor_single(Cursor::new(armored_node_key.as_bytes()))
            .map_err(|e| Error::Crypto(format!("secret key parse: {e}")))?;
        let msg = Message::new_literal_bytes("", session_key);
        msg.encrypt_to_keys_seipdv1(OsRng, SymmetricKeyAlgorithm::AES256, &[&sk])
            .map_err(|e| Error::Crypto(format!("encrypt session key: {e}")))?
    };

    let mut buf = Vec::new();
    use pgp::ser::Serialize as PgpSerialize;
    encrypted
        .to_writer(&mut buf)
        .map_err(|e| Error::Crypto(format!("serialize: {e}")))?;

    Ok(STANDARD.encode(&buf))
}

/// Generate a PGP key pair for a new drive node (file or folder).
///
/// Returns `(armored_private_key, passphrase)` where the private key is
/// passphrase-protected and exported in PGP-armored format.
pub fn generate_node_keypair() -> Result<(String, Vec<u8>)> {
    use pgp::composed::SecretKeyParamsBuilder;
    use rand::Rng;
    use smallvec::smallvec;

    let passphrase: Vec<u8> = OsRng.gen::<[u8; 32]>().to_vec();
    let pass_str = hex::encode(&passphrase);

    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(KeyType::Rsa(2048))
        .can_certify(false)
        .can_sign(true)
        .primary_user_id("drive-node@proton.local".into())
        .passphrase(Some(pass_str.clone()))
        .preferred_symmetric_algorithms(smallvec![SymmetricKeyAlgorithm::AES256])
        .preferred_hash_algorithms(smallvec![HashAlgorithm::SHA2_256])
        .preferred_compression_algorithms(smallvec![]);

    let built = params
        .build()
        .map_err(|e| Error::Crypto(format!("key params build: {e}")))?;
    let secret_key = built
        .generate(OsRng)
        .map_err(|e| Error::Crypto(format!("key generate: {e}")))?;

    let pass_fn = || pass_str.clone();
    let signed = secret_key
        .sign(OsRng, pass_fn)
        .map_err(|e| Error::Crypto(format!("key sign: {e}")))?;

    // Export as armored private key block.
    let mut buf = Vec::new();
    pgp::armor::write(
        &signed,
        pgp::armor::BlockType::PrivateKey,
        &mut buf,
        None,
        true,
    )
    .map_err(|e| Error::Crypto(format!("armor write: {e}")))?;

    let armored = String::from_utf8(buf).map_err(|e| Error::Crypto(format!("armor utf8: {e}")))?;

    Ok((armored, passphrase))
}

/// PGP-sign data with an armored key, returning an armored signature string.
///
/// `armored_key` must be a passphrase-protected PGP private key.
/// The passphrase is supplied as raw bytes (e.g. the 32-byte key passphrase).
pub fn pgp_sign(data: &[u8], armored_key: &str, passphrase: &[u8]) -> Result<String> {
    use std::io::Cursor;

    use pgp::composed::StandaloneSignature;
    use pgp::packet::{SignatureConfig, SignatureType, Subpacket};
    use pgp::types::PublicKeyTrait;

    let (key, _) = SignedSecretKey::from_armor_single(Cursor::new(armored_key.as_bytes()))
        .map_err(|e| Error::Crypto(format!("key parse: {e}")))?;

    let mut config = SignatureConfig::v4(
        SignatureType::Binary,
        key.algorithm(),
        HashAlgorithm::SHA2_256,
    );

    config.hashed_subpackets.push(Subpacket::regular(
        pgp::packet::SubpacketData::SignatureCreationTime(chrono::Utc::now()),
    ));
    config.hashed_subpackets.push(Subpacket::regular(
        pgp::packet::SubpacketData::IssuerFingerprint(key.fingerprint()),
    ));
    config
        .unhashed_subpackets
        .push(Subpacket::regular(pgp::packet::SubpacketData::Issuer(
            key.key_id(),
        )));

    let pass_str = String::from_utf8_lossy(passphrase).into_owned();
    let signature = config
        .sign(&key, || pass_str, &mut Cursor::new(data))
        .map_err(|e| Error::Crypto(format!("sign: {e}")))?;

    let standalone = StandaloneSignature::new(signature);
    standalone
        .to_armored_string(None.into())
        .map_err(|e| Error::Crypto(format!("armor signature: {e}")))
}

/// Generate a random 32-byte hash key for name collision detection.
///
/// Each folder has a hash key that is used to compute HMAC-SHA256 of
/// its children's plain-text names.  The key is PGP-encrypted with
/// the folder's node key.
pub fn generate_hash_key() -> Vec<u8> {
    use rand::Rng;
    rand::rngs::OsRng.gen::<[u8; 32]>().to_vec()
}

/// Compute the name hash for collision detection.
///
/// Given a parent folder's decrypted `hash_key` (32 bytes) and a child's
/// `plaintext_name`, returns the hex-encoded HMAC-SHA256.
pub fn compute_name_hash(hash_key: &[u8], plaintext_name: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    let mut mac = Hmac::<Sha256>::new_from_slice(hash_key).expect("HMAC accepts 32-byte key");
    mac.update(plaintext_name.as_bytes());
    let result = mac.finalize();
    let code = result.into_bytes();
    hex::encode(code)
}

/// Proton's published PGP public key for verifying the SRP modulus signature.
///
/// Fingerprint: `248097092b458509c508dac0350585c4e9518f26`
/// Source: https://github.com/ProtonMail/proton-python-client (constants.py)
const PROTON_SRP_MODULUS_KEY: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----

xjMEXAHLgxYJKwYBBAHaRw8BAQdAFurWXXwjTemqjD7CXjXVyKf0of7n9Ctm
L8v9enkzggHNEnByb3RvbkBzcnAubW9kdWx1c8J3BBAWCgApBQJcAcuDBgsJ
BwgDAgkQNQWFxOlRjyYEFQgKAgMWAgECGQECGwMCHgEAAPGRAP9sauJsW12U
MnTQUZpsbJb53d0Wv55mZIIiJL2XulpWPQD/V6NglBd96lZKBmInSXX/kXat
Sv+y0io+LR8i2+jV+AbOOARcAcuDEgorBgEEAZdVAQUBAQdAeJHUz1c9+KfE
kSIgcBRE3WuXC4oj5a2/U3oASExGDW4DAQgHwmEEGBYIABMFAlwBy4MJEDUF
hcTpUY8mAhsMAAD/XQD8DxNI6E78meodQI+wLsrKLeHn32iLvUqJbVDhfWSU
WO4BAMcm1u02t4VKw++ttECPt+HUgPUq5pqQWe5Q2cW4TMsE
=Y4Mw
-----END PGP PUBLIC KEY BLOCK-----";

/// Verify the PGP signature on the SRP modulus and return the raw modulus bytes.
///
/// Takes the full PGP-signed message (as returned by `POST /auth/v4/info`),
/// verifies it against Proton's embedded public key, and returns the decoded
/// 256-byte modulus (big-endian).
pub fn verify_modulus_signature(pgp_signed_modulus: &str) -> Result<Vec<u8>> {
    let (signed_msg, _) = CleartextSignedMessage::from_string(pgp_signed_modulus)
        .map_err(|e| Error::Crypto(format!("failed to parse PGP signed message: {e}")))?;

    let (pub_key, _) = SignedPublicKey::from_string(PROTON_SRP_MODULUS_KEY)
        .map_err(|e| Error::Crypto(format!("failed to parse Proton public key: {e}")))?;

    signed_msg
        .verify(&pub_key)
        .map_err(|e| Error::Crypto(format!("modulus signature verification failed: {e}")))?;

    // Extract base64 modulus from the cleartext body.
    // Strip any whitespace since base64::STANDARD is strict.
    let b64: String = signed_msg
        .text()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();

    STANDARD
        .decode(&b64)
        .map_err(|e| Error::Crypto(format!("modulus base64 decode failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_modulus_signature_rejects_plain_base64() {
        let err = verify_modulus_signature("aGVsbG8=").unwrap_err();
        assert!(
            err.to_string().contains("failed to parse"),
            "expected parse error, got: {err}"
        );
    }

    #[test]
    fn verify_modulus_signature_rejects_empty_input() {
        let err = verify_modulus_signature("").unwrap_err();
        assert!(
            err.to_string().contains("failed to parse"),
            "expected parse error, got: {err}"
        );
    }
}
