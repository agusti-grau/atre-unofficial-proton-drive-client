//! SRP-6a implementation for Proton's authentication protocol.
//!
//! A line-by-line port of `ProtonMail/go-srp` (`srp.go`, `GenerateProofs`).
//!
//! | Parameter | Value |
//! |-----------|-------|
//! | Prime N   | 2048-bit safe prime, PGP-signed, fetched from API |
//! | Generator g | 2 |
//! | Hash H    | `expand_hash` (4× SHA-512, 256-byte output) |
//! | Integer encoding | **Little-endian**, zero-padded to 256 bytes |
//! | k (multiplier) | `H(g ‖ N) mod N` |
//! | u (scramble) | `H(A ‖ B)` |
//! | x (password key) | `H(bcrypt_output ‖ modulus_bytes)` |
//! | S (shared secret) | `(B − k·g^x)^(u·x + a mod (N−1)) mod N` |
//! | M1 (client proof) | `H(A ‖ B ‖ S)` — S itself, not a hash of it |
//! | M2 (server proof) | `H(A ‖ M1 ‖ S)` |
//!
//! Verified against the go-srp test vector (`TestSRPauth`) in the unit tests.

use base64::{engine::general_purpose::STANDARD, Engine};
use num_bigint::{BigUint, RandBigInt};
use num_traits::{One, Zero};
use sha2::{Digest, Sha512};

use crate::{Error, Result};

const GENERATOR: u64 = 2;
/// Bit length of Proton's SRP modulus.
const SRP_BITS: u64 = 2048;
/// All SRP values are padded to this size on the wire (2048 bits).
const SRP_LEN: usize = 256;

/// SRP client proofs ready to be sent to the server.
pub struct SrpProof {
    /// Base64-encoded little-endian client ephemeral A (256 bytes).
    pub client_ephemeral: String,
    /// Base64-encoded client proof M1 (256 bytes).
    pub client_proof: String,
    /// Expected server proof M2 — compare against `AuthResponse.server_proof`.
    pub expected_server_proof: String,
}

/// Compute SRP-6a client proofs for Proton's auth v4.
///
/// # Arguments
/// - `bcrypt_output` — Full bcrypt output string as raw bytes
///   (from [`super::password::hash_password`]).
/// - `modulus_bytes` — Raw 256-byte little-endian prime N
///   (decoded from the PGP-signed modulus field).
/// - `server_ephemeral_b64` — Base64-encoded server ephemeral B.
pub fn generate_srp_proof(
    bcrypt_output: &[u8],
    modulus_bytes: &[u8],
    server_ephemeral_b64: &str,
) -> Result<SrpProof> {
    let n = BigUint::from_bytes_le(modulus_bytes);
    let n_minus_one = &n - BigUint::one();
    // Same bounds as go-srp: 2·bitLength < a < N−1, so g^a wraps the modulus.
    let lower = BigUint::from(SRP_BITS * 2);
    let mut rng = rand::rngs::OsRng;
    loop {
        let secret = rng.gen_biguint_below(&n_minus_one);
        if secret <= lower {
            continue;
        }
        match generate_srp_proof_with_secret(
            bcrypt_output,
            modulus_bytes,
            server_ephemeral_b64,
            &secret,
        ) {
            // u == 0 is astronomically unlikely; go-srp retries with a new secret.
            Err(Error::Srp(ref m)) if m == "u = 0" => continue,
            other => return other,
        }
    }
}

/// Deterministic core of [`generate_srp_proof`] with an explicit client secret `a`.
///
/// Exposed for test vectors only; production code must use [`generate_srp_proof`].
#[doc(hidden)]
pub fn generate_srp_proof_with_secret(
    bcrypt_output: &[u8],
    modulus_bytes: &[u8],
    server_ephemeral_b64: &str,
    secret: &BigUint,
) -> Result<SrpProof> {
    let b_bytes = STANDARD.decode(server_ephemeral_b64)?;

    let n = BigUint::from_bytes_le(modulus_bytes);
    let b = BigUint::from_bytes_le(&b_bytes);
    let g = BigUint::from(GENERATOR);
    check_params(&n, &b, &g)?;
    let n_minus_one = &n - BigUint::one();

    // k = H(g ‖ N) mod N
    let k = {
        let mut buf = le_padded(&g, SRP_LEN)?;
        buf.extend(le_padded(&n, SRP_LEN)?);
        BigUint::from_bytes_le(&expand_hash(&buf)) % &n
    };
    if k <= BigUint::one() || k >= n_minus_one {
        return Err(Error::Srp("SRP multiplier out of bounds".into()));
    }

    // A = g^a mod N
    let a_bytes = le_padded(&g.modpow(secret, &n), SRP_LEN)?;

    // u = H(A ‖ B), B exactly as sent by the server.
    let u = {
        let mut buf = a_bytes.clone();
        buf.extend_from_slice(&b_bytes);
        BigUint::from_bytes_le(&expand_hash(&buf))
    };
    if u.is_zero() {
        return Err(Error::Srp("u = 0".into()));
    }

    // x = H(bcrypt_output ‖ modulus_bytes)
    let x = {
        let mut buf = bcrypt_output.to_vec();
        buf.extend_from_slice(modulus_bytes);
        BigUint::from_bytes_le(&expand_hash(&buf))
    };

    // S = (B − k·g^x mod N)^((u·x + a) mod (N−1)) mod N
    let kgx = (&k * g.modpow(&x, &n)) % &n;
    let base = ((&b % &n) + &n - kgx) % &n;
    let exponent = ((&u * &x) % &n_minus_one + secret) % &n_minus_one;
    let s_bytes = le_padded(&base.modpow(&exponent, &n), SRP_LEN)?;

    // M1 = H(A ‖ B ‖ S)
    let m1 = expand_hash(&[a_bytes.as_slice(), &b_bytes, &s_bytes].concat());
    // M2 = H(A ‖ M1 ‖ S)
    let m2 = expand_hash(&[a_bytes.as_slice(), &m1, &s_bytes].concat());

    Ok(SrpProof {
        client_ephemeral: STANDARD.encode(&a_bytes),
        client_proof: STANDARD.encode(m1),
        expected_server_proof: STANDARD.encode(m2),
    })
}

/// Parameter checks from go-srp `checkParams`.
fn check_params(n: &BigUint, b: &BigUint, g: &BigUint) -> Result<()> {
    if n.bits() != SRP_BITS {
        return Err(Error::Srp(format!(
            "modulus has {} bits, expected {SRP_BITS}",
            n.bits()
        )));
    }
    // N ≡ 3 (mod 8): odd, (N−1)/2 odd, and 2 is a non-square generator.
    if (n % 8u32) != BigUint::from(3u32) {
        return Err(Error::Srp("modulus is not 3 mod 8".into()));
    }
    let n_minus_one = n - BigUint::one();
    if *b <= BigUint::one() || *b >= n_minus_one {
        return Err(Error::Srp("Invalid server ephemeral B".into()));
    }
    // Lucas test with base 2: 2^((N−1)/2) ≡ −1 (mod N).
    if g.modpow(&(n >> 1u32), n) != n_minus_one {
        return Err(Error::Srp("modulus is not prime".into()));
    }
    Ok(())
}

/// Strip the PGP signed-message envelope and return the raw modulus bytes.
///
/// Proton delivers N inside a PGP signed message:
/// ```text
/// -----BEGIN PGP SIGNED MESSAGE-----
/// Hash: SHA256
///
/// <base64-encoded modulus (big-endian)>
/// -----BEGIN PGP SIGNATURE-----
/// …
/// ```
///
/// Note: Signature verification is now handled by
/// [`crate::crypto::verify_modulus_signature`] before this is called.
pub fn decode_modulus(pgp_or_b64: &str) -> Result<Vec<u8>> {
    let b64 = if pgp_or_b64.contains("-----BEGIN PGP SIGNED MESSAGE-----") {
        let after_headers = pgp_or_b64
            .find("\n\n")
            .map(|i| &pgp_or_b64[i + 2..])
            .unwrap_or(pgp_or_b64);
        let end = after_headers
            .find("\n-----BEGIN PGP SIGNATURE-----")
            .unwrap_or(after_headers.len());
        after_headers[..end].trim()
    } else {
        pgp_or_b64.trim()
    };

    Ok(STANDARD.decode(b64)?)
}

// ── Core crypto primitives ─────────────────────────────────────────────────

/// `expand_hash(data)` = SHA-512(data‖0) ‖ SHA-512(data‖1) ‖ SHA-512(data‖2) ‖ SHA-512(data‖3)
///
/// Produces a 256-byte digest used everywhere in Proton's SRP in place of plain SHA-512.
pub fn expand_hash(data: &[u8]) -> [u8; 256] {
    let mut out = [0u8; 256];
    for i in 0u8..4 {
        let mut input = data.to_vec();
        input.push(i);
        let hash: [u8; 64] = Sha512::digest(&input).into();
        out[i as usize * 64..(i as usize + 1) * 64].copy_from_slice(&hash);
    }
    out
}

/// Serialize `n` as little-endian bytes, right-zero-padded to exactly `len` bytes.
///
/// Returns an error if `n` does not fit in `len` bytes.
pub fn le_padded(n: &BigUint, len: usize) -> crate::Result<Vec<u8>> {
    let mut raw = n.to_bytes_le();
    if raw.len() > len {
        return Err(crate::Error::Srp(format!(
            "value does not fit in {len} bytes"
        )));
    }
    raw.resize(len, 0);
    Ok(raw)
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use num_bigint::BigUint;

    // ── expand_hash ────────────────────────────────────────────────────────

    #[test]
    fn expand_hash_output_is_256_bytes() {
        let out = expand_hash(b"hello");
        assert_eq!(out.len(), 256);
    }

    #[test]
    fn expand_hash_first_64_bytes_match_sha512_with_suffix_0() {
        use sha2::{Digest, Sha512};
        let data = b"proton-drive-test";
        let expected: [u8; 64] = Sha512::digest([data.as_ref(), &[0u8]].concat()).into();
        let got = expand_hash(data);
        assert_eq!(&got[..64], &expected[..]);
    }

    #[test]
    fn expand_hash_last_64_bytes_match_sha512_with_suffix_3() {
        use sha2::{Digest, Sha512};
        let data = b"proton-drive-test";
        let expected: [u8; 64] = Sha512::digest([data.as_ref(), &[3u8]].concat()).into();
        let got = expand_hash(data);
        assert_eq!(&got[192..], &expected[..]);
    }

    #[test]
    fn expand_hash_is_deterministic() {
        assert_eq!(expand_hash(b"same"), expand_hash(b"same"));
    }

    #[test]
    fn expand_hash_differs_for_different_inputs() {
        assert_ne!(expand_hash(b"aaa"), expand_hash(b"bbb"));
    }

    // ── le_padded ──────────────────────────────────────────────────────────

    #[test]
    fn le_padded_pads_short_value() {
        let n = BigUint::from(2u32);
        assert_eq!(le_padded(&n, 4).unwrap(), vec![2, 0, 0, 0]);
    }

    #[test]
    fn le_padded_exact_length() {
        let n = BigUint::from(0x0102u32);
        assert_eq!(le_padded(&n, 2).unwrap(), vec![2, 1]);
    }

    #[test]
    fn le_padded_rejects_overflow() {
        let n = BigUint::from(256u32);
        assert!(le_padded(&n, 1).is_err());
    }

    // ── SRP math: round-trip (S_client == S_server) ────────────────────────
    //
    // Uses a small safe prime p=23 (2*11+1) to verify the SRP equations
    // without requiring 2048-bit arithmetic in the test.

    fn srp_round_trip_with_prime(p: u64, x_val: u64) {
        let n = BigUint::from(p);
        let g = BigUint::from(2u64);
        let a = BigUint::from(5u64); // client secret
        let b = BigUint::from(3u64); // server secret

        // Fake k and u (just arbitrary small values for math verification)
        let k = BigUint::from(7u64);
        let u = BigUint::from(11u64);
        let x = BigUint::from(x_val);

        // v = g^x mod N  (password verifier, stored on server)
        let v = g.modpow(&x, &n);
        // A = g^a mod N, B = (k*v + g^b) mod N
        let big_a = g.modpow(&a, &n);
        let big_b = ((&k * &v) + g.modpow(&b, &n)) % &n;

        // Client S
        let gx = g.modpow(&x, &n);
        let kgx = (&k * &gx) % &n;
        let diff = if big_b >= kgx {
            big_b.clone() - &kgx
        } else {
            big_b.clone() + &n - &kgx
        };
        let client_s = diff.modpow(&(&a + &u * &x), &n);

        // Server S = (A * v^u)^b mod N
        let server_s = (&big_a * v.modpow(&u, &n) % &n).modpow(&b, &n);

        assert_eq!(client_s, server_s, "S_client must equal S_server");
    }

    #[test]
    fn srp_client_and_server_share_same_secret_p23() {
        srp_round_trip_with_prime(23, 2);
    }

    #[test]
    fn srp_client_and_server_share_same_secret_p47() {
        // 47 = 2*23+1, also a safe prime
        srp_round_trip_with_prime(47, 3);
    }

    // ── decode_modulus ─────────────────────────────────────────────────────

    #[test]
    fn decode_modulus_strips_pgp_wrapper() {
        let pgp = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\naGVsbG8=\n-----BEGIN PGP SIGNATURE-----\nfake\n-----END PGP SIGNATURE-----";
        let bytes = decode_modulus(pgp).unwrap();
        assert_eq!(bytes, b"hello");
    }

    #[test]
    fn decode_modulus_plain_base64() {
        let b64 = "aGVsbG8="; // "hello"
        let bytes = decode_modulus(b64).unwrap();
        assert_eq!(bytes, b"hello");
    }

    // ── go-srp reference vector (TestSRPauth) ─────────────────────────────
    //
    // Modulus, B, salt, credentials and expected proofs are copied from
    // ProtonMail/go-srp srp_test.go.  The client secret is the first value
    // drawn by go-srp from math/rand seeded with 42 (as its test does),
    // extracted by running go-srp itself.

    const GOSRP_MODULUS: &str = "W2z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7PkNvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJZ/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ==";
    const GOSRP_B: &str = "l13IQSVFBEV0ZZREuRQ4ZgP6OpGiIfIjbSDYQG3Yp39FkT2B/k3n1ZhwqrAdy+qvPPFq/le0b7UDtayoX4aOTJihoRvifas8Hr3icd9nAHqd0TUBbkZkT6Iy6UpzmirCXQtEhvGQIdOLuwvy+vZWh24G2ahBM75dAqwkP961EJMh67/I5PA5hJdQZjdPT5luCyVa7BS1d9ZdmuR0/VCjUOdJbYjgtIH7BQoZs+KacjhUN8gybu+fsycvTK3eC+9mCN2Y6GdsuCMuR3pFB0RF9eKae7cA6RbJfF1bjm0nNfWLXzgKguKBOeF3GEAsnCgK68q82/pq9etiUDizUlUBcA==";
    const GOSRP_SECRET_LE: &str = "sZJW0Jr9ysC6dIn/J+1va1fjqD8CFsHUDkFE8/1HiUlhEI5lFzhuBSuOgiYjyQU/J15wKeGydFtawi3copbncXAcHKEA2ge2LGlfiC3N2gDhhygQDL79/hJXW0ngw3uu88TG4wztipcWBmJ4WkZDqjyQPO1CihBRp4IbiK6vCxuOx6LPeVV8h6IuzgSsGt0TrI9tVOrrHP5PjD7W6D6EutxM42+9S57ngY50TuWCb57aj+EpGfn0HbQCvHXTYT8IWAebcODLGoQ1hYhMFNbADFulOw2fnwx6YZtCdk2b199Snd0JupI+NNnJCVLyhBRbn+hytEufu5cbv2Sxln+MUw==";
    const GOSRP_A: &str = "mK+eSMosfZO/Cs5s+vcbjpsN7F8UAObwlKKnCy/z9FpoMRM2PfTe5ywLBgffmLYaapPq7XOxaqaj08kcZLHcM1fIA2JQZZTKPnESN1qAQztJ3/YHMI0op6yBgzx9803OjIznjCD2B3XBSMOHIG4oG0UwocsIX32hiMnYlMMkt8NGrityPlnmEbxpRna3fu9LEZ+v0uo6PjKCrO7+9E3uaMi64HadXBfyx2raBFFwA+yh7FvE7U+hl3AJclEre4d8pmfhMdxXze1soJI8fMuqaa07rY0r0rF5mLLTuqTIGRFkU1qG9loq9+IMsSwgkt1P3ghW63JK7Y6LWdDy0d6cAg==";
    const GOSRP_M1: &str = "Qb+1+jEqHRqpJ3nEJX2FEj0kXgCIWHngO0eT4R2Idkwke/ceCIUmQa0RfTYU53ybO1AVergtb7N0W/3bathdHT9FAHhy0vDGQDg/yPnuUneqV76NuU+pQHnO83gcjmZjDq/zvRRSD7dtIORRK97xhdR9W9bG5XRGr2c9Zev40YVcXgUiNUG/0zHSKQfEhUpMKxdauKtGC+dZnZzU6xaU0qvulYEsraawurRf0b1VXwohM6KE52Fj5xlS2FWZ3Mg0WIOC5KW5ziI6QirEUDK2pH/Rxvu4HcW9aMuppUmHk9Bm6kdg99o3vl0G7OgmEI7y6iyEYmXqH44XGORJ2sDMxQ==";
    const GOSRP_M2: &str = "SLCSIClioSAtozauZZzcJuVPyY+MjnxfJSgEe9y6RafgjlPqnhQTZclRKPGsEhxVyWan7PIzhL+frPyZNaE1QaV5zbqz1yf9RXpGyTjZwU3FuVCJpkhp6iiCK3Wd2SemxawFXC06dgAdJ7I3HKvfkXeMANOUUh5ofjnJtXg42OGp4x1lKoFcH+IbB/CvRNQCmRTyhOiBJmZyUFwxHXLT/h+PlD0XSehcyybIIBIsscQ7ZPVPxQw4BqlqoYzTjjXPJxLxeQUQm2g9bPzT+izuR0VOPDtjt+dXrWny90k2nzS0Bs2YvNIqbJn1aQwFZr42p/O1I9n5S3mYtMgGk/7b1g==";
    /// go-srp `HashPassword(4, "abc123", salt, modulus)` = H(bcrypt ‖ N).
    const GOSRP_X: &str = "UHwyXL718YTYWiTYh8/LPLSBa7DgezL5QJXZEgzEeeomD0Mf62Zu6qNkQj0z/sDxf3fIGTn0U8gk4jWCBLMnmY5jPwvTX63SyvmWpF6LiMhWvz6bUZh+5z/hGQiI/YdRE4DW+2PXAmnGQJZ1MgTouDnLLavGuvSrC0qzzI37QNUDyAtFWwrXwbNqhpWUa1PQDJ+gHpQjnCXa7dVlpj5TQbDvPEZ9JrA7c37TopINerrBmU/jhcPUFp8EHwsScuRxxDBXIkYBP1gIVTtJSTPLXWKJlrdqNzHuJXxOrpeOiDjuIDFhWK2v/gXbyfwp53ph80VPd3eRPQWpCkO3iqKWUg==";

    fn gosrp_bcrypt() -> Vec<u8> {
        crate::auth::password::hash_password("abc123", "yKlc5/CvObfoiw==").unwrap()
    }

    #[test]
    fn hashed_password_matches_go_srp() {
        let modulus = STANDARD.decode(GOSRP_MODULUS).unwrap();
        let x = expand_hash(&[gosrp_bcrypt(), modulus].concat());
        assert_eq!(STANDARD.encode(x), GOSRP_X);
    }

    #[test]
    fn srp_proofs_match_go_srp_vector() {
        let modulus = STANDARD.decode(GOSRP_MODULUS).unwrap();
        let secret = BigUint::from_bytes_le(&STANDARD.decode(GOSRP_SECRET_LE).unwrap());
        let proof =
            generate_srp_proof_with_secret(&gosrp_bcrypt(), &modulus, GOSRP_B, &secret).unwrap();
        assert_eq!(proof.client_ephemeral, GOSRP_A, "A");
        assert_eq!(proof.client_proof, GOSRP_M1, "M1");
        assert_eq!(proof.expected_server_proof, GOSRP_M2, "M2");
    }

    #[test]
    fn random_proof_has_valid_shape() {
        let modulus = STANDARD.decode(GOSRP_MODULUS).unwrap();
        let proof = generate_srp_proof(&gosrp_bcrypt(), &modulus, GOSRP_B).unwrap();
        assert_eq!(STANDARD.decode(&proof.client_ephemeral).unwrap().len(), 256);
        assert_eq!(STANDARD.decode(&proof.client_proof).unwrap().len(), 256);
        assert_ne!(proof.client_ephemeral, GOSRP_A);
    }

    #[test]
    fn rejects_out_of_range_server_ephemeral() {
        let modulus = STANDARD.decode(GOSRP_MODULUS).unwrap();
        let one = STANDARD.encode(le_padded(&BigUint::one(), 256).unwrap());
        assert!(generate_srp_proof(&gosrp_bcrypt(), &modulus, &one).is_err());
    }

    #[test]
    fn rejects_bad_modulus() {
        let bad = vec![0xffu8; 256];
        assert!(generate_srp_proof(&gosrp_bcrypt(), &bad, GOSRP_B).is_err());
    }
}
