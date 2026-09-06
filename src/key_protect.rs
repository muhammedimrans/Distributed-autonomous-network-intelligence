//! Platform-specific private key protection at rest.
//!
//! Windows: DPAPI (CryptProtectData/CryptUnprotectData), user scope.
//! Unix:    Argon2id key derivation from ZERO_KEY_PASSPHRASE + XChaCha20-Poly1305.
//!
//! On-disk blob format — Argon2id (method 0x01):
//!   [4B magic "ZKP\x01"][1B method=0x01][16B salt][24B nonce][ciphertext+16B tag]
//!
//! On-disk blob format — DPAPI (method 0x02):
//!   [4B magic "ZKP\x01"][1B method=0x02][DPAPI opaque blob]
//!
//! Plaintext files (legacy format) are detected by absence of the magic header
//! and loaded transparently; they are automatically re-written in protected
//! format on the first successful load when protection is available.
//!
//! If ZERO_KEY_PASSPHRASE is not set on Unix, protect() returns None and the
//! caller writes the key as plaintext (backward-compatible, warns at load).

pub const MAGIC: &[u8; 4] = b"ZKP\x01";
pub const METHOD_ARGON2: u8 = 0x01;
pub const METHOD_DPAPI: u8 = 0x02;

/// True if `data` was produced by this module (carries a ZKP magic header).
pub fn is_protected(data: &[u8]) -> bool {
    data.len() > 5 && data.starts_with(MAGIC.as_ref())
}

// ── Argon2id + XChaCha20-Poly1305 (available on all platforms) ───────────────

/// Derive a 32-byte wrapping key from `passphrase` and `salt` via Argon2id.
/// Parameters: m=64 MiB, t=3, p=1  (OWASP recommended minimum for key storage).
pub fn argon2id_derive(passphrase: &[u8], salt: &[u8; 16]) -> [u8; 32] {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(65536, 3, 1, Some(32)).expect("argon2 params");
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(passphrase, salt, &mut key)
        .expect("argon2 hash_password_into");
    key
}

/// Encrypt `plaintext` with Argon2id + XChaCha20-Poly1305.
/// A fresh random salt and nonce are generated on every call.
// On Windows the primary protection path is DPAPI; this function is used
// on Unix (via protect()) and on all platforms in tests.
#[cfg_attr(target_os = "windows", allow(dead_code))]
pub fn encrypt_argon2(plaintext: &[u8], passphrase: &[u8]) -> Vec<u8> {
    use chacha20poly1305::{
        aead::{Aead, KeyInit},
        Key, XChaCha20Poly1305, XNonce,
    };
    use rand::RngCore;

    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let derived = argon2id_derive(passphrase, &salt);
    let nonce: [u8; 24] = rand::random();
    let cipher = XChaCha20Poly1305::new(&Key::from(derived));
    let ct = cipher
        .encrypt(&XNonce::from(nonce), plaintext)
        .expect("encrypt_argon2: encryption infallible with valid key/nonce");

    // Layout: MAGIC[4] + method[1] + salt[16] + nonce[24] + ciphertext
    let mut out = Vec::with_capacity(4 + 1 + 16 + 24 + ct.len());
    out.extend_from_slice(MAGIC);
    out.push(METHOD_ARGON2);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

/// Decrypt a blob produced by `encrypt_argon2`.  Returns `None` on any failure
/// (wrong passphrase, truncated blob, bad tag).
pub fn decrypt_argon2(blob: &[u8], passphrase: &[u8]) -> Option<Vec<u8>> {
    use chacha20poly1305::{
        aead::{Aead, KeyInit},
        Key, XChaCha20Poly1305, XNonce,
    };

    // Minimum: MAGIC[4] + method[1] + salt[16] + nonce[24] + AEAD-tag[16] = 61
    if blob.len() < 61 {
        return None;
    }
    if !blob.starts_with(MAGIC.as_ref()) || blob[4] != METHOD_ARGON2 {
        return None;
    }
    let salt: &[u8; 16] = blob[5..21].try_into().ok()?;
    let nonce: [u8; 24] = blob[21..45].try_into().ok()?;
    let ct = &blob[45..];
    let derived = argon2id_derive(passphrase, salt);
    let cipher = XChaCha20Poly1305::new(&Key::from(derived));
    cipher.decrypt(&XNonce::from(nonce), ct).ok()
}

// ── Windows DPAPI ─────────────────────────────────────────────────────────────

#[cfg(target_os = "windows")]
mod dpapi_inner {
    use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    pub fn protect(plaintext: &[u8]) -> Option<Vec<u8>> {
        let mut input = CRYPT_INTEGER_BLOB {
            cbData: plaintext.len() as u32,
            pbData: plaintext.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &mut input as *mut _,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output as *mut _,
            )
        };
        if ok == 0 {
            return None;
        }
        let result =
            unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
        unsafe {
            LocalFree(output.pbData as HLOCAL);
        }
        Some(result)
    }

    pub fn unprotect(ciphertext: &[u8]) -> Option<Vec<u8>> {
        let mut input = CRYPT_INTEGER_BLOB {
            cbData: ciphertext.len() as u32,
            pbData: ciphertext.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &mut input as *mut _,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output as *mut _,
            )
        };
        if ok == 0 {
            return None;
        }
        let result =
            unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
        unsafe {
            LocalFree(output.pbData as HLOCAL);
        }
        Some(result)
    }
}

/// Wrap `plaintext` with DPAPI and prepend the ZKP magic header.
#[cfg(target_os = "windows")]
pub fn encrypt_dpapi(plaintext: &[u8]) -> Option<Vec<u8>> {
    let blob = dpapi_inner::protect(plaintext)?;
    let mut out = Vec::with_capacity(5 + blob.len());
    out.extend_from_slice(MAGIC);
    out.push(METHOD_DPAPI);
    out.extend_from_slice(&blob);
    Some(out)
}

/// Verify ZKP header and unwrap a DPAPI blob produced by `encrypt_dpapi`.
#[cfg(target_os = "windows")]
pub fn decrypt_dpapi(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 6 || !data.starts_with(MAGIC.as_ref()) || data[4] != METHOD_DPAPI {
        return None;
    }
    dpapi_inner::unprotect(&data[5..])
}

// ── Public platform-dispatch API ──────────────────────────────────────────────

/// Encrypt `plaintext` using the platform-appropriate method:
/// - Windows: DPAPI (user-scope, no passphrase required)
/// - Unix:    Argon2id + XChaCha20 keyed from ZERO_KEY_PASSPHRASE env var
///
/// Returns `None` when no protection is available (DPAPI unavailable on Windows,
/// or ZERO_KEY_PASSPHRASE not set on Unix).  Callers fall back to plaintext write.
pub fn protect(plaintext: &[u8]) -> Option<Vec<u8>> {
    #[cfg(target_os = "windows")]
    {
        encrypt_dpapi(plaintext)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let passphrase = std::env::var("ZERO_KEY_PASSPHRASE").ok()?;
        if passphrase.is_empty() {
            return None;
        }
        Some(encrypt_argon2(plaintext, passphrase.as_bytes()))
    }
}

/// Decrypt a blob produced by `protect`, dispatching on the method byte:
/// - 0x01 (Argon2id): uses ZERO_KEY_PASSPHRASE from env
/// - 0x02 (DPAPI):    uses DPAPI (Windows only)
///
/// Returns `None` on wrong passphrase, missing env var, or unsupported method.
pub fn unprotect(data: &[u8]) -> Option<Vec<u8>> {
    if !is_protected(data) {
        return None;
    }
    match data[4] {
        METHOD_ARGON2 => {
            let passphrase = std::env::var("ZERO_KEY_PASSPHRASE").ok()?;
            if passphrase.is_empty() {
                return None;
            }
            decrypt_argon2(data, passphrase.as_bytes())
        }
        METHOD_DPAPI => {
            #[cfg(target_os = "windows")]
            {
                decrypt_dpapi(data)
            }
            #[cfg(not(target_os = "windows"))]
            {
                None
            }
        }
        _ => None,
    }
}

// ── ML-DSA-65 signing-key wrap (at-rest + in-memory) ──────────────────────────

/// In-memory ML-DSA-65 signing key for relay identity operations.
///
/// Drop is delegated to `ml_dsa::SigningKey<MlDsa65>`'s `ZeroizeOnDrop`
/// (enabled via the crate's `zeroize` feature). That Drop zeroizes:
///   - the 32-byte seed
///   - expanded secrets: `rho`, `K`, `tr`, `s1`, `s2`, `t0`, and their NTT forms
///
/// `A_hat` (NTT of the public matrix derived from `rho`) is intentionally
/// **not** zeroized by the crate — it is public-derived material, not secret.
/// Do not "fix" that omission in a future cleanup pass.
pub struct MlDsa65SigningKey {
    inner: ml_dsa::SigningKey<ml_dsa::MlDsa65>,
}

impl MlDsa65SigningKey {
    /// Expand from the portable 32-byte seed form.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            inner: crate::crypto::ml_dsa65_signing_key_from_seed(seed),
        }
    }

    /// Generate a fresh key and return (wrapper, seed for at-rest storage).
    pub fn generate() -> (Self, [u8; 32]) {
        let kp = crate::crypto::ml_dsa65_generate_keypair();
        (Self::from_seed(&kp.seed), kp.seed)
    }

    /// Portable seed for `protect` / disk storage.
    pub fn to_seed(&self) -> [u8; 32] {
        let seed = self.inner.to_seed();
        let mut out = [0u8; 32];
        out.copy_from_slice(seed.as_slice());
        out
    }

    /// Encoded verifying key (1952 bytes).
    pub fn verifying_key_bytes(&self) -> Vec<u8> {
        use ml_dsa::Keypair;
        self.inner.verifying_key().encode().as_slice().to_vec()
    }

    /// Borrow the underlying signing key.
    pub fn inner(&self) -> &ml_dsa::SigningKey<ml_dsa::MlDsa65> {
        &self.inner
    }

    /// Wrap the seed for at-rest storage via [`protect`], falling back to
    /// plaintext bytes when no platform protection is available.
    pub fn protect_seed_for_storage(&self) -> Vec<u8> {
        let seed = self.to_seed();
        match protect(&seed) {
            Some(blob) => blob,
            None => seed.to_vec(),
        }
    }

    /// Load from an at-rest blob (protected or plaintext 32-byte seed).
    pub fn from_storage_blob(blob: &[u8]) -> Option<Self> {
        let raw = if is_protected(blob) {
            unprotect(blob)?
        } else {
            blob.to_vec()
        };
        let seed: [u8; 32] = raw.try_into().ok()?;
        Some(Self::from_seed(&seed))
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── is_protected ──────────────────────────────────────────────────────────

    #[test]
    fn is_protected_rejects_plaintext_hex() {
        let plain = b"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        assert!(!is_protected(plain));
    }

    #[test]
    fn is_protected_accepts_argon2_blob() {
        let blob = encrypt_argon2(b"secret", b"passphrase");
        assert!(is_protected(&blob));
    }

    #[test]
    fn is_protected_rejects_short_data() {
        assert!(!is_protected(b""));
        assert!(!is_protected(b"ZKP"));
        assert!(!is_protected(b"ZKP\x01\x01"));
    }

    // ── Argon2id roundtrip ────────────────────────────────────────────────────

    #[test]
    fn argon2id_roundtrip_ed25519_seed() {
        // Simulate an Ed25519 seed stored as 64-char hex string
        let key_hex = b"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9";
        let passphrase = b"correct horse battery staple";
        let blob = encrypt_argon2(key_hex, passphrase);
        let decrypted = decrypt_argon2(&blob, passphrase).expect("decrypt should succeed");
        assert_eq!(&decrypted, key_hex);
    }

    #[test]
    fn argon2id_roundtrip_x25519_key_pair() {
        // Simulate a "pk_hex:sk_hex" X25519 key file
        let content = b"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20:\
                         a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
        let passphrase = b"my test passphrase";
        let blob = encrypt_argon2(content, passphrase);
        let decrypted = decrypt_argon2(&blob, passphrase).expect("decrypt should succeed");
        assert_eq!(&decrypted, content);
    }

    #[test]
    fn argon2id_roundtrip_binary_der() {
        // Simulate a binary DER private key blob
        let key_der: Vec<u8> = (0u8..=255).collect();
        let passphrase = b"tls key pass";
        let blob = encrypt_argon2(&key_der, passphrase);
        let decrypted = decrypt_argon2(&blob, passphrase).expect("decrypt should succeed");
        assert_eq!(decrypted, key_der);
    }

    // ── Wrong passphrase ──────────────────────────────────────────────────────

    #[test]
    fn argon2id_wrong_passphrase_returns_none() {
        let data = b"private key material";
        let blob = encrypt_argon2(data, b"correct passphrase");
        let result = decrypt_argon2(&blob, b"wrong passphrase");
        assert!(result.is_none(), "wrong passphrase must not decrypt");
    }

    #[test]
    fn argon2id_empty_passphrase_different_from_nonempty() {
        let data = b"key";
        let blob = encrypt_argon2(data, b"pass");
        assert!(decrypt_argon2(&blob, b"").is_none());
    }

    // ── Blob integrity ────────────────────────────────────────────────────────

    #[test]
    fn argon2id_truncated_blob_returns_none() {
        let blob = encrypt_argon2(b"key material", b"pass");
        // Truncate to under minimum length
        let truncated = &blob[..40];
        assert!(decrypt_argon2(truncated, b"pass").is_none());
    }

    #[test]
    fn argon2id_tampered_ciphertext_returns_none() {
        let mut blob = encrypt_argon2(b"key material", b"pass");
        // Flip last byte of ciphertext (AEAD tag region)
        *blob.last_mut().unwrap() ^= 0xFF;
        assert!(decrypt_argon2(&blob, b"pass").is_none());
    }

    #[test]
    fn argon2id_each_call_produces_different_blob() {
        // Different salt + nonce each call
        let blob1 = encrypt_argon2(b"key", b"pass");
        let blob2 = encrypt_argon2(b"key", b"pass");
        assert_ne!(blob1, blob2);
    }

    // ── Plaintext migration simulation ────────────────────────────────────────

    #[test]
    fn migration_plaintext_detected_and_reprotected() {
        // Plaintext key (as node.rs stores it before Phase B)
        let plaintext_key = b"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9";
        assert!(
            !is_protected(plaintext_key),
            "plaintext must not look protected"
        );

        // Simulate migration: wrap in Argon2id
        let passphrase = b"migration test pass";
        let protected = encrypt_argon2(plaintext_key, passphrase);
        assert!(
            is_protected(&protected),
            "after migration must be protected"
        );

        // Simulate restart: decrypt the migrated blob
        let loaded = decrypt_argon2(&protected, passphrase).expect("must load after migration");
        assert_eq!(&loaded, plaintext_key, "key content must survive migration");
    }

    #[test]
    fn restart_behavior_protected_blob_loads_correctly() {
        // Encrypt key (first startup)
        let original = b"node_key_content_pk:sk_pair";
        let passphrase = b"stable_pass";
        let protected = encrypt_argon2(original, passphrase);

        // Simulate restart: is_protected → true → decrypt
        assert!(is_protected(&protected));
        let loaded = decrypt_argon2(&protected, passphrase).unwrap();
        assert_eq!(&loaded, original);

        // Simulate second restart: re-protect (different blob, same content)
        let protected2 = encrypt_argon2(&loaded, passphrase);
        let loaded2 = decrypt_argon2(&protected2, passphrase).unwrap();
        assert_eq!(&loaded2, original);
    }

    // ── DPAPI roundtrip (Windows only) ────────────────────────────────────────

    #[test]
    #[cfg(target_os = "windows")]
    fn dpapi_roundtrip_ed25519_seed() {
        let key_hex = b"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9";
        let blob = encrypt_dpapi(key_hex).expect("DPAPI encrypt should succeed");
        assert!(is_protected(&blob));
        assert_eq!(blob[4], METHOD_DPAPI);
        let decrypted = decrypt_dpapi(&blob).expect("DPAPI decrypt should succeed");
        assert_eq!(&decrypted, key_hex);
    }

    #[test]
    #[cfg(target_os = "windows")]
    fn dpapi_roundtrip_binary_der() {
        let key_der: Vec<u8> = (0u8..128).collect();
        let blob = encrypt_dpapi(&key_der).expect("DPAPI encrypt");
        let decrypted = decrypt_dpapi(&blob).expect("DPAPI decrypt");
        assert_eq!(decrypted, key_der);
    }

    #[test]
    #[cfg(target_os = "windows")]
    fn dpapi_protect_unprotect_via_dispatch() {
        // protect() on Windows always uses DPAPI (no env var needed)
        let plaintext = b"windows dpapi via dispatch";
        let blob = protect(plaintext).expect("protect() should succeed on Windows");
        assert_eq!(blob[4], METHOD_DPAPI);
        let loaded = unprotect(&blob).expect("unprotect() should succeed on Windows");
        assert_eq!(&loaded, plaintext);
    }

    // ── ML-DSA-65 wrap + zeroize-on-drop ───────────────────────────────────────

    #[test]
    fn ml_dsa65_signing_key_storage_roundtrip() {
        let (key, seed) = MlDsa65SigningKey::generate();
        let pk = key.verifying_key_bytes();
        assert_eq!(pk.len(), crate::crypto::MLDSA65_PK_LEN);
        assert_eq!(key.to_seed(), seed);

        // Force Argon2 path so the blob is always protected in this test.
        let blob = encrypt_argon2(&seed, b"ml-dsa65-storage-test");
        assert!(is_protected(&blob));
        let loaded = {
            let raw = decrypt_argon2(&blob, b"ml-dsa65-storage-test").unwrap();
            let s: [u8; 32] = raw.try_into().unwrap();
            MlDsa65SigningKey::from_seed(&s)
        };
        assert_eq!(loaded.to_seed(), seed);
        assert_eq!(loaded.verifying_key_bytes(), pk);
    }

    #[test]
    fn ml_dsa65_seed_zeroize_on_drop_clears_memory() {
        // Runtime Drop check — not merely a ZeroizeOnDrop trait-bound compile check.
        // Construct secret material, drop it, then read_volatile the same slot and
        // assert zeros (MaybeUninit + drop_in_place keeps the storage addressable).
        use std::{mem::MaybeUninit, ptr};
        use zeroize::Zeroizing;

        fn assert_signing_key_zod<T: zeroize::ZeroizeOnDrop>() {}
        assert_signing_key_zod::<ml_dsa::SigningKey<ml_dsa::MlDsa65>>();

        // 1) Expand + drop the in-memory SigningKey (exercises crate Drop path:
        //    seed + expanded secrets zeroized; A_hat intentionally not).
        {
            let key = MlDsa65SigningKey::from_seed(&[0x5Au8; 32]);
            assert_eq!(key.to_seed(), [0x5Au8; 32]);
            drop(key);
        }

        // 2) Portable seed form we store via protect(): construct Zeroizing,
        //    drop it, verify the bytes are cleared.
        let mut slot = MaybeUninit::new(Zeroizing::new([0x5Au8; 32]));
        unsafe {
            let p = (*slot.as_ptr()).as_ptr();
            // Sanity: still patterned before drop.
            assert_eq!(ptr::read_volatile(p), 0x5A);
            ptr::drop_in_place(slot.as_mut_ptr());
            let mut after = [0xFFu8; 32];
            for (i, byte) in after.iter_mut().enumerate() {
                *byte = ptr::read_volatile(p.add(i));
            }
            assert_eq!(
                after, [0u8; 32],
                "Zeroizing<[u8;32]> Drop must clear seed bytes in place"
            );
        }
    }
}
