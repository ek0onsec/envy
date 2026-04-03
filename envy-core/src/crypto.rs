use crate::error::EnvyError;
use argon2::{Argon2, Params, Algorithm, Version};
use chacha20poly1305::{XChaCha20Poly1305, Key, XNonce};
use chacha20poly1305::aead::{Aead, KeyInit};
use rand::RngCore;
use zeroize::Zeroizing;

pub fn generate_salt() -> [u8; 32] {
    let mut salt = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut salt);
    salt
}

pub fn derive_key(password: &str, salt: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, EnvyError> {
    let params = Params::new(65536, 3, 4, Some(32))
        .map_err(|e| EnvyError::IoError(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|e| EnvyError::IoError(e.to_string()))?;
    Ok(key)
}

pub fn encrypt(plaintext: &[u8], key: &[u8; 32]) -> Result<(Vec<u8>, [u8; 24]), EnvyError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| EnvyError::IoError(e.to_string()))?;
    Ok((ciphertext, nonce_bytes))
}

pub fn decrypt(ciphertext: &[u8], key: &[u8; 32], nonce: &[u8; 24]) -> Result<Vec<u8>, EnvyError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let nonce = XNonce::from_slice(nonce);
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| EnvyError::AuthFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let salt = generate_salt();
        let key = derive_key("my-password", &salt).unwrap();
        let plaintext = b"DB_URL=postgres://localhost/mydb";
        let (ciphertext, nonce) = encrypt(plaintext, &key).unwrap();
        let decrypted = decrypt(&ciphertext, &key, &nonce).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_wrong_password_fails() {
        let salt = generate_salt();
        let key1 = derive_key("correct", &salt).unwrap();
        let key2 = derive_key("wrong", &salt).unwrap();
        let (ciphertext, nonce) = encrypt(b"secret", &key1).unwrap();
        let result = decrypt(&ciphertext, &key2, &nonce);
        assert!(matches!(result, Err(EnvyError::AuthFailed)));
    }

    #[test]
    fn test_different_salts_produce_different_keys() {
        let salt1 = generate_salt();
        let salt2 = generate_salt();
        let key1 = derive_key("same-password", &salt1).unwrap();
        let key2 = derive_key("same-password", &salt2).unwrap();
        assert_ne!(*key1, *key2);
    }
}
