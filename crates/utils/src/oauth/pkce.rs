use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::Rng;
use sha2::{Digest, Sha256};

use crate::crypto::constant_time_eq;

#[derive(Debug, Clone)]
pub struct PkcePair {
    pub code_verifier: String,
    pub code_challenge: String,
}

impl PkcePair {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        let code_verifier = URL_SAFE_NO_PAD.encode(bytes);
        let code_challenge = pkce_s256_challenge(&code_verifier);
        Self {
            code_verifier,
            code_challenge,
        }
    }
}

pub fn verify_s256(code_verifier: &str, code_challenge: &str) -> bool {
    valid_code_verifier(code_verifier)
        && constant_time_eq(
            pkce_s256_challenge(code_verifier).as_bytes(),
            code_challenge.as_bytes(),
        )
}

fn pkce_s256_challenge(code_verifier: &str) -> String {
    let hash = Sha256::digest(code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(hash)
}

pub fn valid_s256_challenge(challenge: &str) -> bool {
    challenge.len() == 43
        && URL_SAFE_NO_PAD
            .decode(challenge)
            .is_ok_and(|digest| digest.len() == 32)
}

fn valid_code_verifier(code_verifier: &str) -> bool {
    let len = code_verifier.len();
    (43..=128).contains(&len)
        && code_verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}
