use aws_lc_rs::pbkdf2;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::random;
use std::num::NonZeroU32;
use subtle::ConstantTimeEq;

const FORMAT: &str = "pbkdf2-sha256";
const ITERATIONS: u32 = 600_000;
const MAX_ITERATIONS: u32 = 1_000_000;
const SALT_LENGTH: usize = 16;
const OUTPUT_LENGTH: usize = 32;

pub struct PasswordHashResult {
    pub hash: String,
    pub algorithm: String,
}

pub fn hash_password(password: &str) -> PasswordHashResult {
    let salt = random::<[u8; SALT_LENGTH]>();
    let output = derive(password.as_bytes(), &salt, ITERATIONS);
    PasswordHashResult {
        hash: format!(
            "{FORMAT}${ITERATIONS}${}${}",
            URL_SAFE_NO_PAD.encode(salt),
            URL_SAFE_NO_PAD.encode(output),
        ),
        algorithm: FORMAT.to_owned(),
    }
}

pub fn verify_password(password: &str, hash: &str) -> Result<bool, &'static str> {
    let mut parts = hash.split('$');
    if parts.next() != Some(FORMAT) {
        return Err("unsupported password hash format");
    }
    let iterations = parts
        .next()
        .and_then(|value| value.parse().ok())
        .ok_or("invalid password hash iterations")?;
    if !(ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return Err("invalid password hash iterations");
    }
    let salt = parts
        .next()
        .ok_or("missing password hash salt")
        .and_then(|value| {
            URL_SAFE_NO_PAD
                .decode(value)
                .map_err(|_| "invalid password hash salt")
        })?;
    let expected = parts
        .next()
        .ok_or("missing password hash output")
        .and_then(|value| {
            URL_SAFE_NO_PAD
                .decode(value)
                .map_err(|_| "invalid password hash output")
        })?;
    if parts.next().is_some() || salt.len() != SALT_LENGTH || expected.len() != OUTPUT_LENGTH {
        return Err("invalid password hash");
    }
    let mut actual = [0; OUTPUT_LENGTH];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(iterations).expect("iterations checked above"),
        &salt,
        password.as_bytes(),
        &mut actual,
    );
    Ok(actual.ct_eq(&expected).into())
}

fn derive(password: &[u8], salt: &[u8], iterations: u32) -> [u8; OUTPUT_LENGTH] {
    let mut output = [0; OUTPUT_LENGTH];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(iterations).expect("iterations must be non-zero"),
        salt,
        password,
        &mut output,
    );
    output
}

#[cfg(test)]
mod tests {
    #[test]
    fn generated_password_hash_verifies_without_exposing_the_password() {
        let result = super::hash_password("short password");
        assert_eq!(result.algorithm, "pbkdf2-sha256");
        assert!(super::verify_password("short password", &result.hash).unwrap());
        assert!(!super::verify_password("wrong password", &result.hash).unwrap());
    }
}
