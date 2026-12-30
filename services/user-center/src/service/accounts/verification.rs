pub struct VerificationCode {
    pub code: String,
    pub nonce: String,
}

pub fn generate_code() -> VerificationCode {
    VerificationCode {
        code: pero_utils::crypto::generate_code(),
        nonce: pero_utils::crypto::generate_nonce(),
    }
}
