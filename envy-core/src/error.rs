use thiserror::Error;

#[derive(Debug, Error)]
pub enum EnvyError {
    #[error("vault not found — run `envy init` first")]
    VaultNotFound,
    #[error("profile not found: {0}")]
    ProfileNotFound(String),
    #[error("authentication failed — wrong password")]
    AuthFailed,
    #[error("key not found: {0}")]
    KeyNotFound(String),
    #[error("i/o error: {0}")]
    IoError(String),
    #[error("vault is corrupted")]
    CorruptedVault,
}

impl From<std::io::Error> for EnvyError {
    fn from(e: std::io::Error) -> Self {
        EnvyError::IoError(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_messages() {
        assert_eq!(
            EnvyError::ProfileNotFound("prod".into()).to_string(),
            "profile not found: prod"
        );
        assert_eq!(
            EnvyError::KeyNotFound("DB_URL".into()).to_string(),
            "key not found: DB_URL"
        );
        assert_eq!(
            EnvyError::AuthFailed.to_string(),
            "authentication failed — wrong password"
        );
    }
}
