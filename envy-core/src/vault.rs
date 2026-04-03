use crate::error::EnvyError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileRecord {
    pub name: String,
    pub project: String,
    pub salt: [u8; 32],
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Vault {
    pub profiles: Vec<ProfileRecord>,
}

impl Vault {
    pub fn load(path: &std::path::Path) -> Result<Self, EnvyError> {
        if !path.exists() {
            return Ok(Vault::default());
        }
        let data = std::fs::read(path)?;
        bincode::deserialize(&data).map_err(|_| EnvyError::CorruptedVault)
    }

    pub fn save(&self, path: &std::path::Path) -> Result<(), EnvyError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let data = bincode::serialize(self).map_err(|_| EnvyError::CorruptedVault)?;
        std::fs::write(path, data)?;
        Ok(())
    }

    pub fn find_profile(&self, project: &str, name: &str) -> Option<&ProfileRecord> {
        self.profiles.iter().find(|p| p.project == project && p.name == name)
    }

    pub fn find_profile_mut(&mut self, project: &str, name: &str) -> Option<&mut ProfileRecord> {
        self.profiles.iter_mut().find(|p| p.project == project && p.name == name)
    }

    pub fn upsert_profile(&mut self, record: ProfileRecord) {
        if let Some(existing) = self.find_profile_mut(&record.project.clone(), &record.name.clone()) {
            *existing = record;
        } else {
            self.profiles.push(record);
        }
    }

    pub fn delete_profile(&mut self, project: &str, name: &str) -> bool {
        let before = self.profiles.len();
        self.profiles.retain(|p| !(p.project == project && p.name == name));
        self.profiles.len() < before
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vault_save_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.rdb");

        let mut vault = Vault::default();
        vault.profiles.push(ProfileRecord {
            name: "dev".into(),
            project: "myapp".into(),
            salt: [1u8; 32],
            nonce: [2u8; 24],
            ciphertext: vec![3, 4, 5],
        });
        vault.save(&path).unwrap();

        let loaded = Vault::load(&path).unwrap();
        assert_eq!(loaded.profiles.len(), 1);
        assert_eq!(loaded.profiles[0].name, "dev");
        assert_eq!(loaded.profiles[0].project, "myapp");
    }

    #[test]
    fn test_vault_load_missing_returns_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nonexistent.rdb");
        let vault = Vault::load(&path).unwrap();
        assert!(vault.profiles.is_empty());
    }

    #[test]
    fn test_upsert_replaces_existing() {
        let mut vault = Vault::default();
        vault.upsert_profile(ProfileRecord {
            name: "dev".into(), project: "app".into(),
            salt: [0u8; 32], nonce: [0u8; 24], ciphertext: vec![1],
        });
        vault.upsert_profile(ProfileRecord {
            name: "dev".into(), project: "app".into(),
            salt: [0u8; 32], nonce: [0u8; 24], ciphertext: vec![2],
        });
        assert_eq!(vault.profiles.len(), 1);
        assert_eq!(vault.profiles[0].ciphertext, vec![2]);
    }

    #[test]
    fn test_delete_profile() {
        let mut vault = Vault::default();
        vault.upsert_profile(ProfileRecord {
            name: "dev".into(), project: "app".into(),
            salt: [0u8; 32], nonce: [0u8; 24], ciphertext: vec![],
        });
        let deleted = vault.delete_profile("app", "dev");
        assert!(deleted);
        assert!(vault.profiles.is_empty());
    }
}
