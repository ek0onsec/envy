use std::collections::HashMap;
use crate::error::EnvyError;
use crate::crypto::{derive_key, encrypt, decrypt, generate_salt};
use crate::vault::{ProfileRecord, Vault};

/// Decrypt a profile record and return its key/value map.
pub fn open_profile(record: &ProfileRecord, password: &str) -> Result<HashMap<String, String>, EnvyError> {
    let key = derive_key(password, &record.salt)?;
    let plaintext = decrypt(&record.ciphertext, &key, &record.nonce)?;
    bincode::deserialize(&plaintext).map_err(|_| EnvyError::CorruptedVault)
}

/// Encrypt a key/value map into a new ProfileRecord.
pub fn seal_profile(
    name: &str,
    project: &str,
    vars: &HashMap<String, String>,
    password: &str,
) -> Result<ProfileRecord, EnvyError> {
    let salt = generate_salt();
    let key = derive_key(password, &salt)?;
    let plaintext = bincode::serialize(vars).map_err(|_| EnvyError::CorruptedVault)?;
    let (ciphertext, nonce) = encrypt(&plaintext, &key)?;
    Ok(ProfileRecord { name: name.into(), project: project.into(), salt, nonce, ciphertext })
}

/// Set a key in the profile, re-encrypting the vault entry.
pub fn set_key(
    vault: &mut Vault,
    project: &str,
    profile_name: &str,
    key: &str,
    value: &str,
    password: &str,
) -> Result<(), EnvyError> {
    let mut vars = match vault.find_profile(project, profile_name) {
        Some(record) => open_profile(record, password)?,
        None => HashMap::new(),
    };
    vars.insert(key.to_string(), value.to_string());
    let record = seal_profile(profile_name, project, &vars, password)?;
    vault.upsert_profile(record);
    Ok(())
}

/// Get a key from the profile.
pub fn get_key(
    vault: &Vault,
    project: &str,
    profile_name: &str,
    key: &str,
    password: &str,
) -> Result<String, EnvyError> {
    let record = vault
        .find_profile(project, profile_name)
        .ok_or_else(|| EnvyError::ProfileNotFound(profile_name.into()))?;
    let vars = open_profile(record, password)?;
    vars.get(key)
        .cloned()
        .ok_or_else(|| EnvyError::KeyNotFound(key.into()))
}

/// Remove a key from the profile.
pub fn remove_key(
    vault: &mut Vault,
    project: &str,
    profile_name: &str,
    key: &str,
    password: &str,
) -> Result<(), EnvyError> {
    let record = vault
        .find_profile(project, profile_name)
        .ok_or_else(|| EnvyError::ProfileNotFound(profile_name.into()))?;
    let mut vars = open_profile(record, password)?;
    if vars.remove(key).is_none() {
        return Err(EnvyError::KeyNotFound(key.into()));
    }
    let new_record = seal_profile(profile_name, project, &vars, password)?;
    vault.upsert_profile(new_record);
    Ok(())
}

/// List all keys (and values) from a profile.
pub fn list_keys(
    vault: &Vault,
    project: &str,
    profile_name: &str,
    password: &str,
) -> Result<HashMap<String, String>, EnvyError> {
    let record = vault
        .find_profile(project, profile_name)
        .ok_or_else(|| EnvyError::ProfileNotFound(profile_name.into()))?;
    open_profile(record, password)
}

#[derive(Debug, PartialEq)]
pub enum DiffEntry {
    Added(String, String),
    Removed(String, String),
    Changed(String, String, String),
}

/// Compare two profiles by name within the same project.
pub fn diff_profiles(
    vault: &Vault,
    project: &str,
    name_a: &str,
    password_a: &str,
    name_b: &str,
    password_b: &str,
) -> Result<Vec<DiffEntry>, EnvyError> {
    let vars_a = list_keys(vault, project, name_a, password_a)?;
    let vars_b = list_keys(vault, project, name_b, password_b)?;

    let mut entries = Vec::new();
    let mut all_keys: Vec<String> = vars_a.keys().chain(vars_b.keys()).cloned().collect();
    all_keys.sort();
    all_keys.dedup();

    for key in all_keys {
        match (vars_a.get(&key), vars_b.get(&key)) {
            (None, Some(v)) => entries.push(DiffEntry::Added(key, v.clone())),
            (Some(v), None) => entries.push(DiffEntry::Removed(key, v.clone())),
            (Some(a), Some(b)) if a != b => entries.push(DiffEntry::Changed(key, a.clone(), b.clone())),
            _ => {}
        }
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::Vault;

    #[test]
    fn test_set_and_get_key() {
        let mut vault = Vault::default();
        set_key(&mut vault, "app", "dev", "DB_URL", "postgres://localhost", "pw").unwrap();
        let val = get_key(&vault, "app", "dev", "DB_URL", "pw").unwrap();
        assert_eq!(val, "postgres://localhost");
    }

    #[test]
    fn test_set_updates_existing_key() {
        let mut vault = Vault::default();
        set_key(&mut vault, "app", "dev", "KEY", "old", "pw").unwrap();
        set_key(&mut vault, "app", "dev", "KEY", "new", "pw").unwrap();
        let val = get_key(&vault, "app", "dev", "KEY", "pw").unwrap();
        assert_eq!(val, "new");
    }

    #[test]
    fn test_remove_key() {
        let mut vault = Vault::default();
        set_key(&mut vault, "app", "dev", "KEY", "value", "pw").unwrap();
        remove_key(&mut vault, "app", "dev", "KEY", "pw").unwrap();
        let result = get_key(&vault, "app", "dev", "KEY", "pw");
        assert!(matches!(result, Err(EnvyError::KeyNotFound(_))));
    }

    #[test]
    fn test_wrong_password_returns_auth_failed() {
        let mut vault = Vault::default();
        set_key(&mut vault, "app", "dev", "KEY", "value", "correct").unwrap();
        let result = get_key(&vault, "app", "dev", "KEY", "wrong");
        assert!(matches!(result, Err(EnvyError::AuthFailed)));
    }

    #[test]
    fn test_diff_profiles() {
        let mut vault = Vault::default();
        let mut vars_a: HashMap<String, String> = HashMap::new();
        vars_a.insert("SHARED".into(), "same".into());
        vars_a.insert("ONLY_A".into(), "aval".into());
        vars_a.insert("CHANGED".into(), "old".into());

        let mut vars_b: HashMap<String, String> = HashMap::new();
        vars_b.insert("SHARED".into(), "same".into());
        vars_b.insert("ONLY_B".into(), "bval".into());
        vars_b.insert("CHANGED".into(), "new".into());

        let rec_a = seal_profile("dev", "app", &vars_a, "pw").unwrap();
        let rec_b = seal_profile("prod", "app", &vars_b, "pw").unwrap();
        vault.upsert_profile(rec_a);
        vault.upsert_profile(rec_b);

        let diff = diff_profiles(&vault, "app", "dev", "pw", "prod", "pw").unwrap();
        assert!(diff.contains(&DiffEntry::Removed("ONLY_A".into(), "aval".into())));
        assert!(diff.contains(&DiffEntry::Added("ONLY_B".into(), "bval".into())));
        assert!(diff.contains(&DiffEntry::Changed("CHANGED".into(), "old".into(), "new".into())));
        assert_eq!(diff.len(), 3);
    }
}
