use envy_core::{Vault, set_key, get_key, remove_key, list_keys, diff_profiles, DiffEntry, EnvyError};

#[test]
fn test_full_workflow() {
    let mut vault = Vault::default();
    set_key(&mut vault, "myapp", "dev", "DB_URL", "postgres://localhost/dev", "devpass").unwrap();
    set_key(&mut vault, "myapp", "dev", "API_KEY", "abc123", "devpass").unwrap();

    let val = get_key(&vault, "myapp", "dev", "DB_URL", "devpass").unwrap();
    assert_eq!(val, "postgres://localhost/dev");

    let vars = list_keys(&vault, "myapp", "dev", "devpass").unwrap();
    assert_eq!(vars.len(), 2);
    assert!(vars.contains_key("API_KEY"));
}

#[test]
fn test_vault_persist_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.rdb");

    let mut vault = Vault::default();
    set_key(&mut vault, "app", "prod", "SECRET", "supersecret", "prodpass").unwrap();
    vault.save(&path).unwrap();

    let loaded = Vault::load(&path).unwrap();
    let val = get_key(&loaded, "app", "prod", "SECRET", "prodpass").unwrap();
    assert_eq!(val, "supersecret");
}

#[test]
fn test_wrong_password_on_persisted_vault() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.rdb");

    let mut vault = Vault::default();
    set_key(&mut vault, "app", "dev", "KEY", "val", "correct").unwrap();
    vault.save(&path).unwrap();

    let loaded = Vault::load(&path).unwrap();
    let result = get_key(&loaded, "app", "dev", "KEY", "wrong");
    assert!(matches!(result, Err(EnvyError::AuthFailed)));
}

#[test]
fn test_multiple_profiles_isolated() {
    let mut vault = Vault::default();
    set_key(&mut vault, "app", "dev",  "DB", "dev-db",  "devpass").unwrap();
    set_key(&mut vault, "app", "prod", "DB", "prod-db", "prodpass").unwrap();

    assert_eq!(get_key(&vault, "app", "dev",  "DB", "devpass").unwrap(),  "dev-db");
    assert_eq!(get_key(&vault, "app", "prod", "DB", "prodpass").unwrap(), "prod-db");
    assert!(get_key(&vault, "app", "dev", "DB", "prodpass").is_err());
}
