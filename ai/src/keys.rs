//! API keys in the OS credential store (Windows Credential Manager).
//! Keys never touch the database, logs, settings files or the UI after entry.

const SERVICE: &str = "HOUND";

fn entry(provider_id: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new(SERVICE, &format!("ai/{provider_id}")).map_err(|e| e.to_string())
}

pub fn set_key(provider_id: &str, key: &str) -> Result<(), String> {
    let key = key.trim();
    if key.is_empty() || key.len() > 512 || key.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("The key looks invalid (empty, too long, or contains spaces).".into());
    }
    entry(provider_id)?
        .set_password(key)
        .map_err(|e| e.to_string())
}

pub fn get_key(provider_id: &str) -> Option<String> {
    entry(provider_id).ok()?.get_password().ok()
}

pub fn has_key(provider_id: &str) -> bool {
    get_key(provider_id).is_some()
}

pub fn clear_key(provider_id: &str) -> Result<(), String> {
    match entry(provider_id)?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn round_trip_in_credential_manager() {
        let id = format!("test-{}", std::process::id());
        assert!(!has_key(&id));
        set_key(&id, "k-123456").unwrap();
        assert_eq!(get_key(&id).as_deref(), Some("k-123456"));
        clear_key(&id).unwrap();
        assert!(!has_key(&id));
        clear_key(&id).unwrap();
        assert!(set_key(&id, "has space").is_err());
    }
}
