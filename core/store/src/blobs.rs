//! Content-addressed blob store: `<root>/ab/cd/<sha256>`.
//! In-memory stores (tests) keep blobs in a map.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

use sha2::{Digest, Sha256};

use crate::{Result, StoreError};

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(crate) enum Blobs {
    Disk(PathBuf),
    Memory(Mutex<HashMap<String, Vec<u8>>>),
}

fn valid_key(key: &str) -> bool {
    key.len() == 64
        && key
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

impl Blobs {
    fn path(root: &std::path::Path, key: &str) -> PathBuf {
        root.join(&key[0..2]).join(&key[2..4]).join(key)
    }

    /// Store bytes; returns their SHA-256 key. Idempotent.
    pub fn put(&self, bytes: &[u8]) -> Result<String> {
        let key = sha256_hex(bytes);
        match self {
            Blobs::Memory(m) => {
                m.lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(key.clone(), bytes.to_vec());
            }
            Blobs::Disk(root) => {
                let p = Self::path(root, &key);
                if !p.exists() {
                    let dir = p.parent().expect("blob path has parent");
                    std::fs::create_dir_all(dir).map_err(|e| StoreError::Blob(e.to_string()))?;
                    // Write to a temp file then rename, so a crash never leaves a partial blob.
                    let tmp = dir.join(format!("{key}.tmp"));
                    std::fs::write(&tmp, bytes).map_err(|e| StoreError::Blob(e.to_string()))?;
                    std::fs::rename(&tmp, &p).map_err(|e| StoreError::Blob(e.to_string()))?;
                }
            }
        }
        Ok(key)
    }

    /// Read a blob and verify its hash (integrity check on every read).
    pub fn get(&self, key: &str) -> Result<Vec<u8>> {
        if !valid_key(key) {
            return Err(StoreError::Blob(format!("invalid blob key {key:?}")));
        }
        let bytes = match self {
            Blobs::Memory(m) => m
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(key)
                .cloned()
                .ok_or_else(|| StoreError::NotFound(format!("blob {key}")))?,
            Blobs::Disk(root) => std::fs::read(Self::path(root, key))
                .map_err(|e| StoreError::Blob(format!("blob {key}: {e}")))?,
        };
        if sha256_hex(&bytes) != key {
            return Err(StoreError::Corrupt(format!(
                "blob {key} failed its integrity check"
            )));
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_round_trip_and_integrity() {
        let dir = tempfile::tempdir().unwrap();
        let b = Blobs::Disk(dir.path().to_path_buf());
        let k = b.put(b"hello").unwrap();
        assert_eq!(k, sha256_hex(b"hello"));
        assert_eq!(b.get(&k).unwrap(), b"hello");
        assert_eq!(b.put(b"hello").unwrap(), k, "idempotent");

        std::fs::write(Blobs::path(dir.path(), &k), b"tampered").unwrap();
        assert!(matches!(b.get(&k), Err(StoreError::Corrupt(_))));
    }

    #[test]
    fn rejects_path_like_keys() {
        let b = Blobs::Memory(Mutex::default());
        assert!(b.get("../../etc/passwd").is_err());
    }
}
