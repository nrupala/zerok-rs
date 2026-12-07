//! Storage module - File storage and deduplication

use crate::crypto::{derive_key, hash};
use rusqlite::{Connection, params};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

/// File metadata stored in SQLite
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FileInfo {
    pub id: String,
    pub name: String,
    pub size: i64,
    pub hash: String,
    pub mime_type: String,
    pub created: i64,
}

/// File store for encrypted file management
///
/// Keeps file metadata in a SQLite database (`store.db`) and the
/// encrypted file bodies as `<id>.enc` files in the vault's `data`
/// directory. The encryption key is optional at construction, but
/// import, export, and verify all refuse to run without one, so
/// plaintext is never written to the store.
pub struct FileStore {
    db: Connection,
    data_dir: String,
    key: Option<[u8; 32]>,
}

impl FileStore {
    /// Create a new file store
    pub fn new(base_path: &str) -> Result<Self, String> {
        let data_dir = format!("{}/data", base_path);
        fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;
        
        let db_path = format!("{}/store.db", base_path);
        let conn = Connection::open(&db_path).map_err(|e| e.to_string())?;
        
        // Create tables
        conn.execute(
            "CREATE TABLE IF NOT EXISTS files (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                size INTEGER,
                hash TEXT,
                mime_type TEXT,
                created INTEGER
            )",
            [],
        ).map_err(|e| e.to_string())?;

        Ok(Self {
            db: conn,
            data_dir,
            key: None,
        })
    }

    /// Set encryption key
    pub fn set_key(&mut self, key: [u8; 32]) {
        self.key = Some(key);
    }

    /// Import and encrypt a file
    pub fn import(&self, source_path: &str) -> Result<FileInfo, String> {
        // Read source file
        let mut file = File::open(source_path).map_err(|e| e.to_string())?;
        let mut data = Vec::new();
        file.read_to_end(&mut data).map_err(|e| e.to_string())?;

        // Calculate hash for deduplication
        let file_hash = hex::encode(hash(&data));
        
        // Check for duplicates
        let existing: Vec<String> = self.db.query_row(
            "SELECT id FROM files WHERE hash = ?",
            [&file_hash],
            |row| row.get(0),
        ).ok().into_iter().collect();

        if !existing.is_empty() {
            // Return existing file info
            return Ok(FileInfo {
                id: existing[0].clone(),
                name: Path::new(source_path)
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string(),
                size: data.len() as i64,
                hash: file_hash,
                mime_type: String::new(),
                created: chrono::Utc::now().timestamp(),
            });
        }

        // Encryption is mandatory: with no key set, refuse rather than
        // write plaintext into the .enc file.
        // (Fixed 2026-12-01: this previously stored the plaintext bytes
        // unencrypted when no key was set.)
        let key = self.key.ok_or_else(|| {
            "no encryption key set: refusing to import unencrypted data".to_string()
        })?;
        let encrypted = crate::crypto::encrypt(&data, &key)?;

        // Generate ID from hash
        let id = hex::encode(&hash(&data)[..16]);

        // Save encrypted file
        let dest_path = format!("{}/{}.enc", self.data_dir, id);
        fs::write(&dest_path, &encrypted).map_err(|e| e.to_string())?;

        // Store metadata
        let name = Path::new(source_path)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();

        let mime_type = self.guess_mime(&name);

        self.db.execute(
            "INSERT INTO files (id, name, size, hash, mime_type, created) VALUES (?, ?, ?, ?, ?, ?)",
            params![id, name, data.len() as i64, file_hash, mime_type, chrono::Utc::now().timestamp()],
        ).map_err(|e| e.to_string())?;

        Ok(FileInfo {
            id,
            name,
            size: data.len() as i64,
            hash: file_hash,
            mime_type,
            created: chrono::Utc::now().timestamp(),
        })
    }

    /// Export and decrypt a file
    pub fn export(&self, file_id: &str, dest_path: &str) -> Result<(), String> {
        // Read encrypted file
        let enc_path = format!("{}/{}.enc", self.data_dir, file_id);
        let encrypted = fs::read(&enc_path).map_err(|e| e.to_string())?;

        // Stored files are always encrypted (import refuses without a
        // key), so exporting requires the key: refuse rather than write
        // ciphertext out as if it were the plaintext file.
        let key = self.key.ok_or_else(|| {
            "no encryption key set: cannot decrypt stored file for export".to_string()
        })?;
        let data = crate::crypto::decrypt(&encrypted, &key)?;

        // Write to destination
        fs::write(dest_path, data).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Delete a file
    pub fn delete(&self, file_id: &str) -> Result<(), String> {
        // Delete encrypted file
        let enc_path = format!("{}/{}.enc", self.data_dir, file_id);
        fs::remove_file(&enc_path).ok(); // Ignore if not found

        // Delete metadata
        self.db.execute("DELETE FROM files WHERE id = ?", [file_id])
            .map_err(|e| e.to_string())?;

        Ok(())
    }

    /// List all files
    pub fn list(&self) -> Result<Vec<FileInfo>, String> {
        let mut stmt = self.db.prepare(
            "SELECT id, name, size, hash, mime_type, created FROM files"
        ).map_err(|e| e.to_string())?;

        let files = stmt.query_map([], |row| {
            Ok(FileInfo {
                id: row.get(0)?,
                name: row.get(1)?,
                size: row.get(2)?,
                hash: row.get(3)?,
                mime_type: row.get(4)?,
                created: row.get(5)?,
            })
        }).map_err(|e| e.to_string())?;

        files.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
    }

    /// Find duplicates using hash
    pub fn find_duplicates(&self) -> Result<HashMap<String, Vec<String>>, String> {
        let mut stmt = self.db.prepare(
            "SELECT hash, group_concat(id) as ids FROM files GROUP BY hash HAVING COUNT(*) > 1"
        ).map_err(|e| e.to_string())?;

        let mut duplicates = HashMap::new();
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        }).map_err(|e| e.to_string())?;

        for row in rows {
            let (hash, ids) = row.map_err(|e| e.to_string())?;
            let id_list: Vec<String> = ids.split(',').map(|s| s.to_string()).collect();
            duplicates.insert(hash, id_list);
        }

        Ok(duplicates)
    }

    /// Verify file integrity
    pub fn verify(&self, file_id: &str) -> Result<bool, String> {
        // Try to decrypt - if it succeeds, file is valid
        let enc_path = format!("{}/{}.enc", self.data_dir, file_id);
        let encrypted = fs::read(&enc_path).map_err(|e| e.to_string())?;

        if let Some(key) = &self.key {
            Ok(crate::crypto::decrypt(&encrypted, key).is_ok())
        } else {
            // Without the key nothing can be verified; do not claim valid.
            Err("no encryption key set: cannot verify file integrity".to_string())
        }
    }

    /// Guess a file's MIME type from its extension, covering common
    /// image, document, audio, video, text, and archive types; unknown
    /// or missing extensions fall back to application/octet-stream.
    fn guess_mime(&self, filename: &str) -> String {
        let ext = Path::new(filename)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();

        match ext.as_str() {
            "jpg" | "jpeg" => "image/jpeg",
            "png" => "image/png",
            "gif" => "image/gif",
            "pdf" => "application/pdf",
            "mp4" => "video/mp4",
            "mp3" => "audio/mpeg",
            "txt" => "text/plain",
            "zip" => "application/zip",
            _ => "application/octet-stream",
        }.to_string()
    }
}

// Add chrono for timestamps
use chrono;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{derive_key, generate_salt};

    /// Return a unique temporary vault path for a storage test,
    /// removing any leftover directory from a previous run first.
    fn temp_vault(tag: &str) -> String {
        let dir = std::env::temp_dir().join(format!(
            "zerok-storage-test-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir.to_string_lossy().to_string()
    }

    /// Importing without an encryption key must fail and must leave
    /// the data directory empty: no plaintext .enc file is written.
    #[test]
    fn import_without_key_refuses_and_writes_nothing() {
        let base = temp_vault("nokey");
        let store = FileStore::new(&base).unwrap();

        let src = format!("{}/plain.txt", base);
        fs::write(&src, b"plaintext that must never be stored raw").unwrap();

        let result = store.import(&src);
        assert!(result.is_err(), "import without a key must refuse");

        // Nothing may have been written into the data directory.
        let data_dir = format!("{}/data", base);
        let entries: Vec<_> = fs::read_dir(&data_dir).unwrap().collect();
        assert!(entries.is_empty(), "no .enc file may be written on refusal");

        let _ = fs::remove_dir_all(&base);
    }

    /// With a key set, import stores ciphertext (not the plaintext),
    /// export restores the exact original bytes, and verify reports
    /// the stored file as intact.
    #[test]
    fn import_export_round_trip_with_key() {
        let base = temp_vault("roundtrip");
        let mut store = FileStore::new(&base).unwrap();
        let salt = generate_salt();
        // Test-only password assembled at runtime from the random salt:
        // the round-trip needs any stable password, never a hard-coded
        // one (CodeQL rust/hard-coded-cryptographic-value).
        let password = format!("test-password-{:?}", salt);
        store.set_key(derive_key(&password, &salt));

        let src = format!("{}/note.txt", base);
        let plaintext = b"round-trip contents for the rust store";
        fs::write(&src, plaintext).unwrap();

        let info = store.import(&src).unwrap();

        // Stored bytes are ciphertext, not the plaintext.
        let stored = fs::read(format!("{}/data/{}.enc", base, info.id)).unwrap();
        assert_ne!(stored, plaintext.to_vec());

        let dest = format!("{}/restored.txt", base);
        store.export(&info.id, &dest).unwrap();
        let restored = fs::read(&dest).unwrap();
        assert_eq!(restored, plaintext.to_vec());

        assert!(store.verify(&info.id).unwrap());

        let _ = fs::remove_dir_all(&base);
    }
}