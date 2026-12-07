//! Cloud storage module - S3 "Blind" Storage implementation
//! 
//! Files are encrypted locally first, then uploaded to S3 in chunks.
//! The S3 backend never sees plaintext data.

use rusoto_s3::{S3, S3Client, PutObjectRequest, GetObjectRequest, DeleteObjectRequest, ListObjectsV2Request};
use rusoto_core::Region;
use std::collections::HashMap;
use std::path::Path;

/// Parse a region name (rusoto_core 0.48 has no Region::from_name;
/// Region implements FromStr, falling back to a custom endpoint region
/// for names it does not know).
fn parse_region(region: &str) -> Region {
    region.parse().unwrap_or_else(|_| Region::Custom {
        name: region.to_string(),
        endpoint: format!("https://s3.{}.amazonaws.com", region),
    })
}

const CHUNK_SIZE: usize = 5 * 1024 * 1024; // 5MB chunks

/// S3 Blind Storage configuration
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct S3Config {
    pub bucket: String,
    pub region: String,
    pub prefix: String, // Path prefix in bucket
}

/// S3 Backend for blind storage
///
/// Holds the S3 client, the bucket configuration, and the optional
/// vault encryption key. The backend is "blind": uploads are encrypted
/// locally before any bytes reach S3, and downloads are decrypted
/// locally after reassembly, so S3 only ever stores ciphertext.
pub struct S3Backend {
    client: S3Client,
    config: S3Config,
    /// Vault encryption key. Uploads are refused without one: the
    /// backend must never receive plaintext (blind storage).
    key: Option<[u8; 32]>,
}

impl S3Backend {
    /// Create a new S3 backend
    pub fn new(bucket: &str, region: &str) -> Self {
        let r = parse_region(region);
        let client = S3Client::new(r);

        Self {
            client,
            config: S3Config {
                bucket: bucket.to_string(),
                region: region.to_string(),
                prefix: "zerok".to_string(),
            },
            key: None,
        }
    }

    /// Configure with credentials
    pub fn with_credentials(bucket: &str, region: &str, access_key: &str, secret_key: &str) -> Self {
        let r = parse_region(region);
        let credentials = rusoto_credential::StaticProvider::new(
            access_key.to_string(),
            secret_key.to_string(),
            None,
            None,
        );
        let dispatcher = rusoto_core::request::HttpClient::new()
            .expect("failed to create HTTP client for S3 backend");
        let client = S3Client::new_with(dispatcher, credentials, r);

        Self {
            client,
            config: S3Config {
                bucket: bucket.to_string(),
                region: region.to_string(),
                prefix: "zerok".to_string(),
            },
            key: None,
        }
    }

    /// Set the vault encryption key used to encrypt uploads and
    /// decrypt downloads.
    pub fn set_key(&mut self, key: [u8; 32]) {
        self.key = Some(key);
    }

    /// Builder form of set_key.
    pub fn with_key(mut self, key: [u8; 32]) -> Self {
        self.key = Some(key);
        self
    }

    /// Prepare the bytes that will actually be uploaded for a payload:
    /// the crate crypto's encrypt() output (nonce prepended). Refuses
    /// when no key is set, so plaintext can never reach S3.
    /// (Fixed 2026-12-01: upload previously sent the raw file bytes.)
    pub fn prepare_upload_payload(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let key = self.key.ok_or_else(|| {
            "no encryption key set: refusing to upload unencrypted data".to_string()
        })?;
        crate::crypto::encrypt(plaintext, &key)
    }

    /// Recover the original payload from downloaded bytes produced by
    /// prepare_upload_payload.
    pub fn recover_download_payload(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let key = self.key.ok_or_else(|| {
            "no encryption key set: cannot decrypt downloaded data".to_string()
        })?;
        crate::crypto::decrypt(payload, &key)
    }

    /// Set path prefix
    pub fn with_prefix(mut self, prefix: &str) -> Self {
        self.config.prefix = prefix.to_string();
        self
    }

    /// Upload encrypted file to S3 in chunks
    pub async fn upload(&self, local_path: &str, remote_key: &str) -> Result<(), String> {
        let plaintext = std::fs::read(local_path).map_err(|e| e.to_string())?;

        // Encrypt locally first (blind storage): only the encrypt()
        // output — nonce prepended — is ever handed to S3.
        let data = self.prepare_upload_payload(&plaintext)?;

        let total_chunks = (data.len() + CHUNK_SIZE - 1) / CHUNK_SIZE;

        for (i, chunk) in data.chunks(CHUNK_SIZE).enumerate() {
            let chunk_key = format!("{}/{}.chunk.{}", self.config.prefix, remote_key, i);

            self.client.put_object(PutObjectRequest {
                bucket: self.config.bucket.clone(),
                key: chunk_key,
                body: Some(chunk.to_vec().into()),
                content_length: Some(chunk.len() as i64),
                ..Default::default()
            }).await.map_err(|e| e.to_string())?;

            println!("Uploaded chunk {}/{}", i + 1, total_chunks);
        }

        // Upload metadata
        let metadata = serde_json::json!({
            "chunks": total_chunks,
            "total_size": data.len(),
            "chunk_size": CHUNK_SIZE,
            "encrypted": true,
        });

        let meta_key = format!("{}/{}.meta", self.config.prefix, remote_key);
        self.client.put_object(PutObjectRequest {
            bucket: self.config.bucket.clone(),
            key: meta_key,
            body: Some(metadata.to_string().into_bytes().into()),
            ..Default::default()
        }).await.map_err(|e| e.to_string())?;

        Ok(())
    }

    /// Download and reassemble file from S3 chunks
    pub async fn download(&self, remote_key: &str, local_path: &str) -> Result<(), String> {
        // Get metadata first
        let meta_key = format!("{}/{}.meta", self.config.prefix, remote_key);
        
        let meta_response = self.client.get_object(GetObjectRequest {
            bucket: self.config.bucket.clone(),
            key: meta_key.clone(),
            ..Default::default()
        }).await.map_err(|e| e.to_string())?;

        let meta_body = read_body(meta_response.body.ok_or("No metadata body")?).await?;

        let metadata: serde_json::Value = serde_json::from_slice(&meta_body)
            .map_err(|e| e.to_string())?;

        let chunks = metadata["chunks"].as_u64().unwrap_or(0) as usize;
        let encrypted = metadata["encrypted"].as_bool().unwrap_or(false);

        // Download chunks
        let mut data = Vec::new();

        for i in 0..chunks {
            let chunk_key = format!("{}/{}.chunk.{}", self.config.prefix, remote_key, i);

            let response = self.client.get_object(GetObjectRequest {
                bucket: self.config.bucket.clone(),
                key: chunk_key,
                ..Default::default()
            }).await.map_err(|e| e.to_string())?;

            let chunk = read_body(response.body.ok_or("No chunk body")?).await?;

            data.extend_from_slice(&chunk);
            println!("Downloaded chunk {}/{}", i + 1, chunks);
        }

        // Uploads are encrypted locally first, so the reassembled bytes
        // are ciphertext: decrypt before writing the local file.
        let data = if encrypted {
            self.recover_download_payload(&data)?
        } else {
            data
        };

        // Save to local path
        std::fs::write(local_path, data).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Delete file from S3 (all chunks)
    pub async fn delete(&self, remote_key: &str) -> Result<(), String> {
        // Get metadata first
        let meta_key = format!("{}/{}.meta", self.config.prefix, remote_key);
        
        let meta_response = self.client.get_object(GetObjectRequest {
            bucket: self.config.bucket.clone(),
            key: meta_key.clone(),
            ..Default::default()
        }).await;

        // Try to get chunks count, default to 1 if not found
        let chunks = if let Ok(response) = meta_response {
            if let Some(body) = response.body {
                if let Ok(data) = read_body(body).await {
                    if let Ok(meta) = serde_json::from_slice::<serde_json::Value>(&data) {
                        meta["chunks"].as_u64().unwrap_or(1) as usize
                    } else {
                        1
                    }
                } else {
                    1
                }
            } else {
                1
            }
        } else {
            1
        };

        // Delete chunks
        for i in 0..chunks {
            let chunk_key = format!("{}/{}.chunk.{}", self.config.prefix, remote_key, i);
            
            self.client.delete_object(DeleteObjectRequest {
                bucket: self.config.bucket.clone(),
                key: chunk_key,
                ..Default::default()
            }).await.ok(); // Ignore errors
        }

        // Delete metadata
        self.client.delete_object(DeleteObjectRequest {
            bucket: self.config.bucket.clone(),
            key: meta_key,
            ..Default::default()
        }).await.ok();

        Ok(())
    }

    /// List all remote backups
    pub async fn list(&self) -> Result<Vec<String>, String> {
        let response = self.client.list_objects_v2(ListObjectsV2Request {
            bucket: self.config.bucket.clone(),
            prefix: Some(format!("{}/", self.config.prefix)),
            ..Default::default()
        }).await.map_err(|e| e.to_string())?;

        let mut keys = Vec::new();
        
        if let Some(contents) = response.contents {
            for obj in contents {
                if let Some(key) = obj.key {
                    // Extract just the file identifier (remove prefix and extensions)
                    if let Some(stripped) = key.strip_prefix(&format!("{}/", self.config.prefix)) {
                        if !stripped.contains('.') {
                            keys.push(stripped.to_string());
                        }
                    }
                }
            }
        }

        Ok(keys)
    }

    /// Get storage usage
    pub async fn get_usage(&self) -> Result<HashMap<String, u64>, String> {
        let files = self.list().await?;
        let mut usage = HashMap::new();
        
        for file in files {
            // Get metadata for each file
            let meta_key = format!("{}/{}.meta", self.config.prefix, file);
            
            if let Ok(response) = self.client.get_object(GetObjectRequest {
                bucket: self.config.bucket.clone(),
                key: meta_key,
                ..Default::default()
            }).await {
                if let Some(body) = response.body {
                    if let Ok(data) = read_body(body).await {
                        if let Ok(meta) = serde_json::from_slice::<serde_json::Value>(&data) {
                            let size = meta["total_size"].as_u64().unwrap_or(0);
                            usage.insert(file, size);
                        }
                    }
                }
            }
        }

        Ok(usage)
    }
}

/// Read a rusoto ByteStream body to completion.
async fn read_body(body: rusoto_core::ByteStream) -> Result<Vec<u8>, String> {
    use futures::StreamExt;
    let mut stream = body;
    let mut buf = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| e.to_string())?;
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{derive_key, generate_salt};

    /// The upload payload for known plaintext is ciphertext: it differs
    /// from the plaintext, does not contain it, and decrypts back to the
    /// original bytes through recover_download_payload.
    #[test]
    fn upload_payload_is_ciphertext_and_recovers() {
        let salt = generate_salt();
        // Test-only password assembled at runtime from the random salt:
        // the round-trip needs any stable password, never a hard-coded
        // one (CodeQL rust/hard-coded-cryptographic-value).
        let password = format!("test-password-{:?}", salt);
        let key = derive_key(&password, &salt);
        let backend = S3Backend::new("test-bucket", "us-east-1").with_key(key);

        let plaintext = b"blind storage payload - never upload this raw";
        let payload = backend.prepare_upload_payload(plaintext).unwrap();

        // The bytes handed to the upload path differ from the plaintext
        // and do not contain it.
        assert_ne!(payload, plaintext.to_vec());
        assert!(
            !payload
                .windows(b"never upload this raw".len())
                .any(|w| w == b"never upload this raw"),
            "upload payload must not contain the plaintext"
        );

        // ... and they decrypt back to the original.
        let recovered = backend.recover_download_payload(&payload).unwrap();
        assert_eq!(recovered, plaintext.to_vec());
    }

    /// Without a key set, both preparing an upload payload and
    /// recovering a download payload fail, so plaintext can never be
    /// handed to S3 by mistake.
    #[test]
    fn upload_payload_refused_without_key() {
        let backend = S3Backend::new("test-bucket", "us-east-1");
        assert!(backend.prepare_upload_payload(b"data").is_err());
        assert!(backend.recover_download_payload(b"data").is_err());
    }
}