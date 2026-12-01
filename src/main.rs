use std::io::{BufRead, Write};
use std::process::ExitCode;
use clap::{Parser, Subcommand};
use zerok::{create_verifier, derive_key, generate_salt, verify_password, FileStore, S3Backend, VersionManager};
use zerok::version::RetentionPolicy;

#[derive(Parser)]
#[command(name = "zerok")]
#[command(about = "Zerok Vault - Zero-knowledge encrypted storage", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new vault
    Init {
        /// Vault directory path
        #[arg(short, long, default_value = "./vault")]
        path: String,
        /// Vault password (-w, as in the Go CLI: -p is the vault path)
        #[arg(short = 'w', long)]
        password: Option<String>,
    },
    /// Import files into vault
    Import {
        /// Source file or directory
        #[arg(short, long)]
        source: String,
        /// Vault path
        #[arg(short, long, default_value = "./vault")]
        path: String,
        /// Enable deduplication
        #[arg(short, long)]
        dedup: bool,
    },
    /// Verify vault integrity
    Verify {
        /// Vault path
        #[arg(short, long, default_value = "./vault")]
        path: String,
        /// Quiet mode (only show errors)
        #[arg(short, long)]
        quiet: bool,
    },
    /// Find duplicate files
    Hash {
        /// Source directory to scan
        #[arg(short, long)]
        source: String,
        /// Move duplicates to directory
        #[arg(short, long)]
        move_to: Option<String>,
    },
    /// Upload to S3 (blind storage)
    Cloud {
        #[command(subcommand)]
        action: CloudAction,
    },
    /// Version history management
    Versions {
        #[command(subcommand)]
        action: VersionAction,
    },
}

#[derive(Subcommand)]
enum CloudAction {
    /// Configure S3 credentials
    Config {
        /// S3 bucket name
        #[arg(short, long)]
        bucket: String,
        /// S3 region
        #[arg(short, long)]
        region: String,
        /// Access key ID
        #[arg(short, long)]
        access_key: Option<String>,
        /// Secret access key
        #[arg(short, long)]
        secret_key: Option<String>,
    },
    /// Upload vault to S3
    Upload {
        /// Vault path
        #[arg(short, long, default_value = "./vault")]
        path: String,
    },
    /// Download vault from S3
    Download {
        /// Destination path
        #[arg(short, long)]
        dest: String,
    },
    /// List remote backups
    List,
}

#[derive(Subcommand)]
enum VersionAction {
    /// List versions of a file
    List {
        /// File ID
        #[arg(short, long)]
        file_id: String,
    },
    /// Restore a specific version
    Restore {
        /// Version ID
        #[arg(short, long)]
        version_id: String,
        /// Output file path
        #[arg(short, long)]
        output: String,
    },
    /// Show retention policy settings
    Policy,
    /// Update retention policy
    SetPolicy {
        /// Maximum versions per file
        #[arg(short = 'v', long)]
        max_versions: Option<u32>,
        /// Maximum age in days
        #[arg(short = 'd', long)]
        max_days: Option<u32>,
        /// Maximum storage in MB
        #[arg(short = 's', long)]
        max_storage: Option<u32>,
    },
}

/// Report an error on stderr and return a FAILURE exit code.
fn fail(msg: &str) -> ExitCode {
    eprintln!("Error: {}", msg);
    ExitCode::FAILURE
}

/// Report that a command is not implemented and return FAILURE.
/// Stub handlers must never return SUCCESS (fixed 2026-12-01: every
/// handler previously printed a message and returned SUCCESS without
/// doing the work).
fn not_implemented(what: &str, why: &str) -> ExitCode {
    eprintln!("{}: not implemented ({})", what, why);
    ExitCode::FAILURE
}

/// Use the explicitly supplied password, or prompt for one on stdin.
fn prompt_password(explicit: Option<&str>) -> Result<String, String> {
    if let Some(p) = explicit {
        if !p.is_empty() {
            return Ok(p.to_string());
        }
    }
    eprint!("Enter vault password: ");
    std::io::stderr().flush().ok();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    let pwd = line.trim().to_string();
    if pwd.is_empty() {
        return Err("password required".to_string());
    }
    Ok(pwd)
}

/// Derive the vault key from a password and the vault's stored salt,
/// authenticating against the stored verifier when one exists.
fn load_key(vault_path: &str, password: &str) -> Result<[u8; 32], String> {
    let salt = std::fs::read(format!("{}/salt.bin", vault_path))
        .map_err(|_| "vault not initialized (missing salt.bin)".to_string())?;
    let key = derive_key(password, &salt);
    if let Ok(verifier) = std::fs::read(format!("{}/verifier.bin", vault_path)) {
        if !verify_password(&key, &verifier) {
            return Err("invalid password".to_string());
        }
    }
    Ok(key)
}

/// Recursively collect the files under a path (or the path itself when
/// it names a single file).
fn collect_files(path: &std::path::Path) -> Result<Vec<std::path::PathBuf>, String> {
    let mut out = Vec::new();
    if path.is_file() {
        out.push(path.to_path_buf());
        return Ok(out);
    }
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|e| e.to_string())?;
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.is_file() {
                out.push(p);
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Initialize a new vault at `path`: prompt for the password when none
/// is supplied, generate a salt, derive the key, and write salt.bin and
/// verifier.bin, then create the file store and the version manager.
/// Refuses when a vault already exists at the path.
fn run_init(path: &str, password: Option<&str>) -> Result<(), String> {
    if std::path::Path::new(&format!("{}/salt.bin", path)).exists() {
        return Err(format!("vault already exists at {}", path));
    }
    let pwd = prompt_password(password)?;
    std::fs::create_dir_all(path).map_err(|e| e.to_string())?;

    let salt = generate_salt();
    let key = derive_key(&pwd, &salt);
    let verifier = create_verifier(&key)?;

    std::fs::write(format!("{}/salt.bin", path), &salt).map_err(|e| e.to_string())?;
    std::fs::write(format!("{}/verifier.bin", path), &verifier).map_err(|e| e.to_string())?;

    // Creates the data directory and the metadata store.
    let _store = FileStore::new(path)?;
    let _versions = VersionManager::new(path)?;

    println!("Vault initialized at: {}", path);
    println!("Encryption: AES-256-GCM with PBKDF2 (600K iterations)");
    Ok(())
}

/// Import the file (or every file under the directory) at `source`
/// into the vault at `path`: prompt for the password, authenticate it
/// via the stored verifier, and import each collected file with the
/// derived key. Returns an error when no files are found or when any
/// import fails.
fn run_import(source: &str, path: &str, dedup: bool) -> Result<(), String> {
    let pwd = prompt_password(None)?;
    let key = load_key(path, &pwd)?;
    let mut store = FileStore::new(path)?;
    store.set_key(key);

    let files = collect_files(std::path::Path::new(source))?;
    if files.is_empty() {
        return Err(format!("no files found at {}", source));
    }
    if dedup {
        println!("Deduplication enabled (the store deduplicates by content hash)");
    }

    let mut imported = 0usize;
    let mut failed = 0usize;
    for f in &files {
        match store.import(&f.to_string_lossy()) {
            Ok(info) => {
                imported += 1;
                println!("Imported: {} -> {}", info.name, info.id);
            }
            Err(e) => {
                failed += 1;
                eprintln!("Failed to import {}: {}", f.display(), e);
            }
        }
    }
    println!("\nImport complete: {} imported, {} failed", imported, failed);
    if failed > 0 {
        return Err(format!("{} file(s) failed to import", failed));
    }
    Ok(())
}

/// Verify every file in the vault at `path`: authenticate the prompted
/// password, then check each stored file's integrity with the derived
/// key, printing per-file status unless `quiet` is set. Returns an
/// error when any file is corrupted.
fn run_verify(path: &str, quiet: bool) -> Result<(), String> {
    let pwd = prompt_password(None)?;
    let key = load_key(path, &pwd)?;
    let mut store = FileStore::new(path)?;
    store.set_key(key);

    let files = store.list()?;
    println!("Verifying {} files...", files.len());

    let mut verified = 0usize;
    let mut corrupted = 0usize;
    for f in &files {
        match store.verify(&f.id) {
            Ok(true) => {
                verified += 1;
                if !quiet {
                    println!("  [OK] {}", f.id);
                }
            }
            _ => {
                corrupted += 1;
                println!("  [CORRUPTED] {}", f.id);
            }
        }
    }

    println!("\nIntegrity check complete:");
    println!("  Verified:   {}", verified);
    println!("  Corrupted:  {}", corrupted);
    if corrupted > 0 {
        return Err(format!("{} file(s) failed integrity verification", corrupted));
    }
    Ok(())
}

/// Scan the files under `source`, group them by SHA-256 content hash,
/// and print each duplicate group. When `move_to` is given, every file
/// after the first in each group is moved there, refusing to overwrite
/// an existing destination file.
fn run_hash(source: &str, move_to: Option<String>) -> Result<(), String> {
    let files = collect_files(std::path::Path::new(source))?;

    let mut by_hash: std::collections::HashMap<String, Vec<std::path::PathBuf>> =
        std::collections::HashMap::new();
    for f in &files {
        let data = std::fs::read(f).map_err(|e| e.to_string())?;
        let h = hex::encode(zerok::crypto::hash(&data));
        by_hash.entry(h).or_default().push(f.clone());
    }

    let duplicates: Vec<(&String, &Vec<std::path::PathBuf>)> =
        by_hash.iter().filter(|(_, paths)| paths.len() > 1).collect();

    if duplicates.is_empty() {
        println!("No duplicates found");
        return Ok(());
    }

    println!("Found {} duplicate groups:\n", duplicates.len());
    for (hash, paths) in &duplicates {
        println!("Hash: {}", &hash[..16]);
        for p in paths.iter() {
            println!("    - {}", p.display());
        }
        println!();
    }

    if let Some(dest) = move_to {
        std::fs::create_dir_all(&dest).map_err(|e| e.to_string())?;
        let mut moved = 0usize;
        for (_, paths) in &duplicates {
            // Keep the first file of each group; move the rest.
            for p in paths.iter().skip(1) {
                let target = std::path::Path::new(&dest).join(p.file_name().unwrap());
                if target.exists() {
                    return Err(format!("refusing to overwrite existing file: {}", target.display()));
                }
                if std::fs::rename(p, &target).is_err() {
                    std::fs::copy(p, &target).map_err(|e| e.to_string())?;
                    std::fs::remove_file(p).map_err(|e| e.to_string())?;
                }
                println!("  Moved duplicate: {} -> {}", p.display(), target.display());
                moved += 1;
            }
        }
        println!("\nMoved {} duplicate file(s) to {}", moved, dest);
    }
    Ok(())
}

const CLOUD_CONFIG_PATH: &str = "./vault/cloud.json";

#[derive(serde::Serialize, serde::Deserialize)]
struct CloudConfig {
    bucket: String,
    region: String,
}

/// Load the saved cloud configuration (bucket and region) written by
/// `cloud config`. Fails with a "cloud not configured" error when the
/// config file is missing or cannot be parsed.
fn load_cloud_config() -> Result<CloudConfig, String> {
    let text = std::fs::read_to_string(CLOUD_CONFIG_PATH)
        .map_err(|_| "cloud not configured (run `zerok cloud config` first)".to_string())?;
    serde_json::from_str(&text).map_err(|e| e.to_string())
}

/// Build the S3 backend for a cloud configuration: use the
/// AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY environment credentials
/// when both are set and non-empty, and otherwise build the backend
/// without explicit credentials.
fn make_backend(cfg: &CloudConfig) -> S3Backend {
    match (
        std::env::var("AWS_ACCESS_KEY_ID"),
        std::env::var("AWS_SECRET_ACCESS_KEY"),
    ) {
        (Ok(ak), Ok(sk)) if !ak.is_empty() && !sk.is_empty() => {
            S3Backend::with_credentials(&cfg.bucket, &cfg.region, &ak, &sk)
        }
        _ => S3Backend::new(&cfg.bucket, &cfg.region),
    }
}

/// Upload every stored (.enc) file in the vault at `path` to S3:
/// authenticate the prompted password, set the derived key on the
/// backend so uploads are encrypted first, and upload each file under
/// its file stem as the remote key. Fails when the vault holds no
/// .enc files.
fn run_cloud_upload(path: &str) -> Result<(), String> {
    let cfg = load_cloud_config()?;
    let pwd = prompt_password(None)?;
    let key = load_key(path, &pwd)?;
    let backend = make_backend(&cfg).with_key(key);

    let data_dir = format!("{}/data", path);
    let files = collect_files(std::path::Path::new(&data_dir))?;
    let enc_files: Vec<_> = files
        .into_iter()
        .filter(|f| f.extension().map(|e| e == "enc").unwrap_or(false))
        .collect();
    if enc_files.is_empty() {
        return Err(format!("no stored (.enc) files found in {}", data_dir));
    }

    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(async {
        for f in &enc_files {
            let remote_key = f
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            backend.upload(&f.to_string_lossy(), &remote_key).await?;
            println!("Uploaded: {} -> {}", f.display(), remote_key);
        }
        Ok::<(), String>(())
    })
}

/// Download all remote backups into `<dest>/data`: authenticate the
/// prompted password against the destination vault, list the remote
/// keys, and download each one to a local .enc file, decrypting the
/// encrypted payload on the way.
fn run_cloud_download(dest: &str) -> Result<(), String> {
    let cfg = load_cloud_config()?;
    let pwd = prompt_password(None)?;
    // The destination becomes a vault directory; its salt/verifier are
    // needed to derive the key the backups were encrypted with.
    let key = load_key(dest, &pwd)?;
    let backend = make_backend(&cfg).with_key(key);

    let data_dir = format!("{}/data", dest);
    std::fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;

    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(async {
        let keys = backend.list().await?;
        if keys.is_empty() {
            println!("No remote backups found");
            return Ok::<(), String>(());
        }
        for k in &keys {
            let local = format!("{}/{}.enc", data_dir, k);
            backend.download(k, &local).await?;
            println!("Downloaded: {} -> {}", k, local);
        }
        Ok::<(), String>(())
    })
}

/// List the remote backup keys held under the configured bucket
/// prefix, printing a "no backups" message when there are none.
fn run_cloud_list() -> Result<(), String> {
    let cfg = load_cloud_config()?;
    let backend = make_backend(&cfg);
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let keys = rt.block_on(async { backend.list().await })?;
    if keys.is_empty() {
        println!("No remote backups found");
    } else {
        println!("Remote backups:");
        for k in &keys {
            println!("  {}", k);
        }
    }
    Ok(())
}

/// Entry point: parse the CLI and dispatch to the command handlers,
/// mapping each handler's result to a SUCCESS or FAILURE exit code.
/// The `versions set-policy` arm is the one deliberate exception among
/// the handlers: it reports not-implemented and fails rather than
/// pretending success.
fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init { path, password } => {
            match run_init(&path, password.as_deref()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fail(&e),
            }
        }
        Commands::Import { source, path, dedup } => {
            match run_import(&source, &path, dedup) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fail(&e),
            }
        }
        Commands::Verify { path, quiet } => {
            match run_verify(&path, quiet) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fail(&e),
            }
        }
        Commands::Hash { source, move_to } => {
            match run_hash(&source, move_to) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fail(&e),
            }
        }
        Commands::Cloud { action } => {
            match action {
                CloudAction::Config { bucket, region, access_key, secret_key } => {
                    if access_key.is_some() || secret_key.is_some() {
                        println!("Note: credentials are not stored; cloud commands read AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY from the environment.");
                    }
                    let cfg = CloudConfig { bucket, region };
                    let dir = std::path::Path::new(CLOUD_CONFIG_PATH).parent().unwrap();
                    if let Err(e) = std::fs::create_dir_all(dir) {
                        return fail(&e.to_string());
                    }
                    match serde_json::to_string_pretty(&cfg) {
                        Ok(text) => match std::fs::write(CLOUD_CONFIG_PATH, text) {
                            Ok(()) => {
                                println!("Cloud configured: bucket {} in region {} (saved to {})", cfg.bucket, cfg.region, CLOUD_CONFIG_PATH);
                                ExitCode::SUCCESS
                            }
                            Err(e) => fail(&e.to_string()),
                        },
                        Err(e) => fail(&e.to_string()),
                    }
                }
                CloudAction::Upload { path } => {
                    match run_cloud_upload(&path) {
                        Ok(()) => ExitCode::SUCCESS,
                        Err(e) => fail(&e),
                    }
                }
                CloudAction::Download { dest } => {
                    match run_cloud_download(&dest) {
                        Ok(()) => ExitCode::SUCCESS,
                        Err(e) => fail(&e),
                    }
                }
                CloudAction::List => {
                    match run_cloud_list() {
                        Ok(()) => ExitCode::SUCCESS,
                        Err(e) => fail(&e),
                    }
                }
            }
        }
        Commands::Versions { action } => {
            match action {
                VersionAction::List { file_id } => {
                    match VersionManager::new("./vault") {
                        Ok(mgr) => match mgr.get_versions(&file_id) {
                            Ok(versions) => {
                                if versions.is_empty() {
                                    println!("No versions found for file: {}", file_id);
                                } else {
                                    println!("Versions for file {}:", file_id);
                                    for v in &versions {
                                        println!("  {} (created {}, {} bytes, compressed: {})", v.id, v.created, v.size, v.compressed);
                                    }
                                }
                                ExitCode::SUCCESS
                            }
                            Err(e) => fail(&e),
                        },
                        Err(e) => fail(&e),
                    }
                }
                VersionAction::Restore { version_id, output } => {
                    match VersionManager::new("./vault") {
                        Ok(mgr) => match mgr.restore_version(&version_id) {
                            Ok(data) => match std::fs::write(&output, &data) {
                                Ok(()) => {
                                    println!("Restored version {} to {} ({} bytes)", version_id, output, data.len());
                                    ExitCode::SUCCESS
                                }
                                Err(e) => fail(&e.to_string()),
                            },
                            Err(e) => fail(&e),
                        },
                        Err(e) => fail(&e),
                    }
                }
                VersionAction::Policy => {
                    // The policy every VersionManager runs with unless a
                    // caller sets another one through the library.
                    let policy = RetentionPolicy::default();
                    println!("Version retention policy (library defaults):");
                    println!("  Max versions: {}", policy.max_versions);
                    println!("  Max age: {} days", policy.max_age_days);
                    println!("  Max storage: {} MB", policy.max_storage_mb);
                    ExitCode::SUCCESS
                }
                VersionAction::SetPolicy { .. } => {
                    not_implemented(
                        "versions set-policy",
                        "the library exposes set_policy only in memory and persists no policy, so a CLI-set policy would not survive the process",
                    )
                }
            }
        }
    }
}
