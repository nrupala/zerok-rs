# zerok-rs — Zerok Vault in Rust

High-performance Rust implementation of Zerok Vault: zero-knowledge encrypted
file storage. Data is encrypted on the local device (AES-256-GCM, PBKDF2 key
derivation with 600,000 iterations); the storage server never sees keys or
plaintext. Ships as both a library (`zerok`) and a `zerok` CLI binary.

## Modules

| Module | What it does |
|---|---|
| `crypto` | Lockbox-protocol encryption: `encrypt`/`decrypt`, key derivation, salt generation, password verifier |
| `storage` | File store with SHA-256 deduplication index |
| `cloud` | S3 "blind" storage backend (`rusoto_s3`) |
| `version` | Compressed file-version history with retention policy (defaults: 5 versions, 30 days, 1024 MB) |

## Build

```bash
cargo build --release
```

Release profile uses `opt-level = 3` and LTO.

## Test

```bash
cargo test
```

## Usage

```bash
# Initialize a new vault
./target/release/zerok init --path ./vault

# Import files with optional deduplication
./target/release/zerok import --source ./photos --path ./vault --dedup

# Verify vault integrity
./target/release/zerok verify --path ./vault

# Find duplicate files
./target/release/zerok hash --source ./folder

# Configure S3 credentials for the cloud backend
./target/release/zerok cloud config --bucket my-bucket --region us-east-1

# Upload vault to S3
./target/release/zerok cloud upload --path ./vault

# Download vault from S3
./target/release/zerok cloud download --dest ./vault

# List remote backups
./target/release/zerok cloud list

# List versions of a file
./target/release/zerok versions list --file-id <file-id>

# Restore a specific version
./target/release/zerok versions restore --version-id <version-id> --output ./restored-file

# Show retention policy settings
./target/release/zerok versions policy

# Update retention policy (each flag is optional)
./target/release/zerok versions set-policy --max-versions 5 --max-days 30 --max-storage 1024
```

(Command flags per the clap derive definitions in `src/main.rs`: `cloud`
has the four subcommands `config` — flags `--bucket`/`-b`, `--region`/`-r`,
`--access-key`/`-a`, `--secret-key`/`-s` — `upload` (`--path`/`-p`),
`download` (`--dest`/`-d`) and `list` (no flags); `versions` has the four
subcommands `list` (`--file-id`/`-f`), `restore` (`--version-id`/`-v`,
`--output`/`-o`), `policy` (no flags) and `set-policy`
(`--max-versions`/`-m`, `--max-days`/`-d`, `--max-storage`/`-s`).)

> **Status note (verified against `src/main.rs`):** every CLI handler,
> including `cloud` and `versions`, is currently a stub — it prints a
> message, contains a `// TODO: Implement …` marker where applicable, and
> returns `ExitCode::SUCCESS` without performing the named work. The
> commands above document the defined command surface, not working
> behaviour.

## Library surface

The crate root (`src/lib.rs`) re-exports `encrypt`, `decrypt`,
`derive_key`, `generate_salt`, `verify_password` and `create_verifier`
from `crypto`, plus the types `FileStore` (`storage`), `S3Backend`
(`cloud`) and `VersionManager` (`version`). The full public surface of
each module, as defined in the source, is:

- `crypto` (`src/crypto.rs`): `derive_key`, `generate_salt`, `encrypt`,
  `decrypt`, `create_verifier`, `verify_password`, `hash` (SHA-256 of a
  byte slice) and `hash_string` (base64-encoded SHA-256 of a text value).
  `hash` and `hash_string` are public in the module but are not
  re-exported at the crate root; reach them as `zerok::crypto::hash` and
  `zerok::crypto::hash_string`.
- `storage` (`src/storage.rs`): the `FileInfo` record (`id`, `name`,
  `size`, `hash`, `mime_type`, `created`) and `FileStore` with methods
  `new`, `set_key`, `import`, `export`, `delete`, `list`,
  `find_duplicates` and `verify`.
- `cloud` (`src/cloud.rs`): the `S3Config` record (`bucket`, `region`,
  `prefix`) and `S3Backend` with methods `new`, `with_credentials`,
  `with_prefix`, `upload`, `download`, `delete`, `list` and `get_usage`.
  These are the only network operations in the crate: S3
  `PutObject`/`GetObject`/`DeleteObject`/`ListObjectsV2` via rusoto.
- `version` (`src/version.rs`): the `VersionInfo` record, the
  `RetentionPolicy` record (`max_versions`, `max_age_days`,
  `max_storage_mb`; defaults 5, 30, 1024) and `VersionManager` with
  methods `new`, `set_policy`, `create_version`, `get_versions`,
  `restore_version`, `apply_retention` and `get_stats`.

## Known contradictions between claims and code

These notes state plainly where the code contradicts a claim made in
this README or in a module header. The claims are not corrected away;
they stand as unproven until the owning lane fixes the code or removes
the claim.

- **Cloud upload is not encrypted first.** The `cloud` module header
  says files are encrypted locally first, then uploaded, and this README
  describes the backend as "blind" storage. `S3Backend::upload` in
  `src/cloud.rs` reads the local file and uploads its raw bytes in
  chunks; its own comment states encryption before upload is not
  implemented there. The zero-knowledge claim therefore does not hold
  for the cloud upload path as written.
- **Version snapshots are not compressed.** This README and the
  `version` module header describe compressed version history.
  `VersionManager::create_version` in `src/version.rs` stores the data
  uncompressed and records `compressed = false` next to a TODO.
- **Local import can store plaintext.** `FileStore::import` in
  `src/storage.rs` encrypts only when a key has been set with
  `set_key`; with no key set, the plaintext bytes are written to the
  `.enc` file unencrypted.

## License

MIT — see [LICENSE](LICENSE). A full MIT licence text is present in
this repository, and `Cargo.toml` declares `license = "MIT"`.
