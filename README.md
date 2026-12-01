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

# Update retention policy (NOT IMPLEMENTED — exits with a failure code;
# the library persists no policy. See the status note below.)
./target/release/zerok versions set-policy --max-versions 5 --max-days 30 --max-storage 1024
```

(Command flags per the clap derive definitions in `src/main.rs`: `cloud`
has the four subcommands `config` — flags `--bucket`/`-b`, `--region`/`-r`,
`--access-key`/`-a`, `--secret-key`/`-s` — `upload` (`--path`/`-p`),
`download` (`--dest`/`-d`) and `list` (no flags); `versions` has the four
subcommands `list` (`--file-id`/`-f`), `restore` (`--version-id`/`-v`,
`--output`/`-o`), `policy` (no flags) and `set-policy`
(`--max-versions`/`-v`, `--max-days`/`-d`, `--max-storage`/`-s`).)

> **Status note (verified against `src/main.rs`, updated 2026-12-01):**
> the CLI handlers are wired to the library: `init`, `import`, `verify`
> and `hash` perform the named work against the vault; `cloud config`
> persists the bucket/region configuration, and `cloud upload`,
> `cloud download` and `cloud list` run against S3 through the library
> backend (uploads are encrypted with the vault key first — see the
> library surface below); `versions list`, `versions restore` and
> `versions policy` work against the version store. One exception:
> `versions set-policy` is **not implemented** and exits with a failure
> code — the library's `set_policy` is in-memory only and persists no
> policy, so a CLI-set policy would not survive the process. No handler
> returns success for work it did not do.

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
  `with_prefix`, `set_key`, `with_key`, `prepare_upload_payload`,
  `recover_download_payload`, `upload`, `download`, `delete`, `list`
  and `get_usage`. These are the only network operations in the crate: S3
  `PutObject`/`GetObject`/`DeleteObject`/`ListObjectsV2` via rusoto.
- `version` (`src/version.rs`): the `VersionInfo` record, the
  `RetentionPolicy` record (`max_versions`, `max_age_days`,
  `max_storage_mb`; defaults 5, 30, 1024) and `VersionManager` with
  methods `new`, `set_policy`, `create_version`, `get_versions`,
  `restore_version`, `apply_retention` and `get_stats`.

## Known contradictions between claims and code

None open. The three contradictions previously recorded here were
fixed in the code on 2026-12-01:

- **Cloud upload is encrypted first.** `S3Backend::upload` now hands
  only the crate crypto's `encrypt()` output (nonce prepended) to S3,
  refuses to upload when no key is set, and `download` decrypts what it
  reassembles. The payload preparation is unit-tested without live S3.
- **Version snapshots are compressed.** `VersionManager::create_version`
  gzip-compresses the snapshot (flate2, pure-Rust backend), records
  `compressed = true`, and `restore_version` decompresses it.
- **Local import cannot store plaintext.** `FileStore::import` refuses
  with an error when no key has been set with `set_key`, and writes
  nothing in that case.

## License

MIT — see [LICENSE](LICENSE). A full MIT licence text is present in
this repository, and `Cargo.toml` declares `license = "MIT"`.
