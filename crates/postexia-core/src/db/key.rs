//! Encryption at rest for the local SQLite databases (SQLCipher).
//!
//! One random 256-bit key protects the mail, calendar and files databases. It
//! lives in the platform credential store (the OS keychain on desktop) and
//! never on disk next to the data. Databases written by earlier versions are
//! plaintext; they are converted once, crash-safely, the first time a key is
//! available.
//!
//! This protects the database files against being read by anything that can
//! reach the disk but not the user's keychain (a stolen disk, a backup, another
//! account on the machine). It does not protect against code running as the
//! user while the keychain is unlocked.

use crate::accounts::credentials::{self, CredentialStore, CredentialStoreHandle, Slot};
use crate::config::Paths;
use crate::error::{CoreError, Result};
use rusqlite::{Connection, ErrorCode, OpenFlags};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Account id the key is filed under. It is deliberately not account 0: the
/// "remove everything of this account" operations of the credential backends
/// (used by the reset of all data, which keeps the database files) must never
/// take the key of databases that still exist.
pub const KEY_ACCOUNT_ID: i64 = i64::MIN + 1;

const KEY_BYTES: usize = 32;
const PLAINTEXT_HEADER: &[u8; 16] = b"SQLite format 3\0";
/// Suffix of the file an encrypted copy is written to before it replaces the
/// original.
const CONVERSION_SUFFIX: &str = ".encrypting";

/// The 256-bit key of the local databases. Wiped from memory on drop and never
/// printed.
pub struct DataKey(Zeroizing<[u8; KEY_BYTES]>);

impl DataKey {
    /// A fresh key from the operating system's random number generator.
    pub fn generate() -> Result<Self> {
        use ring::rand::SecureRandom;
        let mut bytes = Zeroizing::new([0u8; KEY_BYTES]);
        ring::rand::SystemRandom::new()
            .fill(bytes.as_mut_slice())
            .map_err(|_| CoreError::Other("the system random number generator failed".into()))?;
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; KEY_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Parse the 64 hex digits the key is stored as.
    pub fn from_hex(text: &str) -> Result<Self> {
        let text = text.trim();
        let damaged = || CoreError::LocalDataLocked("the stored database key is damaged".into());
        if text.len() != KEY_BYTES * 2 || !text.is_ascii() {
            return Err(damaged());
        }
        let mut bytes = Zeroizing::new([0u8; KEY_BYTES]);
        for (index, byte) in bytes.iter_mut().enumerate() {
            let pair = &text.as_bytes()[index * 2..index * 2 + 2];
            let high = (pair[0] as char).to_digit(16).ok_or_else(damaged)?;
            let low = (pair[1] as char).to_digit(16).ok_or_else(damaged)?;
            *byte = (high * 16 + low) as u8;
        }
        Ok(Self(bytes))
    }

    /// The key as 64 lowercase hex digits.
    pub fn to_hex(&self) -> Zeroizing<String> {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = Zeroizing::new(String::with_capacity(KEY_BYTES * 2));
        for byte in self.0.iter() {
            out.push(DIGITS[(byte >> 4) as usize] as char);
            out.push(DIGITS[(byte & 15) as usize] as char);
        }
        out
    }

    /// The raw key bytes, for wrapping them with a startup password and for
    /// deriving keys of other purposes from it.
    pub(crate) fn expose(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }

    /// `x'<hex>'`: SQLCipher's form for a raw key, which skips the passphrase
    /// key derivation.
    fn raw_key_literal(&self) -> Zeroizing<String> {
        let mut literal = Zeroizing::new(String::with_capacity(KEY_BYTES * 2 + 3));
        literal.push_str("x'");
        literal.push_str(&self.to_hex());
        literal.push('\'');
        literal
    }
}

impl std::fmt::Debug for DataKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DataKey(<redacted>)")
    }
}

/// Key a freshly opened connection. This must be the first statement on the
/// connection. A wrong key, or a file that is not an encrypted database, is
/// reported as [`CoreError::LocalDataLocked`].
pub fn apply_key(conn: &Connection, key: &DataKey) -> Result<()> {
    let statement = Zeroizing::new(format!("PRAGMA key = \"{}\";", *key.raw_key_literal()));
    conn.execute_batch(&statement)?;
    // Without SQLCipher behind the connection the key would be silently
    // ignored and the data written in the clear.
    let cipher: Option<String> = conn
        .query_row("PRAGMA cipher_version", [], |row| row.get(0))
        .ok();
    if cipher.is_none_or(|version| version.is_empty()) {
        return Err(CoreError::Other(
            "the SQLite library has no encryption support".into(),
        ));
    }
    match conn.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
        row.get::<_, i64>(0)
    }) {
        Ok(_) => Ok(()),
        Err(rusqlite::Error::SqliteFailure(error, _)) if error.code == ErrorCode::NotADatabase => {
            Err(CoreError::LocalDataLocked(
                "the database key does not open the database".into(),
            ))
        }
        Err(error) => Err(error.into()),
    }
}

/// How a database file is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileState {
    /// No file, or an empty one: a database created now is encrypted.
    Missing,
    Plaintext,
    Encrypted,
}

pub fn file_state(path: &Path) -> std::io::Result<FileState> {
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(FileState::Missing);
        }
        Err(error) => return Err(error),
    };
    let mut header = [0u8; 16];
    let mut read = 0;
    while read < header.len() {
        match file.read(&mut header[read..])? {
            0 => break,
            count => read += count,
        }
    }
    Ok(if read == 0 {
        FileState::Missing
    } else if read == header.len() && &header == PLAINTEXT_HEADER {
        FileState::Plaintext
    } else {
        FileState::Encrypted
    })
}

/// Whether the databases are encrypted, for a UI to tell the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataEncryption {
    /// Encrypted, with the key in the system keychain.
    Encrypted,
    /// Encrypted, with the key wrapped by the startup password.
    PasswordProtected,
    /// The databases stay unencrypted because the system keychain cannot be
    /// used: encryption needs a system keychain. Retried at the next start.
    KeychainUnavailable(String),
}

/// How the local databases' key is kept right now, for Settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalDataProtection {
    Keychain,
    Password,
    /// Not encrypted: there is no usable system keychain.
    Unprotected(String),
}

/// What Settings shows, from what startup resolved and whether a startup
/// password file exists now (it can be set or removed while running).
pub fn protection(encryption: &DataEncryption, password_file: bool) -> LocalDataProtection {
    match encryption {
        _ if password_file => LocalDataProtection::Password,
        DataEncryption::Encrypted | DataEncryption::PasswordProtected => {
            LocalDataProtection::Keychain
        }
        DataEncryption::KeychainUnavailable(reason) => {
            LocalDataProtection::Unprotected(reason.clone())
        }
    }
}

/// What startup resolved about the local databases' key.
#[derive(Clone, Debug)]
pub struct StorageKey {
    pub key: Option<Arc<DataKey>>,
    pub encryption: DataEncryption,
}

impl StorageKey {
    /// No encryption and no keychain involved (tests and tools that open
    /// stores directly).
    pub fn none() -> Self {
        Self {
            key: None,
            encryption: DataEncryption::KeychainUnavailable("not used".into()),
        }
    }
}

/// Read the key. `Ok(None)` means the keychain works and holds no key.
pub fn load(store: &dyn CredentialStore) -> Result<Option<DataKey>> {
    match store.load(KEY_ACCOUNT_ID, Slot::LocalDataKey) {
        Ok(hex) => Ok(Some(DataKey::from_hex(&Zeroizing::new(hex))?)),
        Err(error) if credentials::is_missing(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Remove the key from the credential store. Only for a wipe that also
/// removes the database files: afterwards the databases are unreadable.
pub async fn delete_with_databases(store: CredentialStoreHandle) -> Result<()> {
    credentials::delete_async(store, KEY_ACCOUNT_ID, Slot::LocalDataKey).await
}

/// The files that belong to one database.
fn sidecars(path: &Path) -> [PathBuf; 3] {
    [
        super::sqlite_sidecar(path, "-wal"),
        super::sqlite_sidecar(path, "-shm"),
        super::sqlite_sidecar(path, "-journal"),
    ]
}

fn conversion_file(path: &Path) -> PathBuf {
    super::sqlite_sidecar(path, CONVERSION_SUFFIX)
}

fn remove_if_present(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Remove what an interrupted conversion left behind. The original is still
/// complete while a temporary file exists: it is only ever replaced by an
/// atomic rename of a finished encrypted copy.
fn remove_conversion_leftovers(path: &Path) -> std::io::Result<()> {
    let temporary = conversion_file(path);
    remove_if_present(&temporary)?;
    for sidecar in sidecars(&temporary) {
        remove_if_present(&sidecar)?;
    }
    Ok(())
}

fn sync_file(path: &Path) -> std::io::Result<()> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?
        .sync_all()
}

#[cfg(unix)]
pub(super) fn sync_directory(path: &Path) {
    if let Some(parent) = path.parent()
        && let Ok(directory) = std::fs::File::open(parent)
    {
        let _ = directory.sync_all();
    }
}

#[cfg(not(unix))]
pub(super) fn sync_directory(_path: &Path) {}

/// Replace the plaintext database at `path` by an encrypted copy of it.
///
/// The copy is written to a temporary name, verified, flushed, and then renamed
/// over the original, so a crash leaves either the complete plaintext database
/// or the complete encrypted one. Nothing else may have the database open.
pub fn convert_to_encrypted(path: &Path, key: &DataKey) -> Result<()> {
    let temporary = conversion_file(path);
    remove_conversion_leftovers(path)?;
    let user_version = {
        let plain = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        plain.busy_timeout(std::time::Duration::from_secs(10))?;
        // CREATE is for the attached copy, which inherits these flags; the
        // original exists.
        // Fold the write-ahead log into the file: the export reads the
        // database as one, and the log is removed afterwards.
        let (busy, _, _): (i64, i64, i64) =
            plain.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
        if busy != 0 {
            return Err(CoreError::Other(
                "the database is in use and cannot be encrypted yet".into(),
            ));
        }
        let user_version: i64 = plain.pragma_query_value(None, "user_version", |row| row.get(0))?;
        let attach = Zeroizing::new(format!(
            "ATTACH DATABASE ?1 AS encrypted KEY \"{}\";",
            *key.raw_key_literal()
        ));
        plain.execute(&attach, [temporary.to_string_lossy().as_ref()])?;
        let exported = (|| -> rusqlite::Result<()> {
            plain.query_row("SELECT sqlcipher_export('encrypted')", [], |_| Ok(()))?;
            plain.pragma_update(Some("encrypted"), "user_version", user_version)?;
            Ok(())
        })();
        let detached = plain.execute_batch("DETACH DATABASE encrypted;");
        exported?;
        detached?;
        user_version
    };
    // The encrypted copy must open with the key and carry the same schema
    // version before it may replace the only readable copy.
    let verified = (|| -> Result<()> {
        let copy = Connection::open_with_flags(&temporary, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        apply_key(&copy, key)?;
        let version: i64 = copy.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if version != user_version {
            return Err(CoreError::Other(
                "the encrypted copy lost the schema version".into(),
            ));
        }
        let check: String = copy.pragma_query_value(None, "quick_check", |row| row.get(0))?;
        if !check.eq_ignore_ascii_case("ok") {
            return Err(CoreError::Other("the encrypted copy is damaged".into()));
        }
        Ok(())
    })();
    if let Err(error) = verified {
        let _ = remove_conversion_leftovers(path);
        return Err(error);
    }
    sync_file(&temporary)?;
    // The log was folded in above and its connection is closed; a stale one
    // must not be replayed onto the encrypted file.
    for sidecar in sidecars(path) {
        remove_if_present(&sidecar)?;
    }
    std::fs::rename(&temporary, path)?;
    sync_directory(path);
    Ok(())
}

/// Decide the key for this start and encrypt databases that are still
/// plaintext. Runs before any database is opened.
///
/// * Key in the keychain: use it. Plaintext databases are converted.
/// * No key and no encrypted database: make one, store it, then use it.
/// * Keychain unusable and databases still plaintext (or absent): carry on
///   unencrypted and report it; the next start tries again.
/// * Keychain unusable and a database already encrypted: the data cannot be
///   read, which is [`CoreError::LocalDataLocked`].
pub async fn prepare_storage(
    paths: &Paths,
    credentials: CredentialStoreHandle,
) -> Result<StorageKey> {
    prepare_storage_unlocked(paths, credentials, None).await
}

/// [`prepare_storage`] for a profile that may be protected by a startup
/// password: `unlocked` is the key the password opened. Without one such a
/// profile is [`CoreError::StartupPasswordRequired`], and the keychain is not
/// touched.
pub async fn prepare_storage_unlocked(
    paths: &Paths,
    credentials: CredentialStoreHandle,
    unlocked: Option<Arc<DataKey>>,
) -> Result<StorageKey> {
    let password_mode = super::key_wrap::is_set(paths);
    if password_mode && unlocked.is_none() {
        return Err(CoreError::StartupPasswordRequired);
    }
    let files = [
        paths.db_file(),
        paths.calendar_db_file(),
        paths.files_db_file(),
    ];
    let loaded = if password_mode {
        Ok(None)
    } else {
        let credentials = credentials.clone();
        tokio::task::spawn_blocking(move || load(&*credentials))
            .await
            .map_err(|error| CoreError::Other(error.to_string()))?
    };
    let inspect = {
        let files = files.clone();
        move || -> Result<Vec<(PathBuf, FileState)>> {
            files
                .into_iter()
                .map(|file| {
                    remove_conversion_leftovers(&file)?;
                    let state = file_state(&file)?;
                    Ok((file, state))
                })
                .collect()
        }
    };
    let states = tokio::task::spawn_blocking(inspect)
        .await
        .map_err(|error| CoreError::Other(error.to_string()))??;
    let any_encrypted = states
        .iter()
        .any(|(_, state)| *state == FileState::Encrypted);

    let key = if let Some(unlocked) = unlocked.filter(|_| password_mode) {
        // A copy a crash left in the keychain while the password was being
        // set must not outlive it.
        let credentials = credentials.clone();
        let _ = tokio::task::spawn_blocking(move || {
            credentials.delete(KEY_ACCOUNT_ID, Slot::LocalDataKey)
        })
        .await;
        unlocked
    } else {
        Arc::new(match loaded {
            Ok(Some(key)) => key,
            Ok(None) if any_encrypted => {
                return Err(CoreError::LocalDataLocked(
                    "the databases are encrypted but their key is not in the system keychain"
                        .into(),
                ));
            }
            Ok(None) => match create_and_store(credentials.clone()).await {
                Ok(key) => key,
                Err(error) => return unavailable(error, any_encrypted),
            },
            Err(error @ CoreError::LocalDataLocked(_)) => return Err(error),
            Err(error) => return unavailable(error, any_encrypted),
        })
    };

    let converting = key.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        for (file, state) in states {
            if state == FileState::Plaintext {
                tracing::info!("encrypting a local database for the first time");
                convert_to_encrypted(&file, &converting).inspect_err(|error| {
                    tracing::error!(%error, "encrypting a local database failed");
                })?;
            }
        }
        Ok(())
    })
    .await
    .map_err(|error| CoreError::Other(error.to_string()))??;
    Ok(StorageKey {
        key: Some(key),
        encryption: if password_mode {
            DataEncryption::PasswordProtected
        } else {
            DataEncryption::Encrypted
        },
    })
}

async fn create_and_store(credentials: CredentialStoreHandle) -> Result<DataKey> {
    let key = DataKey::generate()?;
    let hex = key.to_hex();
    let stored = {
        let hex = Zeroizing::new(hex.to_string());
        tokio::task::spawn_blocking(move || {
            credentials.store(KEY_ACCOUNT_ID, Slot::LocalDataKey, &hex)
        })
        .await
        .map_err(|error| CoreError::Other(error.to_string()))?
    };
    // Only a key the keychain accepted may protect data.
    stored?;
    Ok(key)
}

fn unavailable(error: CoreError, any_encrypted: bool) -> Result<StorageKey> {
    if any_encrypted {
        return Err(CoreError::LocalDataLocked(format!(
            "the databases are encrypted and the system keychain cannot be used: {error}"
        )));
    }
    tracing::warn!(%error, "the system keychain cannot hold the database key; the databases stay unencrypted");
    Ok(StorageKey {
        key: None,
        encryption: DataEncryption::KeychainUnavailable(error.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::credentials::UnavailableCredentialStore;
    use crate::db::{Db, migrations};
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Memory(Mutex<HashMap<(i64, Slot), String>>);

    impl CredentialStore for Memory {
        fn store(&self, account_id: i64, slot: Slot, secret: &str) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .insert((account_id, slot), secret.into());
            Ok(())
        }
        fn load(&self, account_id: i64, slot: Slot) -> Result<String> {
            self.0
                .lock()
                .unwrap()
                .get(&(account_id, slot))
                .cloned()
                .ok_or_else(|| CoreError::Auth("no stored credential".into()))
        }
        fn delete(&self, account_id: i64, slot: Slot) -> Result<()> {
            self.0.lock().unwrap().remove(&(account_id, slot));
            Ok(())
        }
        fn delete_all(&self, account_id: i64) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .retain(|(id, _), _| *id != account_id);
            Ok(())
        }
    }

    /// A plaintext mail database of an earlier version, with one setting.
    fn plaintext_database(path: &Path) {
        let mut conn = Connection::open(path).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        migrations::run(&mut conn).unwrap();
        conn.execute(
            "INSERT INTO app_settings (key, value) VALUES ('settings', '{\"closeToTray\":true}')",
            [],
        )
        .unwrap();
    }

    fn header(path: &Path) -> Vec<u8> {
        std::fs::read(path).unwrap()[..16].to_vec()
    }

    #[test]
    fn key_round_trips_through_hex_and_is_never_printed() {
        let key = DataKey::generate().unwrap();
        let hex = key.to_hex();
        assert_eq!(hex.len(), 64);
        let again = DataKey::from_hex(&hex).unwrap();
        assert_eq!(*again.to_hex(), *hex);
        assert_ne!(*DataKey::generate().unwrap().to_hex(), *hex);
        let shown = format!("{key:?}");
        assert!(!shown.contains(&*hex) && shown.contains("redacted"));
        assert!(DataKey::from_hex("abc").is_err());
        assert!(DataKey::from_hex(&"zz".repeat(32)).is_err());
        assert!(DataKey::from_hex(&"é".repeat(32)).is_err());
        let known = DataKey::from_bytes([0xab; 32]);
        assert_eq!(*known.to_hex(), "ab".repeat(32));
    }

    #[test]
    fn key_memory_is_wiped_on_drop() {
        let mut key = std::mem::ManuallyDrop::new(DataKey::from_bytes([7; 32]));
        let address = key.0.as_ptr();
        // SAFETY: the key is dropped exactly once, here, and its storage (a
        // field of this stack value) stays valid for the read afterwards.
        unsafe {
            std::mem::ManuallyDrop::drop(&mut key);
            let after = std::slice::from_raw_parts(address, KEY_BYTES);
            assert!(after.iter().all(|byte| *byte == 0));
        }
    }

    #[test]
    fn right_key_opens_and_wrong_key_is_locked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mail.db");
        let key = Arc::new(DataKey::generate().unwrap());
        {
            let db = Db::open_with_key(&path, Some(key.clone())).unwrap();
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(db.write(|conn| {
                conn.execute(
                    "INSERT INTO app_settings (key, value) VALUES ('probe', 'kept')",
                    [],
                )?;
                Ok(())
            }))
            .unwrap();
        }
        assert_ne!(header(&path), PLAINTEXT_HEADER);
        assert_eq!(file_state(&path).unwrap(), FileState::Encrypted);

        let conn = Connection::open(&path).unwrap();
        apply_key(&conn, &key).unwrap();
        let value: String = conn
            .query_row(
                "SELECT value FROM app_settings WHERE key='probe'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(value, "kept");

        let other = DataKey::generate().unwrap();
        let conn = Connection::open(&path).unwrap();
        assert!(matches!(
            apply_key(&conn, &other),
            Err(CoreError::LocalDataLocked(_))
        ));
        // No key at all cannot read it either.
        assert!(matches!(
            Db::open(&path),
            Err(CoreError::Db(_) | CoreError::LocalDataLocked(_))
        ));
        assert!(matches!(
            Db::open_with_key(&path, Some(Arc::new(other))),
            Err(CoreError::LocalDataLocked(_))
        ));
    }

    #[test]
    fn plaintext_conversion_keeps_rows_and_version() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mail.db");
        plaintext_database(&path);
        assert_eq!(file_state(&path).unwrap(), FileState::Plaintext);
        let version: i64 = Connection::open(&path)
            .unwrap()
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert!(version > 0);

        let key = DataKey::generate().unwrap();
        convert_to_encrypted(&path, &key).unwrap();

        assert_eq!(file_state(&path).unwrap(), FileState::Encrypted);
        assert_ne!(header(&path), PLAINTEXT_HEADER);
        assert!(!conversion_file(&path).exists());
        for sidecar in sidecars(&path) {
            assert!(!sidecar.exists(), "{}", sidecar.display());
        }
        let conn = Connection::open(&path).unwrap();
        apply_key(&conn, &key).unwrap();
        let converted: i64 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(converted, version);
        let value: String = conn
            .query_row(
                "SELECT value FROM app_settings WHERE key='settings'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(value.contains("closeToTray"));
        // The whole file, not just its first page, holds no readable text.
        let bytes = std::fs::read(&path).unwrap();
        assert!(!bytes.windows(11).any(|w| w == b"closeToTray"));
        // And the application opens it as it would at startup.
        drop(conn);
        Db::open_with_key(&path, Some(Arc::new(key))).unwrap();
    }

    #[test]
    fn interrupted_conversion_leaves_the_original_usable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mail.db");
        plaintext_database(&path);
        // A crash after the copy began: a half-written temporary file.
        std::fs::write(conversion_file(&path), b"half written garbage").unwrap();
        std::fs::write(sidecars(&conversion_file(&path))[0].clone(), b"x").unwrap();
        assert_eq!(file_state(&path).unwrap(), FileState::Plaintext);
        Connection::open(&path)
            .unwrap()
            .query_row("SELECT count(*) FROM app_settings", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap();

        let rt = tokio::runtime::Runtime::new().unwrap();
        let paths = Paths::for_tests(dir.path());
        std::fs::rename(&path, paths.db_file()).unwrap();
        std::fs::write(conversion_file(&paths.db_file()), b"half").unwrap();
        let store: CredentialStoreHandle = Arc::new(Memory::default());
        let storage = rt.block_on(prepare_storage(&paths, store.clone())).unwrap();
        assert_eq!(storage.encryption, DataEncryption::Encrypted);
        assert!(!conversion_file(&paths.db_file()).exists());
        assert_eq!(file_state(&paths.db_file()).unwrap(), FileState::Encrypted);
        // Starting again reads the same key and finds the work done.
        let again = rt.block_on(prepare_storage(&paths, store)).unwrap();
        assert_eq!(*again.key.unwrap().to_hex(), *storage.key.unwrap().to_hex());
        assert!(Db::open_with_key(&paths.db_file(), None).is_err());
    }

    #[test]
    fn startup_settings_need_the_key_of_an_encrypted_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mail.db");
        plaintext_database(&path);
        assert!(super::super::startup_settings_value(&path, None).is_some());
        let key = DataKey::generate().unwrap();
        convert_to_encrypted(&path, &key).unwrap();
        assert!(super::super::startup_settings_value(&path, None).is_none());
        let other = DataKey::generate().unwrap();
        assert!(super::super::startup_settings_value(&path, Some(&other)).is_none());
        let value = super::super::startup_settings_value(&path, Some(&key)).unwrap();
        assert_eq!(value["closeToTray"], true);
        let presentation = super::super::startup_presentation(&path, Some(&key));
        assert!(presentation.close_to_tray);
    }

    #[tokio::test]
    async fn a_new_profile_gets_a_key_and_encrypted_databases() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::for_tests(dir.path());
        let memory = Arc::new(Memory::default());
        let store: CredentialStoreHandle = memory.clone();
        let storage = prepare_storage(&paths, store).await.unwrap();
        let key = storage.key.unwrap();
        let stored = memory.load(KEY_ACCOUNT_ID, Slot::LocalDataKey).unwrap();
        assert_eq!(stored, *key.to_hex());
        // Removing the account-0 secrets does not take the database key.
        memory.delete_all(0).unwrap();
        assert!(memory.load(KEY_ACCOUNT_ID, Slot::LocalDataKey).is_ok());
        let db = Db::open_with_key(&paths.db_file(), Some(key)).unwrap();
        db.write(|_| Ok(())).await.unwrap();
        assert_eq!(file_state(&paths.db_file()).unwrap(), FileState::Encrypted);

        delete_with_databases(memory.clone()).await.unwrap();
        assert!(memory.load(KEY_ACCOUNT_ID, Slot::LocalDataKey).is_err());
    }

    #[tokio::test]
    async fn without_a_keychain_plaintext_data_stays_plaintext_with_a_status() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::for_tests(dir.path());
        plaintext_database(&paths.db_file());
        let store: CredentialStoreHandle = Arc::new(UnavailableCredentialStore);
        let storage = prepare_storage(&paths, store).await.unwrap();
        assert!(storage.key.is_none());
        assert!(matches!(
            storage.encryption,
            DataEncryption::KeychainUnavailable(_)
        ));
        assert_eq!(file_state(&paths.db_file()).unwrap(), FileState::Plaintext);
        Db::open_with_key(&paths.db_file(), storage.key).unwrap();
    }

    #[tokio::test]
    async fn without_a_keychain_encrypted_data_is_locked() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::for_tests(dir.path());
        let memory: CredentialStoreHandle = Arc::new(Memory::default());
        prepare_storage(&paths, memory.clone()).await.unwrap();
        Db::open_with_key(&paths.db_file(), load(&*memory).unwrap().map(Arc::new)).unwrap();
        assert_eq!(file_state(&paths.db_file()).unwrap(), FileState::Encrypted);

        let broken: CredentialStoreHandle = Arc::new(UnavailableCredentialStore);
        assert!(matches!(
            prepare_storage(&paths, broken).await,
            Err(CoreError::LocalDataLocked(_))
        ));
        // A keychain that works but lost the key is just as locked, and must
        // not mint a new key over data it cannot read.
        let empty = Arc::new(Memory::default());
        let empty_handle: CredentialStoreHandle = empty.clone();
        assert!(matches!(
            prepare_storage(&paths, empty_handle).await,
            Err(CoreError::LocalDataLocked(_))
        ));
        assert!(empty.load(KEY_ACCOUNT_ID, Slot::LocalDataKey).is_err());
    }
}
