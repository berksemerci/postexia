//! An optional startup password for the local databases.
//!
//! The databases are always encrypted with one random [`DataKey`]. By default
//! that key lives in the system keychain. With a startup password the key is
//! instead wrapped (AES-256-GCM) by a key derived from the password
//! (PBKDF2-HMAC-SHA256) and kept in `local-data-key.json` next to the data;
//! the keychain then holds no copy. The databases are never re-encrypted:
//! setting, changing or removing the password only moves or re-wraps the key.
//!
//! Nothing here tells a wrong password from a damaged file: both fail the
//! authentication of the wrapped key, and the error says no more than that.

use super::key::{DataKey, KEY_ACCOUNT_ID};
use crate::accounts::credentials::{CredentialStore, Slot};
use crate::config::Paths;
use crate::error::{CoreError, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::pbkdf2;
use ring::rand::SecureRandom;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const FILE_NAME: &str = "local-data-key.json";
const FORMAT_VERSION: u32 = 1;
const KDF_NAME: &str = "pbkdf2-hmac-sha256";
/// OWASP's 2023 floor for PBKDF2-HMAC-SHA256. A file asking for fewer is
/// refused rather than trusted.
pub const MIN_ITERATIONS: u32 = 600_000;
/// More than any file written by this program; stops a damaged file from
/// holding the startup for minutes.
const MAX_ITERATIONS: u32 = 20_000_000;
const SALT_BYTES: usize = 16;
const KEY_BYTES: usize = 32;
const TAG_BYTES: usize = 16;
pub const MIN_PASSWORD_CHARS: usize = 8;

/// What `local-data-key.json` holds. The binary fields are base64.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WrappedKey {
    pub version: u32,
    pub kdf: String,
    pub iterations: u32,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

/// How this start gets the database key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupMode {
    /// From the system keychain, without asking.
    Keychain,
    /// From the startup password, which has to be asked for.
    Password,
}

/// Why the app cannot go on to open the databases yet, for a screen to say so.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupBlock {
    /// Ask for the startup password.
    PasswordRequired,
    /// The key could not be read from the system keychain.
    KeychainLocked,
}

pub fn path(paths: &Paths) -> PathBuf {
    paths.data_dir.join(FILE_NAME)
}

pub fn is_set(paths: &Paths) -> bool {
    path(paths).exists()
}

pub fn startup_mode(paths: &Paths) -> StartupMode {
    if is_set(paths) {
        StartupMode::Password
    } else {
        StartupMode::Keychain
    }
}

/// What a failed start needs from the user, if it is about the key.
pub fn startup_block(error: &CoreError) -> Option<StartupBlock> {
    match error {
        CoreError::StartupPasswordRequired => Some(StartupBlock::PasswordRequired),
        CoreError::LocalDataLocked(_) => Some(StartupBlock::KeychainLocked),
        _ => None,
    }
}

/// A new password must be at least [`MIN_PASSWORD_CHARS`] characters.
pub fn validate_new_password(password: &str) -> Result<()> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(CoreError::Other(format!(
            "the startup password must have at least {MIN_PASSWORD_CHARS} characters"
        )));
    }
    Ok(())
}

fn associated_data(iterations: u32, salt: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48);
    aad.extend_from_slice(b"postexia local data key");
    aad.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    aad.extend_from_slice(&iterations.to_be_bytes());
    aad.extend_from_slice(salt);
    aad
}

fn derive(password: &str, iterations: u32, salt: &[u8]) -> Result<LessSafeKey> {
    let iterations = NonZeroU32::new(iterations)
        .ok_or_else(|| CoreError::Other("the startup password file is damaged".into()))?;
    let mut derived = Zeroizing::new([0u8; KEY_BYTES]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        salt,
        password.as_bytes(),
        derived.as_mut_slice(),
    );
    let key = UnboundKey::new(&AES_256_GCM, derived.as_slice())
        .map_err(|_| CoreError::Other("the startup password key is unusable".into()))?;
    Ok(LessSafeKey::new(key))
}

/// Wrap `key` with a key derived from `password`.
pub fn wrap(key: &DataKey, password: &str, iterations: u32) -> Result<WrappedKey> {
    let random = ring::rand::SystemRandom::new();
    let mut salt = [0u8; SALT_BYTES];
    let mut nonce = [0u8; NONCE_LEN];
    random
        .fill(&mut salt)
        .and_then(|()| random.fill(&mut nonce))
        .map_err(|_| CoreError::Other("the system random number generator failed".into()))?;
    let sealing = derive(password, iterations, &salt)?;
    let mut buffer = Zeroizing::new(key.expose().to_vec());
    sealing
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(associated_data(iterations, &salt)),
            &mut *buffer,
        )
        .map_err(|_| CoreError::Other("wrapping the database key failed".into()))?;
    Ok(WrappedKey {
        version: FORMAT_VERSION,
        kdf: KDF_NAME.into(),
        iterations,
        salt: STANDARD.encode(salt),
        nonce: STANDARD.encode(nonce),
        ciphertext: STANDARD.encode(&*buffer),
    })
}

/// Recover the database key. Any failure to authenticate, whether the wrong
/// password or a changed file, is [`CoreError::WrongStartupPassword`].
pub fn unwrap(wrapped: &WrappedKey, password: &str) -> Result<DataKey> {
    let damaged = || CoreError::LocalDataLocked("the startup password file is damaged".into());
    if wrapped.version != FORMAT_VERSION
        || wrapped.kdf != KDF_NAME
        || !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&wrapped.iterations)
    {
        return Err(damaged());
    }
    let salt = STANDARD.decode(&wrapped.salt).map_err(|_| damaged())?;
    let nonce: [u8; NONCE_LEN] = STANDARD
        .decode(&wrapped.nonce)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(damaged)?;
    let ciphertext = STANDARD
        .decode(&wrapped.ciphertext)
        .map_err(|_| damaged())?;
    if salt.len() != SALT_BYTES || ciphertext.len() != KEY_BYTES + TAG_BYTES {
        return Err(damaged());
    }
    let opening = derive(password, wrapped.iterations, &salt)?;
    let mut buffer = Zeroizing::new(ciphertext);
    let plain = opening
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(associated_data(wrapped.iterations, &salt)),
            &mut buffer,
        )
        .map_err(|_| CoreError::WrongStartupPassword)?;
    let bytes: [u8; KEY_BYTES] = (&*plain)
        .try_into()
        .map_err(|_| CoreError::WrongStartupPassword)?;
    Ok(DataKey::from_bytes(bytes))
}

pub fn read(paths: &Paths) -> Result<WrappedKey> {
    let bytes = std::fs::read(path(paths))?;
    serde_json::from_slice(&bytes)
        .map_err(|_| CoreError::LocalDataLocked("the startup password file is damaged".into()))
}

/// Replace the file atomically: a crash leaves the old or the new one whole.
fn write(paths: &Paths, wrapped: &WrappedKey) -> Result<()> {
    let target = path(paths);
    let temporary = paths.data_dir.join(format!("{FILE_NAME}.tmp"));
    let text =
        serde_json::to_vec_pretty(wrapped).map_err(|error| CoreError::Other(error.to_string()))?;
    let result = (|| -> Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(&text)?;
        file.sync_all()?;
        drop(file);
        restrict_to_owner(&temporary);
        std::fs::rename(&temporary, &target)?;
        super::key::sync_directory(&target);
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

#[cfg(windows)]
fn restrict_to_owner(file: &Path) {
    crate::win_acl::restrict_to_owner(file, false);
}

#[cfg(not(windows))]
fn restrict_to_owner(_file: &Path) {}

/// Check the startup password and give back the database key.
pub fn unlock(paths: &Paths, password: &str) -> Result<DataKey> {
    unwrap(&read(paths)?, password)
}

/// Start asking for a password: wrap `key`, then drop the keychain's copy. The
/// key is always in at least one place: the file is written first, and removed
/// again if the keychain will not let go of its copy.
pub fn set_password(
    paths: &Paths,
    store: &dyn CredentialStore,
    key: &DataKey,
    password: &str,
) -> Result<()> {
    validate_new_password(password)?;
    if is_set(paths) {
        return Err(CoreError::Other("a startup password is already set".into()));
    }
    write(paths, &wrap(key, password, MIN_ITERATIONS)?)?;
    if let Err(error) = store.delete(KEY_ACCOUNT_ID, Slot::LocalDataKey) {
        let _ = std::fs::remove_file(path(paths));
        return Err(error);
    }
    Ok(())
}

/// Re-wrap the key with a new password.
pub fn change_password(paths: &Paths, current: &str, new: &str) -> Result<()> {
    validate_new_password(new)?;
    let key = unlock(paths, current)?;
    write(paths, &wrap(&key, new, MIN_ITERATIONS)?)
}

/// Stop asking for a password: put the key back in the keychain, then remove
/// the file. If the keychain refuses, nothing changes.
pub fn remove_password(paths: &Paths, store: &dyn CredentialStore, current: &str) -> Result<()> {
    let key = unlock(paths, current)?;
    store.store(KEY_ACCOUNT_ID, Slot::LocalDataKey, &key.to_hex())?;
    std::fs::remove_file(path(paths))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::credentials::CredentialStoreHandle;
    use crate::db::key::{self, DataEncryption};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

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

    struct Held(Memory);
    impl CredentialStore for Held {
        fn store(&self, a: i64, s: Slot, v: &str) -> Result<()> {
            self.0.store(a, s, v)
        }
        fn load(&self, a: i64, s: Slot) -> Result<String> {
            self.0.load(a, s)
        }
        fn delete(&self, _: i64, _: Slot) -> Result<()> {
            Err(CoreError::CredentialStoreUnavailable("locked".into()))
        }
        fn delete_all(&self, a: i64) -> Result<()> {
            self.0.delete_all(a)
        }
    }

    fn in_keychain(memory: &Memory) -> Option<String> {
        memory.load(KEY_ACCOUNT_ID, Slot::LocalDataKey).ok()
    }

    #[test]
    fn wrap_round_trips_and_stores_its_parameters() {
        let key = DataKey::generate().unwrap();
        let wrapped = wrap(&key, "correct horse", MIN_ITERATIONS).unwrap();
        assert_eq!(wrapped.version, 1);
        assert_eq!(wrapped.kdf, "pbkdf2-hmac-sha256");
        assert!(wrapped.iterations >= 600_000);
        assert_eq!(STANDARD.decode(&wrapped.salt).unwrap().len(), 16);
        assert_eq!(STANDARD.decode(&wrapped.nonce).unwrap().len(), 12);
        assert_eq!(STANDARD.decode(&wrapped.ciphertext).unwrap().len(), 48);
        let back = unwrap(&wrapped, "correct horse").unwrap();
        assert_eq!(*back.to_hex(), *key.to_hex());
        let text = serde_json::to_string(&wrapped).unwrap();
        assert!(!text.contains(&*key.to_hex()));
        // Every wrap uses a fresh salt and nonce.
        let other = wrap(&key, "correct horse", MIN_ITERATIONS).unwrap();
        assert_ne!(other.salt, wrapped.salt);
        assert_ne!(other.ciphertext, wrapped.ciphertext);
    }

    #[test]
    fn wrong_password_and_tampering_fail_the_same_way() {
        let key = DataKey::generate().unwrap();
        let wrapped = wrap(&key, "correct horse", MIN_ITERATIONS).unwrap();
        assert!(matches!(
            unwrap(&wrapped, "Correct horse"),
            Err(CoreError::WrongStartupPassword)
        ));
        let mut flipped = wrapped.clone();
        let mut bytes = STANDARD.decode(&flipped.ciphertext).unwrap();
        bytes[3] ^= 1;
        flipped.ciphertext = STANDARD.encode(bytes);
        assert!(matches!(
            unwrap(&flipped, "correct horse"),
            Err(CoreError::WrongStartupPassword)
        ));
        let mut salted = wrapped.clone();
        salted.salt = STANDARD.encode([9u8; 16]);
        assert!(matches!(
            unwrap(&salted, "correct horse"),
            Err(CoreError::WrongStartupPassword)
        ));
        // The iteration count is authenticated too, so raising it is caught
        // by the tag, and lowering it below the floor is refused outright.
        let mut raised = wrapped.clone();
        raised.iterations += 1;
        assert!(matches!(
            unwrap(&raised, "correct horse"),
            Err(CoreError::WrongStartupPassword)
        ));
        let mut weak = wrapped.clone();
        weak.iterations = 1;
        assert!(matches!(
            unwrap(&weak, "correct horse"),
            Err(CoreError::LocalDataLocked(_))
        ));
        let mut short = wrapped;
        short.ciphertext = STANDARD.encode([0u8; 10]);
        assert!(matches!(
            unwrap(&short, "correct horse"),
            Err(CoreError::LocalDataLocked(_))
        ));
        assert!(
            !CoreError::WrongStartupPassword
                .to_string()
                .contains("horse")
        );
    }

    #[test]
    fn password_rules() {
        assert!(validate_new_password("1234567").is_err());
        assert!(validate_new_password("12345678").is_ok());
        // Characters, not bytes.
        assert!(validate_new_password("şifre12").is_err());
        assert!(validate_new_password("şifre123").is_ok());
    }

    #[test]
    fn set_moves_the_key_out_of_the_keychain_and_remove_puts_it_back() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::for_tests(dir.path());
        let memory = Memory::default();
        let key = DataKey::generate().unwrap();
        memory
            .store(KEY_ACCOUNT_ID, Slot::LocalDataKey, &key.to_hex())
            .unwrap();
        assert_eq!(startup_mode(&paths), StartupMode::Keychain);

        assert!(set_password(&paths, &memory, &key, "short").is_err());
        assert!(!is_set(&paths));
        assert!(in_keychain(&memory).is_some());

        set_password(&paths, &memory, &key, "long enough").unwrap();
        assert_eq!(startup_mode(&paths), StartupMode::Password);
        assert!(in_keychain(&memory).is_none());
        let on_disk = std::fs::read_to_string(path(&paths)).unwrap();
        assert!(!on_disk.contains(&*key.to_hex()));
        let value: serde_json::Value = serde_json::from_str(&on_disk).unwrap();
        assert!(value["iterations"].as_u64().unwrap() >= 600_000);
        assert!(!value["salt"].as_str().unwrap().is_empty());
        assert!(!paths.data_dir.join(format!("{FILE_NAME}.tmp")).exists());
        assert!(set_password(&paths, &memory, &key, "long enough").is_err());

        assert!(matches!(
            remove_password(&paths, &memory, "not it at all"),
            Err(CoreError::WrongStartupPassword)
        ));
        assert!(is_set(&paths) && in_keychain(&memory).is_none());

        remove_password(&paths, &memory, "long enough").unwrap();
        assert!(!is_set(&paths));
        assert_eq!(in_keychain(&memory).unwrap(), *key.to_hex());
    }

    #[test]
    fn a_keychain_that_keeps_its_copy_leaves_nothing_changed() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::for_tests(dir.path());
        let held = Held(Memory::default());
        let key = DataKey::generate().unwrap();
        assert!(set_password(&paths, &held, &key, "long enough").is_err());
        assert!(!is_set(&paths));
    }

    #[test]
    fn change_password_rewraps_the_same_key() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::for_tests(dir.path());
        let memory = Memory::default();
        let key = DataKey::generate().unwrap();
        set_password(&paths, &memory, &key, "first password").unwrap();
        let before = read(&paths).unwrap();

        assert!(matches!(
            change_password(&paths, "wrong one here", "second password"),
            Err(CoreError::WrongStartupPassword)
        ));
        assert!(change_password(&paths, "first password", "tiny").is_err());
        assert_eq!(read(&paths).unwrap(), before);

        change_password(&paths, "first password", "second password").unwrap();
        assert_ne!(read(&paths).unwrap().salt, before.salt);
        assert!(unlock(&paths, "first password").is_err());
        assert_eq!(
            *unlock(&paths, "second password").unwrap().to_hex(),
            *key.to_hex()
        );
        assert!(in_keychain(&memory).is_none());
    }

    #[test]
    fn a_damaged_file_is_reported_as_such() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::for_tests(dir.path());
        std::fs::write(path(&paths), b"{ not json").unwrap();
        assert!(matches!(
            unlock(&paths, "whatever it is"),
            Err(CoreError::LocalDataLocked(_))
        ));
    }

    #[test]
    fn startup_decisions() {
        assert_eq!(
            startup_block(&CoreError::StartupPasswordRequired),
            Some(StartupBlock::PasswordRequired)
        );
        assert_eq!(
            startup_block(&CoreError::LocalDataLocked("x".into())),
            Some(StartupBlock::KeychainLocked)
        );
        assert_eq!(startup_block(&CoreError::Other("x".into())), None);
        assert_eq!(startup_block(&CoreError::WrongStartupPassword), None);
        let encrypted = DataEncryption::Encrypted;
        let unavailable = DataEncryption::KeychainUnavailable("none".into());
        assert_eq!(
            key::protection(&encrypted, false),
            key::LocalDataProtection::Keychain
        );
        assert_eq!(
            key::protection(&encrypted, true),
            key::LocalDataProtection::Password
        );
        assert!(matches!(
            key::protection(&unavailable, false),
            key::LocalDataProtection::Unprotected(_)
        ));
    }

    #[tokio::test]
    async fn startup_with_a_password_needs_the_unlocked_key() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::for_tests(dir.path());
        let memory = Arc::new(Memory::default());
        let store: CredentialStoreHandle = memory.clone();
        let first = key::prepare_storage(&paths, store.clone()).await.unwrap();
        let key = first.key.unwrap();
        // Create the database with the key, then protect the key.
        crate::db::Db::open_with_key(&paths.db_file(), Some(key.clone()))
            .unwrap()
            .write(|_| Ok(()))
            .await
            .unwrap();
        set_password(&paths, &*memory, &key, "long enough").unwrap();

        assert!(matches!(
            key::prepare_storage(&paths, store.clone()).await,
            Err(CoreError::StartupPasswordRequired)
        ));
        // Nothing was written to the keychain while locked.
        assert!(in_keychain(&memory).is_none());

        let unlocked = Arc::new(unlock(&paths, "long enough").unwrap());
        let storage = key::prepare_storage_unlocked(&paths, store, Some(unlocked))
            .await
            .unwrap();
        assert_eq!(*storage.key.as_ref().unwrap().to_hex(), *key.to_hex());
        assert_eq!(storage.encryption, DataEncryption::PasswordProtected);
        assert!(in_keychain(&memory).is_none());
        crate::db::Db::open_with_key(&paths.db_file(), storage.key).unwrap();
    }
}
