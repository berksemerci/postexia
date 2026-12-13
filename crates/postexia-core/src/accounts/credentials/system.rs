//! Desktop credential backends: the operating system's keychain through
//! `keyring`, under a keyring service of each profile's own (see
//! [`profile`]), plus a plaintext file store that only test and debug builds
//! compile for isolated development containers.

use super::{CredentialStore, Slot};
use crate::error::{CoreError, Result};

mod profile;
#[cfg(secret_service)]
mod secret_service;

/// The keyring service every profile named its secrets under before each got
/// one of its own.
const SHARED_SERVICE: &str = "postexia";
#[cfg(any(test, debug_assertions))]
const MAX_INSECURE_CREDENTIAL_FILE_BYTES: u64 = 1024 * 1024;

/// The operating system's keychain, under the keyring service of one profile.
#[derive(Debug)]
pub struct SystemCredentialStore {
    service: profile::ProfileService,
    /// Set for a [`Paths::for_tests`](crate::config::Paths::for_tests)
    /// profile, whose secrets then live in [`TEST_SECRETS`] and never reach
    /// the operating system's keychain.
    test_profile: Option<std::path::PathBuf>,
}

/// The secrets of test profiles, by profile directory and `account:slot`.
static TEST_SECRETS: std::sync::Mutex<
    std::collections::BTreeMap<std::path::PathBuf, std::collections::BTreeMap<String, String>>,
> = std::sync::Mutex::new(std::collections::BTreeMap::new());

impl SystemCredentialStore {
    /// Run `f` on the in-memory secrets of this store's test profile, if it is
    /// one.
    fn in_memory<T>(
        &self,
        f: impl FnOnce(&mut std::collections::BTreeMap<String, String>) -> T,
    ) -> Option<T> {
        let profile = self.test_profile.as_ref()?;
        let mut all = TEST_SECRETS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Some(f(all.entry(profile.clone()).or_default()))
    }
}

impl SystemCredentialStore {
    /// The keychain entries of the profile at `paths`.
    pub fn for_profile(paths: &crate::config::Paths) -> Self {
        let test_profile = paths.is_test_profile().then(|| paths.data_dir.clone());
        Self {
            // A test profile never settles a keyring service, so nothing
            // below this point touches the keychain for it.
            service: profile::ProfileService::of(paths),
            test_profile,
        }
    }
}

/// Plaintext credential storage for isolated development containers. It is
/// compiled only for tests and debug builds and must never be used for a
/// distributable application.
#[cfg(any(test, debug_assertions))]
#[derive(Debug, Clone)]
pub struct DevelopmentFileCredentialStore {
    path: std::path::PathBuf,
}

#[cfg(any(test, debug_assertions))]
impl DevelopmentFileCredentialStore {
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl From<keyring::Error> for CoreError {
    fn from(error: keyring::Error) -> Self {
        let (cause, fallback) = match &error {
            keyring::Error::PlatformFailure(cause) => (
                cause,
                "the system keyring could not be reached; start or unlock it and try again",
            ),
            keyring::Error::NoStorageAccess(cause) => (
                cause,
                "the system keyring is locked or denied access; unlock it and try again",
            ),
            _ => return CoreError::Keyring(error.to_string()),
        };
        tracing::warn!(%error, "platform credential service is unavailable");
        #[cfg(secret_service)]
        if let Some(reason) = secret_service::unavailable_reason(cause.as_ref()) {
            return CoreError::CredentialStoreUnavailable(reason);
        }
        CoreError::CredentialStoreUnavailable(format!("{fallback} ({cause})"))
    }
}

/// Tests must never reach the operating system's keychain: they would leave
/// entries of throwaway profiles in the developer's own credential store.
/// Test profiles keep their secrets in memory; a test that still gets here
/// fails instead. `POSTEXIA_ALLOW_SYSTEM_KEYRING_IN_TESTS` opts in on purpose.
#[cfg(any(test, debug_assertions))]
fn refuse_keychain_in_tests() {
    // Cargo puts the binaries of tests in a `deps` directory.
    let test_binary = cfg!(test)
        || std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent()?.file_name().map(|name| name == "deps"))
            .unwrap_or(false);
    if test_binary && std::env::var_os("POSTEXIA_ALLOW_SYSTEM_KEYRING_IN_TESTS").is_none() {
        panic!(
            "a test reached the system keychain; use Paths::for_tests or a test credential store"
        );
    }
}

#[cfg(not(any(test, debug_assertions)))]
fn refuse_keychain_in_tests() {}

fn entry(service: &str, account_id: i64, slot: &Slot) -> Result<keyring::Entry> {
    refuse_keychain_in_tests();
    let user = format!("{account_id}:{}", slot.key());
    keyring::Entry::new(service, &user).map_err(Into::into)
}

/// Store `secret` in `entry`. A Secret Service session without a default
/// collection gets one first, as libsecret does.
fn set_password(entry: &keyring::Entry, secret: &str) -> Result<()> {
    let result = entry.set_password(secret);
    #[cfg(secret_service)]
    if result
        .as_ref()
        .is_err_and(secret_service::missing_default_collection)
    {
        secret_service::create_default_collection()?;
        return entry.set_password(secret).map_err(Into::into);
    }
    result.map_err(Into::into)
}

/// Whether `error` means nothing is stored. When no item matches, keyring also
/// searches the default collection for entries an older keyring wrote, and that
/// fails in a session without one; libsecret reports a missing item there. Like
/// libsecret, this trusts the provider's search, so a provider that hides its
/// items while it has no default collection reads as empty.
fn is_absent(error: &keyring::Error) -> bool {
    #[cfg(secret_service)]
    if secret_service::missing_default_collection(error) {
        return true;
    }
    matches!(error, keyring::Error::NoEntry)
}

// Windows Credential Manager caps a credential blob at 2560 bytes
// (CRED_MAX_CREDENTIAL_BLOB_SIZE) and the native store encodes secrets as
// UTF-16, so ~1280 code units. Microsoft AAD refresh tokens routinely exceed
// that, and the store then fails with a "secure storage error" that leaves the
// account uncredentialed. Split oversized secrets across sibling entries on
// Windows; other platforms have no such limit and store secrets whole.
#[cfg(target_os = "windows")]
const MAX_SECRET_UTF16: usize = 1024;
#[cfg(not(target_os = "windows"))]
const MAX_SECRET_UTF16: usize = usize::MAX;

// A NUL-prefixed header no real token or password starts with. When present in
// the primary entry it means the value is split across `<slot>:c0..cN` entries.
const CHUNK_MARKER: &str = "\u{0}postexia-chunks:";
const GENERATION_CHUNK_MARKER: &str = "\u{0}postexia-chunks:v2:";

// Chunk sanity cap; MAX_SECRET_UTF16 * this is far beyond any real secret.
const MAX_CHUNKS: usize = 512;

fn chunk_entry(
    service: &str,
    account_id: i64,
    slot: &Slot,
    index: usize,
) -> Result<keyring::Entry> {
    refuse_keychain_in_tests();
    let user = format!("{account_id}:{}:c{index}", slot.key());
    keyring::Entry::new(service, &user).map_err(Into::into)
}

#[cfg(target_os = "windows")]
fn generation_chunk_entry(
    service: &str,
    account_id: i64,
    slot: &Slot,
    generation: u8,
    index: usize,
) -> Result<keyring::Entry> {
    refuse_keychain_in_tests();
    let user = format!("{account_id}:{}:g{generation}:c{index}", slot.key());
    keyring::Entry::new(service, &user).map_err(Into::into)
}

fn parse_generation_chunk_header(head: &str) -> Result<Option<(u8, usize)>> {
    let Some(header) = head.strip_prefix(GENERATION_CHUNK_MARKER) else {
        return Ok(None);
    };
    let (generation, count) = header
        .split_once(':')
        .ok_or_else(|| CoreError::Other("corrupt keyring chunk header".into()))?;
    let generation: u8 = generation
        .parse()
        .map_err(|_| CoreError::Other("corrupt keyring chunk header".into()))?;
    let count: usize = count
        .parse()
        .map_err(|_| CoreError::Other("corrupt keyring chunk header".into()))?;
    if generation > 1 || count == 0 || count > MAX_CHUNKS {
        return Err(CoreError::Other("corrupt keyring chunk header".into()));
    }
    Ok(Some((generation, count)))
}

/// Split on char boundaries so no chunk exceeds `max_units` UTF-16 code units
/// (what the Windows blob limit counts). Returns a single chunk when it fits.
fn split_utf16_chunks(secret: &str, max_units: usize) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut cur = String::new();
    let mut units = 0usize;
    for ch in secret.chars() {
        let w = ch.len_utf16();
        if units.saturating_add(w) > max_units && !cur.is_empty() {
            chunks.push(std::mem::take(&mut cur));
            units = 0;
        }
        cur.push(ch);
        units += w;
    }
    chunks.push(cur);
    chunks
}

/// Delete `<slot>:c{index}` entries starting at `start`. Chunks are written
/// contiguously, so stop at the first missing index and surface storage errors.
fn delete_chunks_from(service: &str, account_id: i64, slot: &Slot, start: usize) -> Result<()> {
    for index in start..start + MAX_CHUNKS {
        match chunk_entry(service, account_id, slot, index)?.delete_credential() {
            Ok(()) => {}
            Err(error) if is_absent(&error) => break,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn delete_generation_chunks_from(
    service: &str,
    account_id: i64,
    slot: &Slot,
    generation: u8,
    start: usize,
) -> Result<()> {
    for index in start..start + MAX_CHUNKS {
        match generation_chunk_entry(service, account_id, slot, generation, index)?
            .delete_credential()
        {
            Ok(()) => {}
            Err(keyring::Error::NoEntry) => break,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// Explicit test/debug fallback for machines without a Secret Service:
/// POSTEXIA_CREDENTIALS_INSECURE_FILE=<path> stores secrets as plaintext
/// JSON.
/// Release builds ignore this variable.
#[cfg(any(test, debug_assertions))]
fn insecure_file() -> Option<std::path::PathBuf> {
    std::env::var("POSTEXIA_CREDENTIALS_INSECURE_FILE")
        .ok()
        .filter(|p| !p.is_empty())
        .map(std::path::PathBuf::from)
}

#[cfg(any(test, debug_assertions))]
static INSECURE_FILE_LOCK: once_cell::sync::Lazy<std::sync::Mutex<()>> =
    once_cell::sync::Lazy::new(|| std::sync::Mutex::new(()));

#[cfg(any(test, debug_assertions))]
fn file_map(path: &std::path::Path) -> Result<std::collections::HashMap<String, String>> {
    use std::io::Read;

    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Default::default()),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_INSECURE_CREDENTIAL_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_INSECURE_CREDENTIAL_FILE_BYTES {
        return Err(CoreError::Other(
            "insecure credential file exceeds its 1 MiB safety limit".into(),
        ));
    }
    serde_json::from_slice(&bytes)
        .map_err(|error| CoreError::Other(format!("invalid insecure credential file: {error}")))
}

#[cfg(any(test, debug_assertions))]
fn file_save(
    path: &std::path::Path,
    map: &std::collections::HashMap<String, String>,
) -> Result<()> {
    use std::io::Write;

    let bytes = serde_json::to_vec(map)?;
    if bytes.len() as u64 > MAX_INSECURE_CREDENTIAL_FILE_BYTES {
        return Err(CoreError::Other(
            "insecure credential file exceeds its 1 MiB safety limit".into(),
        ));
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(&bytes)?;
    temporary.as_file_mut().sync_all()?;
    temporary
        .persist(path)
        .map_err(|error| CoreError::Io(error.error))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(any(test, debug_assertions))]
fn slot_key(account_id: i64, slot: &Slot) -> String {
    format!("{account_id}:{}", slot.key())
}

#[cfg(any(test, debug_assertions))]
impl CredentialStore for DevelopmentFileCredentialStore {
    fn store(&self, account_id: i64, slot: Slot, secret: &str) -> Result<()> {
        let _guard = INSECURE_FILE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut map = file_map(&self.path)?;
        map.insert(slot_key(account_id, &slot), secret.to_string());
        file_save(&self.path, &map)
    }

    fn load(&self, account_id: i64, slot: Slot) -> Result<String> {
        let _guard = INSECURE_FILE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        file_map(&self.path)?
            .remove(&slot_key(account_id, &slot))
            .ok_or_else(|| CoreError::Auth("no stored credential".into()))
    }

    fn delete(&self, account_id: i64, slot: Slot) -> Result<()> {
        let _guard = INSECURE_FILE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut map = file_map(&self.path)?;
        map.remove(&slot_key(account_id, &slot));
        file_save(&self.path, &map)
    }

    fn delete_all(&self, account_id: i64) -> Result<()> {
        let _guard = INSECURE_FILE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut map = file_map(&self.path)?;
        map.retain(|key, _| !key.starts_with(&format!("{account_id}:")));
        file_save(&self.path, &map)
    }
}

/// Keyring calls are blocking (D-Bus on Linux); call from spawn_blocking in async paths.
fn system_store(service: &str, account_id: i64, slot: Slot, secret: &str) -> Result<()> {
    let chunks = split_utf16_chunks(secret, MAX_SECRET_UTF16);
    if chunks.len() > MAX_CHUNKS {
        return Err(CoreError::Keyring(
            "credential exceeds the platform storage limit".into(),
        ));
    }
    if chunks.len() <= 1 {
        // Replacing the primary entry commits the new value before stale
        // Windows chunks are cleaned up.
        let result = set_password(&entry(service, account_id, &slot)?, secret);
        #[cfg(target_os = "windows")]
        if result.is_ok() {
            for cleanup in [
                delete_chunks_from(service, account_id, &slot, 0),
                delete_generation_chunks_from(service, account_id, &slot, 0, 0),
                delete_generation_chunks_from(service, account_id, &slot, 1, 0),
            ] {
                if let Err(error) = cleanup {
                    tracing::warn!(slot = %slot.key(), %error, "could not remove stale credential chunks");
                }
            }
        }
        return result;
    }

    #[cfg(target_os = "windows")]
    {
        // Alternate between two chunk generations. The primary header is
        // the commit point, so a crash while writing the inactive
        // generation leaves the previously committed value intact.
        let current_generation = match entry(service, account_id, &slot)?.get_password() {
            Ok(head) => parse_generation_chunk_header(&head)
                .ok()
                .flatten()
                .map(|(generation, _)| generation),
            Err(keyring::Error::NoEntry) => None,
            Err(error) => return Err(error.into()),
        };
        let target_generation = current_generation.map_or(0, |generation| generation ^ 1);
        for (index, part) in chunks.iter().enumerate() {
            generation_chunk_entry(service, account_id, &slot, target_generation, index)?
                .set_password(part)
                .map_err(CoreError::from)?;
        }
        delete_generation_chunks_from(service, account_id, &slot, target_generation, chunks.len())?;
        entry(service, account_id, &slot)?
            .set_password(&format!(
                "{GENERATION_CHUNK_MARKER}{target_generation}:{}",
                chunks.len()
            ))
            .map_err(CoreError::from)?;

        for cleanup in [
            delete_chunks_from(service, account_id, &slot, 0),
            delete_generation_chunks_from(service, account_id, &slot, target_generation ^ 1, 0),
        ] {
            if let Err(error) = cleanup {
                tracing::warn!(slot = %slot.key(), %error, "could not remove stale credential chunks");
            }
        }
        // Other platforms compile a fallback after this block.
        #[allow(clippy::needless_return)]
        return Ok(());
    }

    #[cfg(not(target_os = "windows"))]
    {
        // MAX_SECRET_UTF16 is unlimited on this platform, so this is only
        // a defensive fallback for an impossible oversized branch.
        for (index, part) in chunks.iter().enumerate() {
            set_password(&chunk_entry(service, account_id, &slot, index)?, part)?;
        }
        delete_chunks_from(service, account_id, &slot, chunks.len())?;
        set_password(
            &entry(service, account_id, &slot)?,
            &format!("{CHUNK_MARKER}{}", chunks.len()),
        )
    }
}

fn system_load(service: &str, account_id: i64, slot: Slot) -> Result<String> {
    load_current_secret(service, account_id, &slot)?
        .ok_or_else(|| CoreError::Auth("no stored credential".into()))
}

fn load_current_secret(service: &str, account_id: i64, slot: &Slot) -> Result<Option<String>> {
    let head = match entry(service, account_id, slot)?.get_password() {
        Ok(secret) => secret,
        Err(error) if is_absent(&error) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if let Some((generation, count)) = parse_generation_chunk_header(&head)? {
        #[cfg(target_os = "windows")]
        {
            let mut out = String::new();
            for index in 0..count {
                match generation_chunk_entry(service, account_id, slot, generation, index)?
                    .get_password()
                {
                    Ok(secret) => out.push_str(&secret),
                    Err(keyring::Error::NoEntry) => {
                        return Err(CoreError::Auth("no stored credential".into()));
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            return Ok(Some(out));
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (generation, count);
            return Err(CoreError::Other(
                "Windows keyring chunks cannot be read on this platform".into(),
            ));
        }
    }
    let count = head.strip_prefix(CHUNK_MARKER);
    let Some(count) = count else {
        return Ok(Some(head));
    };
    let count: usize = count
        .parse()
        .map_err(|_| CoreError::Other("corrupt keyring chunk header".into()))?;
    if count == 0 || count > MAX_CHUNKS {
        return Err(CoreError::Other("corrupt keyring chunk header".into()));
    }
    let mut out = String::new();
    for index in 0..count {
        let chunk = chunk_entry(service, account_id, slot, index)?;
        match chunk.get_password() {
            Ok(s) => out.push_str(&s),
            Err(e) if is_absent(&e) => {
                return Err(CoreError::Auth("no stored credential".into()));
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(Some(out))
}

fn system_delete_all(service: &str, account_id: i64) -> Result<()> {
    // The keyring cannot list entries: connection passwords are deleted with
    // their connections.
    for slot in [
        Slot::Password,
        Slot::RefreshToken,
        Slot::AccessToken,
        Slot::OAuthClientId,
        Slot::OAuthClientSecret,
        Slot::OAuthBundle,
        Slot::AiApiKey,
        Slot::AccountCaldavPassword,
        Slot::CarddavPassword,
        Slot::ProxyPassword,
        Slot::SmtpPassword,
    ] {
        system_delete(service, account_id, slot)?;
    }
    Ok(())
}

fn system_delete(service: &str, account_id: i64, slot: Slot) -> Result<()> {
    match entry(service, account_id, &slot)?.delete_credential() {
        Ok(()) => {}
        Err(error) if is_absent(&error) => {}
        Err(error) => return Err(error.into()),
    }
    #[cfg(target_os = "windows")]
    {
        delete_chunks_from(service, account_id, &slot, 0)?;
        delete_generation_chunks_from(service, account_id, &slot, 0, 0)?;
        delete_generation_chunks_from(service, account_id, &slot, 1, 0)?;
    }
    Ok(())
}

/// The plaintext file [`insecure_file`] names, which takes the keyring's place.
#[cfg(any(test, debug_assertions))]
fn development_file() -> Option<DevelopmentFileCredentialStore> {
    insecure_file().map(DevelopmentFileCredentialStore::new)
}

impl CredentialStore for SystemCredentialStore {
    fn store(&self, account_id: i64, slot: Slot, secret: &str) -> Result<()> {
        if let Some(done) = self.in_memory(|map| {
            map.insert(format!("{account_id}:{}", slot.key()), secret.to_owned());
        }) {
            return Ok(done);
        }
        #[cfg(any(test, debug_assertions))]
        if let Some(file) = development_file() {
            return file.store(account_id, slot, secret);
        }
        system_store(&self.service.get()?, account_id, slot, secret)
    }

    fn load(&self, account_id: i64, slot: Slot) -> Result<String> {
        if let Some(found) =
            self.in_memory(|map| map.get(&format!("{account_id}:{}", slot.key())).cloned())
        {
            return found.ok_or_else(|| CoreError::Auth("no stored credential".into()));
        }
        #[cfg(any(test, debug_assertions))]
        if let Some(file) = development_file() {
            return file.load(account_id, slot);
        }
        system_load(&self.service.get()?, account_id, slot)
    }

    fn delete(&self, account_id: i64, slot: Slot) -> Result<()> {
        if let Some(done) = self.in_memory(|map| {
            map.remove(&format!("{account_id}:{}", slot.key()));
        }) {
            return Ok(done);
        }
        #[cfg(any(test, debug_assertions))]
        if let Some(file) = development_file() {
            return file.delete(account_id, slot);
        }
        system_delete(&self.service.get()?, account_id, slot)
    }

    fn delete_all(&self, account_id: i64) -> Result<()> {
        if let Some(done) = self.in_memory(|map| {
            let prefix = format!("{account_id}:");
            map.retain(|key, _| !key.starts_with(&prefix));
        }) {
            return Ok(done);
        }
        #[cfg(any(test, debug_assertions))]
        if let Some(file) = development_file() {
            return file.delete_all(account_id);
        }
        system_delete_all(&self.service.get()?, account_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_test_profile_keeps_its_secrets_in_memory_and_apart() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let store =
            SystemCredentialStore::for_profile(&crate::config::Paths::for_tests(first.path()));
        let other =
            SystemCredentialStore::for_profile(&crate::config::Paths::for_tests(second.path()));
        store.store(7, Slot::Password, "secret").unwrap();
        assert_eq!(store.load(7, Slot::Password).unwrap(), "secret");
        // A second store of the same profile sees it, another profile does not.
        let again =
            SystemCredentialStore::for_profile(&crate::config::Paths::for_tests(first.path()));
        assert_eq!(again.load(7, Slot::Password).unwrap(), "secret");
        assert!(matches!(
            other.load(7, Slot::Password),
            Err(CoreError::Auth(message)) if message == "no stored credential"
        ));
        store.delete_all(7).unwrap();
        assert!(again.load(7, Slot::Password).is_err());
    }

    #[test]
    #[should_panic(expected = "reached the system keychain")]
    fn a_test_cannot_reach_the_system_keychain() {
        // Not a test profile, so this would go to the real keyring.
        let directory = tempfile::tempdir().unwrap();
        let paths =
            crate::config::Paths::new(directory.path().into(), directory.path().join("cache"));
        let _ = SystemCredentialStore::for_profile(&paths).load(1, Slot::Password);
    }

    #[test]
    fn unusable_platform_storage_keeps_the_platform_error() {
        let failure = keyring::Error::PlatformFailure(Box::new(std::io::Error::other("offline")));
        assert_eq!(
            CoreError::from(failure).to_string(),
            "secure credential storage is unavailable: the system keyring could not be reached; \
             start or unlock it and try again (offline)"
        );
        let denied = keyring::Error::NoStorageAccess(Box::new(std::io::Error::other("denied")));
        assert_eq!(
            CoreError::from(denied).to_string(),
            "secure credential storage is unavailable: the system keyring is locked or denied \
             access; unlock it and try again (denied)"
        );
        assert!(matches!(
            CoreError::from(keyring::Error::NoEntry),
            CoreError::Keyring(_)
        ));
    }

    #[cfg(secret_service)]
    #[test]
    fn secret_service_failures_say_what_to_fix() {
        use dbus_secret_service::Error;
        let reason = |error: keyring::Error| match CoreError::from(error) {
            CoreError::CredentialStoreUnavailable(reason) => reason,
            other => panic!("unexpected error: {other:?}"),
        };
        let bus = |name: &str, message: &str| {
            keyring::Error::PlatformFailure(Box::new(Error::Dbus(dbus::Error::new_custom(
                name, message,
            ))))
        };
        let access = |error: Error| keyring::Error::NoStorageAccess(Box::new(error));

        assert_eq!(
            reason(bus(
                "org.freedesktop.DBus.Error.ServiceUnknown",
                "The name org.freedesktop.secrets was not provided by any .service files"
            )),
            "no keyring service is running; install or start one that provides the Secret \
             Service, such as GNOME Keyring, KWallet or KeePassXC, and try again \
             (org.freedesktop.DBus.Error.ServiceUnknown: The name org.freedesktop.secrets was \
             not provided by any .service files)"
        );
        assert_eq!(
            reason(bus(
                "org.freedesktop.DBus.Error.Spawn.ChildExited",
                "Process org.freedesktop.secrets exited with status 1"
            )),
            "the keyring service failed to start (org.freedesktop.DBus.Error.Spawn.ChildExited: \
             Process org.freedesktop.secrets exited with status 1)"
        );
        assert_eq!(
            reason(bus(
                "org.freedesktop.DBus.Error.NameHasNoOwner",
                "Could not activate remote peer 'org.freedesktop.secrets': unit failed"
            )),
            "the keyring service failed to start (org.freedesktop.DBus.Error.NameHasNoOwner: \
             Could not activate remote peer 'org.freedesktop.secrets': unit failed)"
        );
        assert_eq!(
            reason(bus(
                "org.freedesktop.Secret.Error.IsLocked",
                "Cannot create an item in a locked collection"
            )),
            "the keyring is locked; unlock it and try again \
             (org.freedesktop.Secret.Error.IsLocked: Cannot create an item in a locked collection)"
        );
        assert_eq!(
            reason(bus(
                "org.freedesktop.DBus.Error.NoReply",
                "Did not receive a reply"
            )),
            "the keyring service failed (org.freedesktop.DBus.Error.NoReply: Did not receive a \
             reply)"
        );
        assert_eq!(
            reason(access(Error::Prompt)),
            "the keyring prompt was dismissed or could not be shown; try again and unlock or \
             create the keyring when asked"
        );
        assert_eq!(
            reason(access(Error::NoResult)),
            "the keyring service has no default keyring; choose one as the default in your \
             keyring manager and try again"
        );
        assert_eq!(
            reason(access(Error::Locked)),
            "the keyring is locked; unlock it and try again"
        );
    }

    #[cfg(secret_service)]
    #[test]
    fn a_session_without_a_default_collection_stores_nothing() {
        use dbus_secret_service::Error;
        assert!(is_absent(&keyring::Error::NoEntry));
        assert!(is_absent(&keyring::Error::NoStorageAccess(Box::new(
            Error::NoResult
        ))));
        assert!(!is_absent(&keyring::Error::NoStorageAccess(Box::new(
            Error::Prompt
        ))));
        assert!(!is_absent(&keyring::Error::PlatformFailure(Box::new(
            Error::NoResult
        ))));
    }

    #[test]
    fn short_secret_is_one_chunk() {
        assert_eq!(split_utf16_chunks("abc", 1024), vec!["abc"]);
        assert_eq!(split_utf16_chunks("", 1024), vec![""]);
    }

    #[test]
    fn oversized_secret_splits_and_rejoins() {
        let secret: String = "a".repeat(2500);
        let chunks = split_utf16_chunks(&secret, 1024);
        assert!(chunks.len() > 1);
        assert!(chunks.iter().all(|c| c.encode_utf16().count() <= 1024));
        assert_eq!(chunks.concat(), secret);
    }

    #[test]
    fn split_never_breaks_a_surrogate_pair() {
        // '😀' is two UTF-16 code units; a boundary must not land mid-char.
        let secret: String = "😀".repeat(600); // 1200 UTF-16 units
        let chunks = split_utf16_chunks(&secret, 1023); // odd cap, forces a squeeze
        assert!(chunks.iter().all(|c| c.encode_utf16().count() <= 1023));
        assert_eq!(chunks.concat(), secret);
    }

    #[test]
    fn generation_chunk_headers_are_strictly_bounded() {
        assert_eq!(parse_generation_chunk_header("ordinary").unwrap(), None);
        assert_eq!(
            parse_generation_chunk_header(&format!("{GENERATION_CHUNK_MARKER}1:3")).unwrap(),
            Some((1, 3))
        );
        for header in [
            format!("{GENERATION_CHUNK_MARKER}2:3"),
            format!("{GENERATION_CHUNK_MARKER}0:0"),
            format!("{GENERATION_CHUNK_MARKER}0:{}", MAX_CHUNKS + 1),
            format!("{GENERATION_CHUNK_MARKER}broken"),
        ] {
            assert!(parse_generation_chunk_header(&header).is_err());
        }
    }

    #[test]
    fn insecure_file_is_bounded_strict_and_atomically_replaceable() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("credentials.json");
        std::fs::write(&path, b"not json").unwrap();
        assert!(file_map(&path).is_err());

        let first = std::collections::HashMap::from([("1:password".into(), "first".into())]);
        file_save(&path, &first).unwrap();
        assert_eq!(file_map(&path).unwrap(), first);

        let second = std::collections::HashMap::from([("2:password".into(), "second".into())]);
        file_save(&path, &second).unwrap();
        assert_eq!(file_map(&path).unwrap(), second);
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn development_file_store_round_trips_and_deletes_one_account() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("credentials.json");
        let store = DevelopmentFileCredentialStore::new(&path);
        store.store(7, Slot::RefreshToken, "refresh-token").unwrap();
        store.store(8, Slot::Password, "other-account").unwrap();
        assert_eq!(store.load(7, Slot::RefreshToken).unwrap(), "refresh-token");

        store.delete_all(7).unwrap();
        assert!(store.load(7, Slot::RefreshToken).is_err());
        assert_eq!(store.load(8, Slot::Password).unwrap(), "other-account");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}
