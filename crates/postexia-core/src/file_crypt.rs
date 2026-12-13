//! Encryption at rest for the user-data files that live outside the
//! databases: downloaded and imported messages, attachments, transfer and
//! draft staging, offline file copies and the warm-start cache.
//!
//! # Format
//!
//! ```text
//! "PXENC\x01" | 12-byte random base nonce | chunk*
//! chunk = AES-256-GCM(plaintext of up to 64 KiB) | 16-byte tag
//! ```
//!
//! Every chunk but the last holds exactly 64 KiB of plaintext; the last holds
//! 0 to 64 KiB (only an empty file has an empty chunk). The nonce of chunk `n`
//! is the base nonce XOR `n` (big endian, in its last 8 bytes) and the
//! associated data is `n` and a flag marking the final chunk, so a truncated
//! file, dropped, repeated or reordered chunks and a flipped byte all fail
//! authentication. The AES key is derived from the database key with
//! HKDF-SHA256 so that key is never used directly.
//!
//! # Where it applies
//!
//! Which paths are protected is decided by a registry of the profile's
//! directories ([`register`]), filled in when the core starts and the key is
//! known. The shared file helpers consult it, so every read and write of such
//! a file goes through here without each caller carrying the key:
//!
//! * A path outside the registry (a user's own files, exports, models) is read
//!   and written as it is.
//! * A protected file without the header is a plaintext file of an earlier
//!   version (or written while the keychain was unavailable): it is read as
//!   it is and rewritten encrypted by [`convert_plaintext`].
//! * Without a key nothing is encrypted, and a file that is encrypted cannot
//!   be read.
//!
//! This protects the files against anything that can reach the disk but not
//! the keychain. An attacker who can write to the directory can still replace
//! a whole file with a plaintext one; that is the cost of reading older files.

use crate::config::Paths;
use crate::db::key::DataKey;
use ring::{aead, hkdf};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

/// First bytes of every encrypted file.
pub const MAGIC: &[u8; 6] = b"PXENC\x01";
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = MAGIC.len() + NONCE_LEN;
/// Plaintext bytes of every chunk but the last.
pub const CHUNK_LEN: usize = 64 * 1024;
const TAG_LEN: usize = 16;
const SEALED_CHUNK_LEN: usize = CHUNK_LEN + TAG_LEN;
const HKDF_INFO: &[u8] = b"postexia file encryption v1";
/// Files modified more recently than this are left to the writer that may
/// still be at work on them when plaintext files are converted.
const CONVERSION_SETTLE: std::time::Duration = std::time::Duration::from_secs(60);

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

fn locked() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "the file is encrypted and its key is not available",
    )
}

/// The AES-256-GCM key of the files, derived from the database key.
#[derive(Clone)]
pub struct FileKey(Arc<aead::LessSafeKey>);

impl FileKey {
    pub fn derive(key: &DataKey) -> Self {
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]);
        let prk = salt.extract(key.expose());
        let okm = prk
            .expand(&[HKDF_INFO], &aead::AES_256_GCM)
            .expect("HKDF-SHA256 output of 32 bytes is within its limit");
        Self(Arc::new(aead::LessSafeKey::new(aead::UnboundKey::from(
            okm,
        ))))
    }

    fn nonce(base: &[u8; NONCE_LEN], index: u64) -> aead::Nonce {
        let mut nonce = *base;
        for (byte, counter) in nonce[NONCE_LEN - 8..].iter_mut().zip(index.to_be_bytes()) {
            *byte ^= counter;
        }
        aead::Nonce::assume_unique_for_key(nonce)
    }

    fn aad(index: u64, last: bool) -> aead::Aad<[u8; 9]> {
        let mut aad = [0u8; 9];
        aad[..8].copy_from_slice(&index.to_be_bytes());
        aad[8] = u8::from(last);
        aead::Aad::from(aad)
    }
}

impl std::fmt::Debug for FileKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FileKey(<redacted>)")
    }
}

/// Writes an encrypted file. Call [`EncryptingWriter::finish`]: the last
/// chunk is only sealed there, and a writer dropped without it leaves a file
/// that does not open.
pub struct EncryptingWriter<W: Write> {
    inner: W,
    key: FileKey,
    base: [u8; NONCE_LEN],
    index: u64,
    pending: Vec<u8>,
}

impl<W: Write> EncryptingWriter<W> {
    pub fn new(mut inner: W, key: FileKey) -> io::Result<Self> {
        let mut base = [0u8; NONCE_LEN];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut base)
            .map_err(|_| io::Error::other("the system random number generator failed"))?;
        inner.write_all(MAGIC)?;
        inner.write_all(&base)?;
        Ok(Self {
            inner,
            key,
            base,
            index: 0,
            pending: Vec::with_capacity(SEALED_CHUNK_LEN),
        })
    }

    fn seal_pending(&mut self, last: bool) -> io::Result<()> {
        let mut chunk = std::mem::replace(&mut self.pending, Vec::with_capacity(SEALED_CHUNK_LEN));
        self.key
            .0
            .seal_in_place_append_tag(
                FileKey::nonce(&self.base, self.index),
                FileKey::aad(self.index, last),
                &mut chunk,
            )
            .map_err(|_| io::Error::other("sealing a chunk failed"))?;
        self.index += 1;
        self.inner.write_all(&chunk)
    }

    /// Seal the last chunk and return the underlying writer, flushed.
    pub fn finish(mut self) -> io::Result<W> {
        self.seal_pending(true)?;
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for EncryptingWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        // A full chunk is held back until more data proves it is not the
        // last one.
        if self.pending.len() == CHUNK_LEN {
            self.seal_pending(false)?;
        }
        let take = data.len().min(CHUNK_LEN - self.pending.len());
        self.pending.extend_from_slice(&data[..take]);
        Ok(take)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Reads an encrypted file chunk by chunk: memory use does not grow with the
/// size of the file, and nothing is returned before its chunk authenticated.
pub struct DecryptingReader<R: Read> {
    inner: R,
    key: FileKey,
    base: [u8; NONCE_LEN],
    index: u64,
    /// The opened chunk, of which `plain[position..plain_len]` is unread.
    plain: Vec<u8>,
    plain_len: usize,
    position: usize,
    /// One byte read ahead to tell whether the chunk read is the last.
    ahead: Option<u8>,
    done: bool,
}

impl<R: Read> DecryptingReader<R> {
    pub fn new(mut inner: R, key: FileKey) -> io::Result<Self> {
        let mut header = [0u8; HEADER_LEN];
        read_up_to(&mut inner, &mut header).and_then(|count| {
            if count == HEADER_LEN && &header[..MAGIC.len()] == MAGIC {
                Ok(())
            } else {
                Err(invalid("not an encrypted file"))
            }
        })?;
        let mut base = [0u8; NONCE_LEN];
        base.copy_from_slice(&header[MAGIC.len()..]);
        Ok(Self {
            inner,
            key,
            base,
            index: 0,
            plain: Vec::new(),
            plain_len: 0,
            position: 0,
            ahead: None,
            done: false,
        })
    }

    fn next_chunk(&mut self) -> io::Result<()> {
        self.plain.clear();
        self.plain.resize(SEALED_CHUNK_LEN, 0);
        let mut filled = 0;
        if let Some(byte) = self.ahead.take() {
            self.plain[0] = byte;
            filled = 1;
        }
        filled += read_up_to(&mut self.inner, &mut self.plain[filled..])?;
        let last = if filled == SEALED_CHUNK_LEN {
            let mut next = [0u8; 1];
            if read_up_to(&mut self.inner, &mut next)? == 0 {
                true
            } else {
                self.ahead = Some(next[0]);
                false
            }
        } else {
            true
        };
        if filled < TAG_LEN {
            return Err(invalid("the encrypted file is truncated"));
        }
        let opened = self
            .key
            .0
            .open_in_place(
                FileKey::nonce(&self.base, self.index),
                FileKey::aad(self.index, last),
                &mut self.plain[..filled],
            )
            .map_err(|_| invalid("the encrypted file failed authentication"))?
            .len();
        self.plain_len = opened;
        self.position = 0;
        self.index += 1;
        self.done = last;
        Ok(())
    }
}

impl<R: Read> Read for DecryptingReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.position == self.plain_len {
            if self.done {
                return Ok(0);
            }
            self.next_chunk()?;
        }
        let count = out.len().min(self.plain_len - self.position);
        out[..count].copy_from_slice(&self.plain[self.position..self.position + count]);
        self.position += count;
        Ok(count)
    }
}

/// Fill `buffer` as far as the source goes; returns how many bytes were read.
fn read_up_to(source: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match source.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

/// An encrypted copy of `plain`.
pub fn seal(key: &FileKey, plain: &[u8]) -> io::Result<Vec<u8>> {
    let chunks = plain.len() / CHUNK_LEN + 1;
    let mut writer = EncryptingWriter::new(
        Vec::with_capacity(HEADER_LEN + plain.len() + chunks * TAG_LEN),
        key.clone(),
    )?;
    writer.write_all(plain)?;
    writer.finish()
}

/// The contents of an encrypted file held in memory.
pub fn open(key: &FileKey, sealed: &[u8]) -> io::Result<Vec<u8>> {
    let mut plain = Vec::with_capacity(sealed.len());
    DecryptingReader::new(sealed, key.clone())?.read_to_end(&mut plain)?;
    Ok(plain)
}

/// Whether `bytes` start like an encrypted file.
pub fn has_header(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

/// The size of the plaintext inside an encrypted file of `file_len` bytes.
fn plain_len_of(file_len: u64) -> Option<u64> {
    let body = file_len.checked_sub(HEADER_LEN as u64)?;
    let chunks = body.div_ceil(SEALED_CHUNK_LEN as u64);
    body.checked_sub(chunks * TAG_LEN as u64)
}

// ---------------------------------------------------------------------------
// The registry of protected directories.

struct Zone {
    owner: PathBuf,
    /// Directories whose contents are protected, in the spellings a path may
    /// reach them by.
    roots: Vec<PathBuf>,
    /// Single protected files.
    files: Vec<PathBuf>,
    /// The directories [`convert_plaintext`] walks.
    walk: Vec<PathBuf>,
    key: Option<FileKey>,
}

impl Zone {
    fn contains(&self, path: &Path) -> bool {
        self.roots.iter().any(|root| path.starts_with(root))
            || self.files.iter().any(|file| path == file)
    }
}

static ZONES: RwLock<Vec<Arc<Zone>>> = RwLock::new(Vec::new());

fn zones() -> std::sync::RwLockReadGuard<'static, Vec<Arc<Zone>>> {
    ZONES
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn zone_of(path: &Path) -> Option<Arc<Zone>> {
    zones().iter().find(|zone| zone.contains(path)).cloned()
}

/// Protect the user-data files of a profile. With a key, new files there are
/// written encrypted; without one they stay plaintext. Registering again
/// replaces the earlier registration of the same profile.
pub fn register(paths: &Paths, key: Option<&DataKey>) {
    let spellings = |directory: &Path| {
        let mut spellings = vec![directory.to_path_buf()];
        if let Ok(canonical) = std::fs::canonicalize(directory)
            && canonical != directory
        {
            spellings.push(canonical);
        }
        spellings
    };
    let data = spellings(&paths.data_dir);
    let cache = spellings(&paths.cache_dir);
    let under = |bases: &[PathBuf], name: &str| -> Vec<PathBuf> {
        bases.iter().map(|base| base.join(name)).collect()
    };
    let walk = vec![
        paths.mail_root(),
        paths.transfers_dir(),
        paths.draft_attachments_dir(),
        paths.data_dir.join("file_transfers"),
        paths.cache_dir.join("attachments"),
        paths.cache_dir.join("files"),
    ];
    let mut roots = Vec::new();
    for name in ["mail", "transfers", "draft_attachments", "file_transfers"] {
        roots.extend(under(&data, name));
    }
    for name in ["attachments", "files", "tmp"] {
        roots.extend(under(&cache, name));
    }
    let files = under(&cache, "warm-start-mailbox.json");
    let zone = Arc::new(Zone {
        owner: paths.data_dir.clone(),
        roots,
        files,
        walk,
        key: key.map(FileKey::derive),
    });
    let mut zones = ZONES
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    zones.retain(|existing| existing.owner != zone.owner);
    zones.push(zone);
}

/// Register the profile's files from the key in the credential store, for
/// code that reads them before the core has started (the warm-start cache).
/// Without a stored key nothing is registered, which only matters if files
/// are already encrypted: they then cannot be read.
pub fn register_from_credentials(
    paths: &Paths,
    credentials: &crate::accounts::credentials::CredentialStoreHandle,
) {
    if zone_of(&paths.warm_start_file()).is_some_and(|zone| zone.key.is_some()) {
        return;
    }
    let key = match crate::db::key::file_state(&paths.db_file()) {
        Ok(crate::db::key::FileState::Encrypted) => {
            crate::db::key::load(credentials.as_ref()).ok().flatten()
        }
        _ => None,
    };
    if let Some(key) = key {
        register(paths, Some(&key));
    }
}

/// Whether files at `path` are protected, with or without a key.
pub fn is_protected(path: &Path) -> bool {
    zone_of(path).is_some()
}

/// The key new files at `path` are written with, if they are encrypted.
pub(crate) fn write_key(path: &Path) -> Option<FileKey> {
    zone_of(path).and_then(|zone| zone.key.clone())
}

// ---------------------------------------------------------------------------
// Reading and writing files by path (blocking).

enum Source {
    Plain(std::fs::File),
    Sealed(Box<DecryptingReader<io::BufReader<std::fs::File>>>),
}

impl Read for Source {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(file) => file.read(out),
            Self::Sealed(reader) => reader.read(out),
        }
    }
}

/// Open a file for reading its contents, decrypted if it is encrypted.
pub fn open_reader(path: &Path) -> io::Result<impl Read + Send + use<>> {
    open_source(path)
}

fn open_source(path: &Path) -> io::Result<Source> {
    let mut file = std::fs::File::open(path)?;
    let Some(zone) = zone_of(path) else {
        return Ok(Source::Plain(file));
    };
    let mut header = [0u8; MAGIC.len()];
    let count = read_up_to(&mut file, &mut header)?;
    file.rewind()?;
    if count == MAGIC.len() && &header == MAGIC {
        let key = zone.key.clone().ok_or_else(locked)?;
        Ok(Source::Sealed(Box::new(DecryptingReader::new(
            io::BufReader::with_capacity(SEALED_CHUNK_LEN, file),
            key,
        )?)))
    } else {
        Ok(Source::Plain(file))
    }
}

/// The whole contents of a file, decrypted. Only for files known to be small.
pub fn read_plain(path: impl AsRef<Path>) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_source(path.as_ref())?.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// At most `limit` bytes from the start of a file, decrypted.
pub fn read_prefix_blocking(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let mut reader = open_source(path)?.take(limit as u64);
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 8 * 1024];
    loop {
        let count = reader.read(&mut chunk)?;
        if count == 0 {
            return Ok(bytes);
        }
        // Grow no further than the limit, instead of doubling past it.
        let required = bytes.len() + count;
        if required > bytes.capacity() {
            let target = required.max(bytes.capacity().saturating_mul(2)).min(limit);
            bytes.reserve_exact(target - bytes.len());
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
}

/// At most `limit` bytes from the start of a file, decrypted, read off the
/// async runtime.
pub async fn read_prefix(path: impl AsRef<Path>, limit: usize) -> io::Result<Vec<u8>> {
    let path = path.as_ref().to_path_buf();
    tokio::task::spawn_blocking(move || read_prefix_blocking(&path, limit))
        .await
        .map_err(io::Error::other)?
}

/// The size of a file's contents: for an encrypted file, of the plaintext.
pub fn plain_len(path: &Path) -> io::Result<u64> {
    let length = std::fs::metadata(path)?.len();
    if zone_of(path).is_none() {
        return Ok(length);
    }
    let mut file = std::fs::File::open(path)?;
    let mut header = [0u8; MAGIC.len()];
    let count = read_up_to(&mut file, &mut header)?;
    if count == MAGIC.len() && &header == MAGIC {
        plain_len_of(length).ok_or_else(|| invalid("the encrypted file is truncated"))
    } else {
        Ok(length)
    }
}

/// [`plain_len`] off the async runtime.
pub async fn plain_len_async(path: impl AsRef<Path>) -> io::Result<u64> {
    let path = path.as_ref().to_path_buf();
    tokio::task::spawn_blocking(move || plain_len(&path))
        .await
        .map_err(io::Error::other)?
}

/// A plaintext copy of an encrypted file in the scratch directory, for code
/// that needs a path it can read and seek in (uploads that resume, other
/// programs). `None` if the file is not encrypted: use it as it is. The copy
/// is limited to the owner and goes away when the returned path is dropped;
/// whatever a crash leaves is removed by [`clear_temp_dir`] at the next start.
pub async fn plain_copy(
    paths: &Paths,
    source: &Path,
) -> crate::error::Result<Option<tempfile::TempPath>> {
    let (source, directory) = (source.to_path_buf(), paths.temp_dir());
    tokio::task::spawn_blocking(move || -> io::Result<Option<tempfile::TempPath>> {
        let mut reader = open_source(&source)?;
        if matches!(reader, Source::Plain(_)) {
            return Ok(None);
        }
        std::fs::create_dir_all(&directory)?;
        let mut copy = tempfile::Builder::new()
            .prefix("plain-")
            .tempfile_in(&directory)?;
        crate::file_io::restrict_permissions(&directory, &[copy.path()])
            .map_err(io::Error::other)?;
        io::copy(&mut reader, &mut copy)?;
        copy.flush()?;
        Ok(Some(copy.into_temp_path()))
    })
    .await
    .map_err(io::Error::other)?
    .map_err(Into::into)
}

/// Write `bytes` to `path` the way the shared helpers do: encrypted when
/// `path` is a protected file and there is a key.
pub async fn write_atomic(path: impl AsRef<Path>, bytes: &[u8]) -> crate::error::Result<()> {
    crate::file_io::write_atomic(path, bytes, "protected file").await
}

/// A writer for a new file at `path`: encrypting if the file is protected and
/// there is a key. The result must be completed with [`Sink::finish`].
pub enum Sink {
    Plain(std::fs::File),
    Sealed(Box<EncryptingWriter<std::fs::File>>),
}

impl Sink {
    pub fn create(file: std::fs::File, path: &Path) -> io::Result<Self> {
        match write_key(path) {
            Some(key) => Ok(Self::Sealed(Box::new(EncryptingWriter::new(file, key)?))),
            None => Ok(Self::Plain(file)),
        }
    }

    pub fn finish(self) -> io::Result<std::fs::File> {
        match self {
            Self::Plain(file) => Ok(file),
            Self::Sealed(writer) => writer.finish(),
        }
    }
}

impl Write for Sink {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(file) => file.write(data),
            Self::Sealed(writer) => writer.write(data),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(file) => file.flush(),
            Self::Sealed(writer) => writer.flush(),
        }
    }
}

// ---------------------------------------------------------------------------
// Converting files of earlier versions.

/// What a pass of [`convert_plaintext`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Conversion {
    /// Plaintext files rewritten encrypted.
    pub converted: usize,
    /// Files that were encrypted already.
    pub already_encrypted: usize,
    /// Files left for a later pass because they changed recently or in use.
    pub deferred: usize,
    /// Files that could not be converted.
    pub failed: usize,
}

fn temporary_name(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file");
    path.with_file_name(format!(".{name}.{:016x}.partial", rand::random::<u64>()))
}

fn is_partial(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with('.') && name.ends_with(".partial"))
}

enum Outcome {
    Converted,
    Already,
    Deferred,
}

fn digest_of(reader: &mut impl Read) -> io::Result<(ring::digest::Digest, u64)> {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buffer = vec![0u8; CHUNK_LEN];
    let mut total = 0u64;
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            return Ok((context.finish(), total));
        }
        context.update(&buffer[..count]);
        total += count as u64;
    }
}

fn convert_file(
    path: &Path,
    key: &FileKey,
    settled_before: std::time::SystemTime,
) -> io::Result<Outcome> {
    let before = std::fs::symlink_metadata(path)?;
    if !before.is_file() {
        return Ok(Outcome::Already);
    }
    let mut source = std::fs::File::open(path)?;
    let mut header = [0u8; MAGIC.len()];
    if read_up_to(&mut source, &mut header)? == MAGIC.len() && &header == MAGIC {
        return Ok(Outcome::Already);
    }
    if before
        .modified()
        .is_ok_and(|modified| modified > settled_before)
    {
        return Ok(Outcome::Deferred);
    }
    source.rewind()?;
    let temporary = temporary_name(path);
    let result = (|| -> io::Result<()> {
        let target = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        let mut writer = EncryptingWriter::new(io::BufWriter::new(target), key.clone())?;
        let mut context = ring::digest::Context::new(&ring::digest::SHA256);
        let mut buffer = vec![0u8; CHUNK_LEN];
        let mut total = 0u64;
        loop {
            let count = source.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            context.update(&buffer[..count]);
            writer.write_all(&buffer[..count])?;
            total += count as u64;
        }
        let target = writer
            .finish()?
            .into_inner()
            .map_err(io::IntoInnerError::into_error)?;
        target.sync_all()?;
        drop(target);
        // The encrypted copy must give back exactly what was read before it
        // may replace the only copy.
        let mut check = DecryptingReader::new(
            io::BufReader::new(std::fs::File::open(&temporary)?),
            key.clone(),
        )?;
        let (digest, length) = digest_of(&mut check)?;
        if length != total || digest.as_ref() != context.finish().as_ref() {
            return Err(io::Error::other("the encrypted copy differs from the file"));
        }
        // A writer that touched the file meanwhile wins; try again next time.
        let after = std::fs::symlink_metadata(path)?;
        if after.len() != before.len() || after.modified().ok() != before.modified().ok() {
            return Err(io::Error::other("the file changed while it was converted"));
        }
        drop(source);
        std::fs::rename(&temporary, path)?;
        #[cfg(unix)]
        if let Some(parent) = path.parent()
            && let Ok(directory) = std::fs::File::open(parent)
        {
            let _ = directory.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result.map(|()| Outcome::Converted)
}

/// Rewrite the plaintext files of a registered profile encrypted. Safe to
/// stop at any point and to run again: each file is replaced by an encrypted
/// copy that was checked against it, in one rename, and files that are
/// encrypted are left alone. Does nothing without a key. Blocking and slow
/// on a big profile; run it where that is acceptable and pass `pause` to
/// yield between files.
pub fn convert_plaintext(paths: &Paths, pause: Option<std::time::Duration>) -> Conversion {
    convert(paths, pause, CONVERSION_SETTLE)
}

fn convert(
    paths: &Paths,
    pause: Option<std::time::Duration>,
    settle: std::time::Duration,
) -> Conversion {
    let mut report = Conversion::default();
    let Some(zone) = zone_of(&paths.mail_root()) else {
        return report;
    };
    let Some(key) = zone.key.clone() else {
        return report;
    };
    let settled_before = std::time::SystemTime::now()
        .checked_sub(settle)
        .unwrap_or(std::time::UNIX_EPOCH);
    let mut directories = zone.walk.clone();
    while let Some(directory) = directories.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                directories.push(path);
                continue;
            }
            if !kind.is_file() || is_partial(&path) {
                continue;
            }
            match convert_file(&path, &key, settled_before) {
                Ok(Outcome::Converted) => report.converted += 1,
                Ok(Outcome::Already) => report.already_encrypted += 1,
                Ok(Outcome::Deferred) => report.deferred += 1,
                Err(error) => {
                    tracing::warn!(%error, "encrypting a stored file failed");
                    report.failed += 1;
                }
            }
            if let Some(pause) = pause {
                std::thread::sleep(pause);
            }
        }
    }
    // The warm-start cache is only a first-frame aid: drop it rather than
    // keep a plaintext copy.
    let warm = paths.warm_start_file();
    if std::fs::File::open(&warm).is_ok_and(|mut file| {
        let mut header = [0u8; MAGIC.len()];
        !matches!(read_up_to(&mut file, &mut header), Ok(count) if count == MAGIC.len() && &header == MAGIC)
    }) {
        let _ = std::fs::remove_file(&warm);
    }
    report
}

/// Remove what a previous run left in the scratch directory.
pub fn clear_temp_dir(paths: &Paths) {
    let Ok(entries) = std::fs::read_dir(paths.temp_dir()) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let _ = match entry.file_type() {
            Ok(kind) if kind.is_dir() => std::fs::remove_dir_all(&path),
            _ => std::fs::remove_file(&path),
        };
    }
}

#[cfg(test)]
#[path = "file_crypt_tests.rs"]
mod tests;
