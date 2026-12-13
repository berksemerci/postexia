use super::*;
use crate::db::key::DataKey;

fn key(seed: u8) -> FileKey {
    FileKey::derive(&DataKey::from_bytes([seed; 32]))
}

fn pattern(length: usize) -> Vec<u8> {
    (0..length).map(|index| (index * 7 % 251) as u8).collect()
}

const SIZES: [usize; 9] = [
    0,
    1,
    100,
    CHUNK_LEN - 1,
    CHUNK_LEN,
    CHUNK_LEN + 1,
    2 * CHUNK_LEN,
    2 * CHUNK_LEN + 17,
    3 * 1024 * 1024 + 5,
];

fn chunk_range(index: usize) -> std::ops::Range<usize> {
    let start = HEADER_LEN + index * SEALED_CHUNK_LEN;
    start..start + SEALED_CHUNK_LEN
}

#[test]
fn every_size_round_trips() {
    let key = key(1);
    for size in SIZES {
        let plain = pattern(size);
        let sealed = seal(&key, &plain).unwrap();
        assert!(has_header(&sealed));
        assert_eq!(
            sealed.len(),
            HEADER_LEN + size + size.div_ceil(CHUNK_LEN).max(1) * TAG_LEN,
            "size {size}"
        );
        assert_eq!(plain_len_of(sealed.len() as u64), Some(size as u64));
        assert_eq!(open(&key, &sealed).unwrap(), plain, "size {size}");
    }
}

#[test]
fn small_writes_and_reads_match_one_big_one() {
    let key = key(1);
    let plain = pattern(CHUNK_LEN * 2 + 4000);
    let mut writer = EncryptingWriter::new(Vec::new(), key.clone()).unwrap();
    for piece in plain.chunks(1000) {
        writer.write_all(piece).unwrap();
    }
    let sealed = writer.finish().unwrap();
    let mut reader = DecryptingReader::new(sealed.as_slice(), key).unwrap();
    let mut out = Vec::new();
    let mut piece = [0u8; 777];
    loop {
        let count = reader.read(&mut piece).unwrap();
        if count == 0 {
            break;
        }
        out.extend_from_slice(&piece[..count]);
    }
    assert_eq!(out, plain);
}

#[test]
fn encrypting_twice_never_repeats_the_file() {
    let key = key(1);
    let plain = pattern(1000);
    assert_ne!(seal(&key, &plain).unwrap(), seal(&key, &plain).unwrap());
    assert!(
        !seal(&key, &plain)
            .unwrap()
            .windows(64)
            .any(|window| window == &plain[100..164])
    );
}

#[test]
fn another_key_does_not_open_the_file() {
    let sealed = seal(&key(1), &pattern(5000)).unwrap();
    assert!(open(&key(2), &sealed).is_err());
    assert!(open(&key(1), &sealed).is_ok());
}

#[test]
fn damage_is_always_detected() {
    let key = key(3);
    let plain = pattern(CHUNK_LEN * 3 + 10);
    let sealed = seal(&key, &plain).unwrap();
    assert_eq!(open(&key, &sealed).unwrap(), plain);

    // Truncated inside a chunk, and to nothing but the header.
    assert!(open(&key, &sealed[..sealed.len() - 1]).is_err());
    assert!(open(&key, &sealed[..HEADER_LEN + 5]).is_err());
    assert!(open(&key, &sealed[..HEADER_LEN]).is_err());
    assert!(open(&key, &sealed[..HEADER_LEN - 1]).is_err());
    // Dropped final chunk: what remains ends exactly on a chunk boundary.
    assert!(open(&key, &sealed[..chunk_range(3).start]).is_err());
    assert!(open(&key, &sealed[..chunk_range(1).start]).is_err());
    // Appended bytes.
    let mut longer = sealed.clone();
    longer.push(0);
    assert!(open(&key, &longer).is_err());
    // A flipped byte anywhere: header, nonce, body of any chunk, tag.
    for position in [
        0,
        MAGIC.len(),
        HEADER_LEN - 1,
        HEADER_LEN,
        chunk_range(1).start + 100,
        chunk_range(2).end - 1,
        sealed.len() - 1,
    ] {
        let mut flipped = sealed.clone();
        flipped[position] ^= 1;
        assert!(open(&key, &flipped).is_err(), "byte {position}");
    }
    // Swapped chunks.
    let mut swapped = sealed.clone();
    let (first, second) = (chunk_range(0), chunk_range(1));
    let (one, two) = (
        sealed[first.clone()].to_vec(),
        sealed[second.clone()].to_vec(),
    );
    swapped[first].copy_from_slice(&two);
    swapped[second].copy_from_slice(&one);
    assert!(open(&key, &swapped).is_err());
    // A repeated chunk.
    let mut repeated = sealed[..chunk_range(1).end].to_vec();
    repeated.extend_from_slice(&sealed[chunk_range(0)]);
    repeated.extend_from_slice(&sealed[chunk_range(1).end..]);
    assert!(open(&key, &repeated).is_err());
    // A chunk removed from the middle.
    let mut dropped = sealed[..chunk_range(1).start].to_vec();
    dropped.extend_from_slice(&sealed[chunk_range(2).start..]);
    assert!(open(&key, &dropped).is_err());
}

#[test]
fn a_file_with_a_different_header_is_not_encrypted() {
    assert!(open(&key(1), b"Subject: hi\r\n\r\nbody").is_err());
    assert!(!has_header(b"Subject: hi"));
}

struct Profile {
    _root: tempfile::TempDir,
    paths: Paths,
}

fn profile(key: Option<&DataKey>) -> Profile {
    let root = tempfile::tempdir().unwrap();
    let paths = Paths::for_tests(root.path());
    paths.ensure().unwrap();
    register(&paths, key);
    Profile { _root: root, paths }
}

fn data_key() -> DataKey {
    DataKey::from_bytes([9; 32])
}

fn files_under(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(directory).unwrap().flatten() {
            if entry.file_type().unwrap().is_dir() {
                pending.push(entry.path());
            } else {
                found.push(entry.path());
            }
        }
    }
    found
}

const SECRET: &[u8] = b"Subject: very private words\r\n\r\nattack at dawn\r\n";

#[tokio::test]
async fn protected_files_are_encrypted_on_disk_and_read_back() {
    let key = data_key();
    let profile = profile(Some(&key));
    let path = profile.paths.mail_dir(1).join("1.eml");
    crate::file_io::write_atomic(&path, SECRET, "test")
        .await
        .unwrap();

    let on_disk = std::fs::read(&path).unwrap();
    assert!(has_header(&on_disk));
    assert!(!on_disk.windows(7).any(|window| window == b"private"));
    assert_eq!(
        crate::file_io::read(&path, 1 << 20, "test").await.unwrap(),
        SECRET
    );
    assert_eq!(read_plain(&path).unwrap(), SECRET);
    assert_eq!(plain_len(&path).unwrap(), SECRET.len() as u64);
    assert_eq!(
        crate::file_io::read_headers(&path, 1 << 20, "test")
            .await
            .unwrap(),
        b"Subject: very private words\r\n\r\n"
    );
    assert!(
        crate::file_io::read(&path, 10, "test").await.is_err(),
        "the limit applies to the plaintext"
    );
    assert_eq!(read_prefix(&path, 7).await.unwrap(), b"Subject");
}

#[tokio::test]
async fn files_outside_the_protected_directories_stay_as_they_are() {
    let key = data_key();
    let profile = profile(Some(&key));
    let path = profile.paths.data_dir.join("settings.json");
    crate::file_io::write_atomic(&path, SECRET, "test")
        .await
        .unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), SECRET);
    let models = profile.paths.models_dir().join("model.bin");
    crate::file_io::write_atomic(&models, SECRET, "test")
        .await
        .unwrap();
    assert_eq!(std::fs::read(&models).unwrap(), SECRET);
    assert!(!is_protected(&path));
    assert!(is_protected(&profile.paths.transfers_dir().join("1.eml")));
    assert!(is_protected(
        &profile.paths.draft_attachments_dir().join("a/b")
    ));
    assert!(is_protected(
        &profile.paths.files_staging_dir(4).join("3/x")
    ));
    assert!(is_protected(&profile.paths.files_cache_dir(4).join("hash")));
    assert!(is_protected(
        &profile.paths.attachments_dir(4).join("2/a.pdf")
    ));
    assert!(is_protected(&profile.paths.warm_start_file()));
}

#[tokio::test]
async fn without_a_key_files_stay_plaintext_and_encrypted_ones_are_locked() {
    let profile = profile(None);
    let path = profile.paths.mail_dir(1).join("1.eml");
    crate::file_io::write_atomic(&path, SECRET, "test")
        .await
        .unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), SECRET);
    assert_eq!(
        crate::file_io::read(&path, 1 << 20, "test").await.unwrap(),
        SECRET
    );

    let sealed = profile.paths.mail_dir(1).join("2.eml");
    std::fs::write(
        &sealed,
        seal(&FileKey::derive(&data_key()), SECRET).unwrap(),
    )
    .unwrap();
    assert!(
        crate::file_io::read(&sealed, 1 << 20, "test")
            .await
            .is_err()
    );
    assert!(read_plain(&sealed).is_err());
    assert_eq!(
        convert_plaintext(&profile.paths, None),
        Conversion::default()
    );
}

#[tokio::test]
async fn a_plaintext_file_of_an_earlier_version_is_still_read() {
    let key = data_key();
    let profile = profile(Some(&key));
    let path = profile.paths.attachments_dir(1).join("7/old.txt");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, SECRET).unwrap();
    assert_eq!(
        crate::file_io::read(&path, 1 << 20, "test").await.unwrap(),
        SECRET
    );
    assert_eq!(plain_len(&path).unwrap(), SECRET.len() as u64);
    assert_eq!(read_prefix(&path, 1 << 20).await.unwrap(), SECRET);
}

#[tokio::test]
async fn copies_encrypt_into_and_decrypt_out_of_protected_directories() {
    let key = data_key();
    let profile = profile(Some(&key));
    let user_file = profile.paths.data_dir.join("picked.txt");
    std::fs::write(&user_file, pattern(CHUNK_LEN + 9)).unwrap();

    let staged = profile.paths.draft_attachments_dir().join("a/picked.txt");
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    let size = crate::file_io::copy(&user_file, &staged, 1 << 20, "test")
        .await
        .unwrap();
    assert_eq!(size, CHUNK_LEN + 9);
    assert!(has_header(&std::fs::read(&staged).unwrap()));
    assert_eq!(read_plain(&staged).unwrap(), pattern(CHUNK_LEN + 9));

    let exported = profile.paths.data_dir.join("exported.txt");
    crate::file_io::copy(&staged, &exported, 1 << 20, "test")
        .await
        .unwrap();
    assert_eq!(std::fs::read(&exported).unwrap(), pattern(CHUNK_LEN + 9));

    // Over the limit: nothing is left behind.
    let refused = profile.paths.draft_attachments_dir().join("a/refused.txt");
    assert!(
        crate::file_io::copy(&user_file, &refused, 100, "test")
            .await
            .is_err()
    );
    assert!(!refused.exists());

    // Saving to where the user chose writes plaintext.
    let saved = profile.paths.data_dir.join("saved.txt");
    crate::files::save_cached_file(&staged, &saved)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&saved).unwrap(), pattern(CHUNK_LEN + 9));
}

#[tokio::test]
async fn a_plaintext_copy_is_made_only_for_encrypted_files() {
    let key = data_key();
    let profile = profile(Some(&key));
    let stored = profile.paths.attachments_dir(1).join("3/big.bin");
    crate::file_io::write_atomic(&stored, &pattern(5000), "test")
        .await
        .unwrap();
    let copy = plain_copy(&profile.paths, &stored).await.unwrap().unwrap();
    assert_eq!(std::fs::read(&copy).unwrap(), pattern(5000));
    assert!(copy.starts_with(profile.paths.temp_dir()));
    let location = copy.to_path_buf();
    drop(copy);
    assert!(!location.exists());

    let legacy = profile.paths.attachments_dir(1).join("3/legacy.bin");
    std::fs::write(&legacy, b"plain").unwrap();
    assert!(plain_copy(&profile.paths, &legacy).await.unwrap().is_none());
}

#[test]
fn the_scratch_directory_is_emptied() {
    let profile = profile(None);
    let nested = profile.paths.temp_dir().join("nested");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(nested.join("a"), b"x").unwrap();
    std::fs::write(profile.paths.temp_dir().join("b"), b"x").unwrap();
    clear_temp_dir(&profile.paths);
    assert_eq!(
        std::fs::read_dir(profile.paths.temp_dir()).unwrap().count(),
        0
    );
}

fn write_legacy_profile(paths: &Paths) -> Vec<PathBuf> {
    let files = [
        paths.mail_dir(1).join("1.eml"),
        paths.mail_dir(2).join("sub/2.pop3.eml"),
        paths.transfers_dir().join("5.eml"),
        paths.draft_attachments_dir().join("abc/draft.pdf"),
        paths.files_staging_dir(1).join("9/upload.bin"),
        paths.attachments_dir(1).join("4/report.txt"),
        paths.files_cache_dir(1).join("0123abcd"),
    ];
    for file in &files {
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let mut content = SECRET.to_vec();
        content.extend(pattern(CHUNK_LEN * 2 + 3));
        std::fs::write(file, content).unwrap();
    }
    files.to_vec()
}

#[test]
fn conversion_encrypts_every_plaintext_file_once_and_leaves_no_plaintext() {
    let key = data_key();
    let profile = profile(Some(&key));
    let files = write_legacy_profile(&profile.paths);
    // Already encrypted, and an interrupted write's leftover.
    let done = profile.paths.mail_dir(1).join("done.eml");
    std::fs::write(&done, seal(&FileKey::derive(&key), SECRET).unwrap()).unwrap();
    let leftover = profile.paths.mail_dir(1).join(".1.eml.00ff.partial");
    std::fs::write(&leftover, b"half").unwrap();
    std::fs::write(profile.paths.warm_start_file(), b"{\"plain\":true}").unwrap();

    let report = convert(&profile.paths, None, std::time::Duration::ZERO);
    assert_eq!(
        report,
        Conversion {
            converted: files.len(),
            already_encrypted: 1,
            deferred: 0,
            failed: 0
        }
    );
    for file in &files {
        let bytes = std::fs::read(file).unwrap();
        assert!(has_header(&bytes), "{}", file.display());
        assert!(!bytes.windows(7).any(|window| window == b"private"));
        let mut expected = SECRET.to_vec();
        expected.extend(pattern(CHUNK_LEN * 2 + 3));
        assert_eq!(read_plain(file).unwrap(), expected);
    }
    // Nothing of the conversion is left next to the files.
    let names = files_under(&profile.paths.data_dir)
        .into_iter()
        .chain(files_under(&profile.paths.cache_dir))
        .filter(|path| is_partial(path))
        .collect::<Vec<_>>();
    assert_eq!(names, vec![leftover]);
    assert!(!profile.paths.warm_start_file().exists());

    // Running it again changes nothing.
    let before = files
        .iter()
        .map(|file| std::fs::read(file).unwrap())
        .collect::<Vec<_>>();
    let again = convert(&profile.paths, None, std::time::Duration::ZERO);
    assert_eq!(again.converted, 0);
    assert_eq!(again.already_encrypted, files.len() + 1);
    for (file, bytes) in files.iter().zip(before) {
        assert_eq!(std::fs::read(file).unwrap(), bytes);
    }
}

#[test]
fn conversion_leaves_recently_written_files_for_later() {
    let key = data_key();
    let profile = profile(Some(&key));
    let files = write_legacy_profile(&profile.paths);
    let report = convert_plaintext(&profile.paths, None);
    assert_eq!(report.converted, 0);
    assert_eq!(report.deferred, files.len());
    for file in files {
        assert!(!has_header(&std::fs::read(file).unwrap()));
    }
}

#[test]
fn conversion_does_nothing_without_a_key() {
    let profile = profile(None);
    let files = write_legacy_profile(&profile.paths);
    assert_eq!(
        convert(&profile.paths, None, std::time::Duration::ZERO),
        Conversion::default()
    );
    for file in files {
        assert!(!has_header(&std::fs::read(file).unwrap()));
    }
}

#[tokio::test]
async fn the_warm_start_cache_round_trips_encrypted() {
    let key = data_key();
    let profile = profile(Some(&key));
    let path = profile.paths.warm_start_file();
    let json = br#"{"format_version":5,"rows":["secret subject"]}"#;
    write_atomic(&path, json).await.unwrap();
    let on_disk = std::fs::read(&path).unwrap();
    assert!(has_header(&on_disk));
    assert!(!on_disk.windows(6).any(|window| window == b"secret"));
    assert_eq!(read_prefix(&path, 1 << 20).await.unwrap(), json);

    // Without the key it cannot be read: the caller drops it.
    register(&profile.paths, None);
    assert!(read_prefix(&path, 1 << 20).await.is_err());
    register(&profile.paths, Some(&key));
    assert_eq!(read_prefix(&path, 1 << 20).await.unwrap(), json);

    // Damage is reported as such.
    let mut damaged = on_disk.clone();
    *damaged.last_mut().unwrap() ^= 1;
    std::fs::write(&path, damaged).unwrap();
    assert!(read_prefix(&path, 1 << 20).await.is_err());
}
