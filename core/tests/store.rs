use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use omabubbles_nac_core::store::{copy_file_private, set_dir_mode, Store, ACCOUNT_FILES};
use omabubbles_nac_core::{AccountState, SetupMode};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir() -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("omabubbles-nac-store-{}-{nanos}-{n}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_set(dir: &std::path::Path, marker: &str) {
    for rel in ACCOUNT_FILES {
        let path = dir.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, format!("{marker}:{rel}")).unwrap();
    }
}

fn read_set(dir: &std::path::Path) -> Vec<String> {
    ACCOUNT_FILES
        .iter()
        .map(|rel| fs::read_to_string(dir.join(rel)).unwrap())
        .collect()
}

#[test]
fn fresh_commit_creates_complete_account_set_with_private_modes() {
    let dir = temp_dir();
    let store = Store::new(dir.clone()).unwrap();
    assert_eq!(store.account_state(), AccountState::Absent);
    store.begin(SetupMode::Fresh).unwrap();
    write_set(&store.staging(), "new");
    store.commit().unwrap();
    assert_eq!(store.account_state(), AccountState::Present);
    assert_eq!(read_set(&dir), vec![
        "new:hw_info.plist",
        "new:id.plist",
        "new:keystore.plist",
        "new:anisette_test/state.plist",
    ]);
    for rel in ACCOUNT_FILES {
        let mode = fs::metadata(dir.join(rel)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{rel}");
    }
    assert!(!dir.join(".omabubbles-nac/staging").exists());
    assert!(!dir.join(".omabubbles-nac/backup").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn failed_commit_rolls_back_to_the_previous_complete_set() {
    let dir = temp_dir();
    let store = Store::new(dir.clone()).unwrap();
    store.begin(SetupMode::Fresh).unwrap();
    write_set(&store.staging(), "old");
    store.commit().unwrap();

    store.begin(SetupMode::Recover).unwrap();
    // Corrupt one staged file's path into a directory so the final rename
    // for that entry fails after earlier entries were already moved.
    fs::remove_file(store.staging().join("id.plist")).unwrap();
    fs::create_dir(store.staging().join("id.plist")).unwrap();
    let err = store.commit().unwrap_err();
    assert!(err.to_string().contains("missing") || err.kind() == std::io::ErrorKind::InvalidData);
    assert_eq!(store.account_state(), AccountState::Present);
    assert_eq!(read_set(&dir), vec![
        "old:hw_info.plist",
        "old:id.plist",
        "old:keystore.plist",
        "old:anisette_test/state.plist",
    ]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn open_rolls_back_a_crashed_commit_from_the_journal() {
    let dir = temp_dir();
    let store = Store::new(dir.clone()).unwrap();
    store.begin(SetupMode::Fresh).unwrap();
    write_set(&store.staging(), "old");
    store.commit().unwrap();

    // Simulate a crash after some new files were moved into place: complete
    // backup of the old set + journal + mixed final files.
    let private = dir.join(".omabubbles-nac");
    let backup = private.join("backup");
    fs::create_dir_all(&backup).unwrap();
    set_dir_mode(&backup).unwrap();
    for rel in ACCOUNT_FILES {
        copy_file_private(&dir.join(rel), &backup.join(rel)).unwrap();
    }
    fs::write(private.join("commit.journal"), b"prepared\n").unwrap();
    fs::write(dir.join("hw_info.plist"), b"new-partial").unwrap();
    fs::remove_file(dir.join("id.plist")).unwrap();

    let reopened = Store::new(dir.clone()).unwrap();
    assert_eq!(reopened.account_state(), AccountState::Present);
    assert_eq!(read_set(&dir), vec![
        "old:hw_info.plist",
        "old:id.plist",
        "old:keystore.plist",
        "old:anisette_test/state.plist",
    ]);
    assert!(!private.join("commit.journal").exists());
    assert!(!backup.exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn commit_refuses_an_incomplete_staged_set() {
    let dir = temp_dir();
    let store = Store::new(dir.clone()).unwrap();
    store.begin(SetupMode::Fresh).unwrap();
    fs::write(store.staging().join("hw_info.plist"), b"only one").unwrap();
    let err = store.commit().unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(store.account_state(), AccountState::Absent);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1); // only .omabubbles-nac
    let _ = fs::remove_dir_all(&dir);
}
