use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::types::{AccountState, SetupMode};

pub const ACCOUNT_FILES: [&str; 4] = [
    "hw_info.plist",
    "id.plist",
    "keystore.plist",
    "anisette_test/state.plist",
];

const PRIVATE_DIR: &str = ".omabubbles-nac";
const STAGING_DIR: &str = "staging";
const BACKUP_DIR: &str = "backup";
const JOURNAL: &str = "commit.journal";

#[derive(Clone, Debug)]
pub struct Store {
    data_dir: PathBuf,
}

impl Store {
    pub fn new(data_dir: PathBuf) -> Result<Self, io::Error> {
        if data_dir.exists() && !data_dir.is_dir() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "data dir is not a directory"));
        }
        fs::create_dir_all(&data_dir)?;
        set_dir_mode(&data_dir)?;
        let store = Self { data_dir };
        store.recover_interrupted_commit()?;
        Ok(store)
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    fn private(&self) -> PathBuf {
        self.data_dir.join(PRIVATE_DIR)
    }

    pub fn staging(&self) -> PathBuf {
        self.private().join(STAGING_DIR)
    }

    fn backup(&self) -> PathBuf {
        self.private().join(BACKUP_DIR)
    }

    fn journal(&self) -> PathBuf {
        self.private().join(JOURNAL)
    }

    /// Crate-private persisted rate-limit counters (survive Account::open).
    pub fn limits_path(&self) -> PathBuf {
        self.private().join("limits")
    }

    pub fn signed_account_state(&self) -> AccountState {
        self.account_state()
    }

    pub fn account_state(&self) -> AccountState {
        let present = ACCOUNT_FILES
            .iter()
            .filter(|rel| self.data_dir.join(rel).is_file())
            .count();
        if present == 0 {
            AccountState::Absent
        } else if present == ACCOUNT_FILES.len() {
            AccountState::Present
        } else {
            AccountState::Unreadable
        }
    }

    pub fn id_cache_present(&self) -> bool {
        self.data_dir.join("id_cache.plist").exists()
    }

    /// Creates the attempt's staging directory. Fresh starts empty; Recover
    /// copies the committed account set into staging so effects can update it.
    pub fn begin(&self, mode: SetupMode) -> io::Result<()> {
        let private = self.private();
        fs::create_dir_all(&private)?;
        set_dir_mode(&private)?;
        let staging = self.staging();
        if staging.exists() {
            fs::remove_dir_all(&staging)?;
        }
        fs::create_dir_all(&staging)?;
        set_dir_mode(&staging)?;
        if mode == SetupMode::Recover {
            for rel in ACCOUNT_FILES {
                let src = self.data_dir.join(rel);
                let dst = staging.join(rel);
                copy_file_private(&src, &dst)?;
            }
        }
        Ok(())
    }

    pub fn discard_staging(&self) -> io::Result<()> {
        let staging = self.staging();
        if staging.exists() {
            fs::remove_dir_all(&staging)?;
        }
        let backup = self.backup();
        if backup.exists() {
            fs::remove_dir_all(&backup)?;
        }
        let journal = self.journal();
        if journal.exists() {
            fs::remove_file(journal)?;
        }
        Ok(())
    }

    /// Commits the staged account set as one recoverable set.
    pub fn commit(&self) -> io::Result<()> {
        let staging = self.staging();
        for rel in ACCOUNT_FILES {
            let path = staging.join(rel);
            if !path.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("staged account set missing {rel}"),
                ));
            }
        }

        let backup = self.backup();
        if backup.exists() {
            fs::remove_dir_all(&backup)?;
        }
        fs::create_dir_all(&backup)?;
        set_dir_mode(&backup)?;

        // Journal present means a commit was in progress. The backup holds
        // the complete old set, so recovery rolls back to it.
        fs::write(self.journal(), b"prepared\n")?;
        set_file_mode(&self.journal())?;
        sync_dir(&self.private())?;

        let old_state = self.account_state();
        if old_state == AccountState::Present {
            for rel in ACCOUNT_FILES {
                let src = self.data_dir.join(rel);
                let dst = backup.join(rel);
                copy_file_private(&src, &dst)?;
            }
            sync_tree(&backup)?;
        }

        let result = (|| -> io::Result<()> {
            for rel in ACCOUNT_FILES {
                let src = staging.join(rel);
                let dst = self.data_dir.join(rel);
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                    set_dir_mode(parent)?;
                }
                // rename within the same filesystem; staging is under data_dir.
                fs::rename(&src, &dst)?;
                set_file_mode(&dst)?;
            }
            sync_tree(&self.data_dir.join("anisette_test"))?;
            sync_dir(&self.data_dir)?;
            Ok(())
        })();

        match result {
            Ok(()) => {
                let _ = fs::remove_file(self.journal());
                let _ = fs::remove_dir_all(&backup);
                let _ = fs::remove_dir_all(&staging);
                let _ = sync_dir(&self.private());
                Ok(())
            }
            Err(e) => {
                let _ = self.rollback_from_backup();
                Err(e)
            }
        }
    }

    fn recover_interrupted_commit(&self) -> io::Result<()> {
        if self.journal().exists() {
            // A journal always has a complete backup of the old set if one
            // existed. Roll back to it; an attempt is never committed until
            // the journal is gone.
            self.rollback_from_backup()?;
            let _ = fs::remove_file(self.journal());
        }
        let staging = self.staging();
        if staging.exists() {
            fs::remove_dir_all(&staging)?;
        }
        let backup = self.backup();
        if backup.exists() && !self.journal().exists() {
            fs::remove_dir_all(&backup)?;
        }
        Ok(())
    }

    fn rollback_from_backup(&self) -> io::Result<()> {
        let backup = self.backup();
        if !backup.exists() {
            // No previous complete set; remove partial final files created by
            // the interrupted commit.
            for rel in ACCOUNT_FILES {
                let path = self.data_dir.join(rel);
                if path.exists() {
                    let _ = fs::remove_file(&path);
                }
            }
            return Ok(());
        }
        for rel in ACCOUNT_FILES {
            let src = backup.join(rel);
            if src.is_file() {
                let dst = self.data_dir.join(rel);
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                    set_dir_mode(parent)?;
                }
                copy_file_private(&src, &dst)?;
            }
        }
        sync_tree(&self.data_dir.join("anisette_test"))?;
        sync_dir(&self.data_dir)?;
        Ok(())
    }
}

pub fn set_file_mode(path: &Path) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

pub fn set_dir_mode(path: &Path) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

pub fn copy_file_private(src: &Path, dst: &Path) -> io::Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
        set_dir_mode(parent)?;
    }
    fs::copy(src, dst)?;
    set_file_mode(dst)
}

fn sync_dir(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        fs::File::open(path)?.sync_all()?;
    }
    Ok(())
}

fn sync_tree(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        sync_dir(path)?;
    }
    Ok(())
}

/// Reads a staged or committed file owner-only; helper for effects/tests.
pub fn read_private(path: &Path) -> io::Result<Vec<u8>> {
    fs::read(path)
}
