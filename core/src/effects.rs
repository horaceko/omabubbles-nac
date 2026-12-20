use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;

use crate::hardware::HardwareIdentity;
use crate::secret::Secret;
use crate::store::Store;
use crate::types::{AccountState, CodeFor, Failure, PhoneOption, SetupMode};

/// Context for the single active attempt. Effects receive only what they need
/// to do the Apple-side work and write staged artifacts.
#[derive(Clone)]
pub struct AttemptCtx {
    pub data_dir: PathBuf,
    pub staging_dir: PathBuf,
    pub mode: SetupMode,
    pub hardware: Option<HardwareIdentity>,
    cancelled: Arc<AtomicBool>,
}

impl AttemptCtx {
    pub fn new(data_dir: PathBuf, staging_dir: PathBuf, mode: SetupMode) -> Self {
        Self {
            data_dir,
            staging_dir,
            mode,
            hardware: None,
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    /// Path of a staged account file (`hw_info.plist`, `id.plist`, ...).
    pub fn staged(&self, rel: &str) -> PathBuf {
        self.staging_dir.join(rel)
    }

    pub fn committed(&self, rel: &str) -> PathBuf {
        self.data_dir.join(rel)
    }

}

/// Result of a successful sign-in/code step. The engine turns these into
/// phases; the backend never sets phases itself.
pub enum LoginOutcome {
    DeviceCode,
    SmsCode,
    SmsChoice(Vec<PhoneOption>),
    Done,
}

/// Backend effects. Core owns phases, validation, limits, timeouts, staging
/// and commit; a backend only implements these operations.
#[async_trait]
pub trait Effects: Send + Sync + 'static {
    /// Called after staging exists and, for Recover, has been seeded from the
    /// committed account set. Live uses this for its one keystore_init.
    fn prepare(&self, _ctx: &AttemptCtx) -> Result<(), Failure> {
        Ok(())
    }

    async fn sign_in(
        &self,
        ctx: &AttemptCtx,
        apple_id: String,
        password: Secret<String>,
    ) -> Result<LoginOutcome, Failure>;

    async fn verify_code(
        &self,
        ctx: &AttemptCtx,
        phase: CodeFor,
        code: Secret<String>,
    ) -> Result<LoginOutcome, Failure>;

    async fn choose_phone(&self, ctx: &AttemptCtx, id: u32) -> Result<LoginOutcome, Failure>;

    /// Write the complete account set into `ctx.staging_dir`.
    async fn register(&self, ctx: &AttemptCtx) -> Result<(), Failure>;

    /// Drop per-attempt backend state after the attempt ends.
    fn cleanup(&self, _ctx: &AttemptCtx) {}

    /// Inspect the committed set. Default checks the file set is complete;
    /// live may additionally parse the account files.
    fn inspect_account(&self, store: &Store) -> AccountState {
        store.account_state()
    }
}
