//! Reference (simulated) backend for omabubbles device activation.
//!
//! Exposes the same facade as the private live package, uses the shared core
//! engine and filesystem staging, and never performs network I/O, never links
//! rustpush, and never reads or writes a real account directory.

use std::fs;
use std::path::Path;
use std::time::Duration;

use async_trait::async_trait;
use omabubbles_nac_core::store::{set_dir_mode, set_file_mode, Store};

pub use omabubbles_nac_core::hardware;
pub use omabubbles_nac_core::{
    Account, AccountConfig, AccountSnapshot, AccountState, AttemptCtx, Availability, BackendKind,
    CodeFor, Effects, Failure, FailureKind, LoginOutcome, OpenError, PhoneOption, Rejected,
    Secret, SetupInput, SetupMode, SetupPhase, UnavailableReason, ValidationError,
    ValidationUnavailable, Working,
};

const SANDBOX_MARKER: &str = ".omabubbles-reference-sandbox";
const SCENARIO_ENV: &str = "OMABUBBLES_REFERENCE_SCENARIO";

/// Compile-time backend identity; no I/O, no keystore, no `Account`.
pub fn backend() -> BackendKind {
    BackendKind::Reference
}

pub fn open(config: AccountConfig) -> Result<Account, OpenError> {
    open_with_scenario(config, &std::env::var(SCENARIO_ENV).unwrap_or_default())
}

/// Reference-only scenario hook for tests and the dev host. Not part of the
/// app-facing facade.
#[doc(hidden)]
pub fn open_with_scenario(config: AccountConfig, name: &str) -> Result<Account, OpenError> {
    if !is_sandbox(&config.data_dir) {
        return Err(OpenError::Unavailable);
    }
    let scenario = Scenario::parse(name);
    omabubbles_nac_core::open_with(config, BackendKind::Reference, ReferenceEffects { scenario })
}

fn is_sandbox(data_dir: &Path) -> bool {
    data_dir.is_dir() && data_dir.join(SANDBOX_MARKER).is_file()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scenario {
    Happy,
    SmsChoice,
    BadCredentials,
    BadCode,
    Network,
    CircleRequired,
    ExtraStep,
    SmsUnavailable,
    RegistrationRefused,
    Internal,
    Slow,
}

impl Scenario {
    fn parse(name: &str) -> Self {
        match name {
            "sms" => Self::SmsChoice,
            "bad_credentials" => Self::BadCredentials,
            "bad_code" => Self::BadCode,
            "network" => Self::Network,
            "circle_required" => Self::CircleRequired,
            "extra_step" => Self::ExtraStep,
            "sms_unavailable" => Self::SmsUnavailable,
            "registration_refused" => Self::RegistrationRefused,
            "internal" => Self::Internal,
            "slow" => Self::Slow,
            _ => Self::Happy,
        }
    }
}

struct ReferenceEffects {
    scenario: Scenario,
}

fn failure(kind: FailureKind, msg: &str) -> Failure {
    Failure::with_message(kind, msg)
}

#[async_trait]
impl Effects for ReferenceEffects {
    async fn sign_in(
        &self,
        ctx: &AttemptCtx,
        _apple_id: String,
        _password: Secret<String>,
    ) -> Result<LoginOutcome, Failure> {
        if ctx.is_cancelled() {
            return Ok(LoginOutcome::DeviceCode);
        }
        if self.scenario == Scenario::Slow {
            // Holds the effect in Working until the engine cancels/drops it.
            while !ctx.is_cancelled() {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            return Ok(LoginOutcome::DeviceCode);
        }
        match self.scenario {
            Scenario::Happy | Scenario::BadCode | Scenario::RegistrationRefused | Scenario::Slow => {
                Ok(LoginOutcome::DeviceCode)
            }
            Scenario::SmsChoice => Ok(LoginOutcome::SmsChoice(vec![
                PhoneOption { id: 1, label: "+1 (555) •••-0101".into() },
                PhoneOption { id: 2, label: "+1 (555) •••-0102".into() },
            ])),
            Scenario::BadCredentials => Err(failure(
                FailureKind::BadCredentials,
                "reference: credentials rejected",
            )),
            Scenario::Network => Err(failure(FailureKind::Network, "reference: network unavailable")),
            Scenario::CircleRequired => Err(failure(
                FailureKind::CircleRequired,
                "reference: approval on a trusted device is required",
            )),
            Scenario::ExtraStep => Err(failure(
                FailureKind::ExtraStep,
                "https://example.invalid/reference-terms",
            )),
            Scenario::SmsUnavailable => Err(failure(
                FailureKind::SmsUnavailable,
                "reference: no trusted phone numbers",
            )),
            Scenario::Internal => Err(failure(FailureKind::Internal, "reference: simulated fault")),
        }
    }

    async fn verify_code(
        &self,
        _ctx: &AttemptCtx,
        _phase: CodeFor,
        _code: Secret<String>,
    ) -> Result<LoginOutcome, Failure> {
        match self.scenario {
            Scenario::BadCode => Err(failure(FailureKind::BadCode, "reference: code rejected")),
            Scenario::Network => Err(failure(FailureKind::Network, "reference: network unavailable")),
            _ => Ok(LoginOutcome::Done),
        }
    }

    async fn choose_phone(&self, _ctx: &AttemptCtx, _id: u32) -> Result<LoginOutcome, Failure> {
        Ok(LoginOutcome::SmsCode)
    }

    async fn register(&self, ctx: &AttemptCtx) -> Result<(), Failure> {
        if self.scenario == Scenario::RegistrationRefused {
            return Err(failure(
                FailureKind::RegistrationRefused,
                "reference: registration refused",
            ));
        }
        let files: [(&str, &str); 4] = [
            (
                "hw_info.plist",
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>reference</key><true/></dict></plist>\n",
            ),
            (
                "id.plist",
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>reference</key><true/></dict></plist>\n",
            ),
            ("keystore.plist", "reference-sandbox-keystore\n"),
            ("anisette_test/state.plist", "reference-sandbox-anisette\n"),
        ];
        for (rel, content) in files {
            let path = ctx.staged(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|_| failure(FailureKind::Storage, "reference: staging"))?;
                let _ = set_dir_mode(parent);
            }
            fs::write(&path, content).map_err(|_| failure(FailureKind::Storage, "reference: staging"))?;
            let _ = set_file_mode(&path);
        }
        Ok(())
    }

    fn inspect_account(&self, store: &Store) -> AccountState {
        store.account_state()
    }
}

/// Reference validation source: always unavailable. It never returns fake
/// validation data and never panics.
#[derive(Clone, Debug)]
pub struct ValidationSource;

impl ValidationSource {
    pub fn from_os_config_plist(_bytes: &[u8]) -> Result<ValidationSource, ValidationUnavailable> {
        Err(ValidationUnavailable::Unavailable)
    }

    pub async fn generate(&self) -> Result<Vec<u8>, ValidationError> {
        Err(ValidationError::Unavailable)
    }
}

