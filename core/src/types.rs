use std::path::PathBuf;

use crate::secret::Secret;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendKind {
    Live,
    Reference,
}

#[derive(Clone, Debug)]
pub struct AccountConfig {
    pub data_dir: PathBuf,
}

#[derive(Debug)]
pub enum OpenError {
    Unavailable,
    InvalidDataDir,
    Storage(String),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable => f.write_str("setup backend unavailable"),
            Self::InvalidDataDir => f.write_str("invalid account data directory"),
            Self::Storage(e) => write!(f, "account storage error: {e}"),
        }
    }
}

impl std::error::Error for OpenError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupMode {
    Fresh,
    Recover,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeFor {
    Device,
    Sms,
}

pub enum SetupInput {
    Begin(SetupMode),
    HardwareCode(Secret<String>),
    Credentials {
        apple_id: String,
        password: Secret<String>,
    },
    Code {
        phase: CodeFor,
        value: Secret<String>,
    },
    ChoosePhone(u32),
    Cancel,
    Dismiss,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rejected {
    WrongPhase { current: SetupPhase },
    AlreadyRegistered,
    CleanDataDirRequired,
    NotRegistered,
    UnreadableAccount,
    AttemptActive,
    RateLimited { retry_after_ms: u64 },
    Timeout,
    Closed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Availability {
    Available,
    Unavailable { reason: UnavailableReason },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnavailableReason {
    ReferenceBackend,
    UnsupportedHardware,
    Storage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountState {
    Absent,
    Present,
    Unreadable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Working {
    SigningIn,
    SendingCode,
    Registering,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhoneOption {
    pub id: u32,
    pub label: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
    BadHardwareCode,
    BadCredentials,
    BadCode,
    RateLimited,
    Network,
    CircleRequired,
    ExtraStep,
    SmsUnavailable,
    RegistrationRefused,
    UnreadableAccount,
    Storage,
    Internal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailureInfo {
    pub kind: FailureKind,
    pub message: Option<String>,
    pub retry_after_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetupPhase {
    Idle,
    AwaitingHardware,
    AwaitingCredentials,
    Working(Working),
    AwaitingDeviceCode,
    AwaitingPhoneChoice { phones: Vec<PhoneOption> },
    AwaitingSmsCode,
    Completed,
    Failed { kind: FailureKind, message: Option<String>, retry_after_ms: Option<u64> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountSnapshot {
    pub availability: Availability,
    pub backend: BackendKind,
    pub account: AccountState,
    pub apple_id: Option<String>,
    pub last_error: Option<FailureInfo>,
    pub phase: SetupPhase,
}

#[derive(Debug)]
pub enum ValidationUnavailable {
    Unavailable,
}

impl std::fmt::Display for ValidationUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("validation data unavailable")
    }
}

impl std::error::Error for ValidationUnavailable {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidationError {
    Unavailable,
    InvalidState,
    Network,
    Rejected,
    Protocol,
    Internal,
}

impl std::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "validation unavailable",
            Self::InvalidState => "validation hardware state invalid",
            Self::Network => "validation network error",
            Self::Rejected => "validation rejected",
            Self::Protocol => "validation protocol error",
            Self::Internal => "validation internal error",
        })
    }
}

impl std::error::Error for ValidationError {}

/// Fixed failure returned by an effect.
#[derive(Clone, Debug)]
pub struct Failure {
    pub kind: FailureKind,
    pub message: Option<String>,
    pub retry_after_ms: Option<u64>,
}

impl Failure {
    pub fn new(kind: FailureKind) -> Self {
        Self { kind, message: None, retry_after_ms: None }
    }

    pub fn with_message(kind: FailureKind, message: impl Into<String>) -> Self {
        Self { kind, message: Some(message.into()), retry_after_ms: None }
    }

    pub fn retry_after(kind: FailureKind, message: impl Into<String>, retry_after_ms: u64) -> Self {
        Self { kind, message: Some(message.into()), retry_after_ms: Some(retry_after_ms) }
    }
}
