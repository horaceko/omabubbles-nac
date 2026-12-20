//! Shared contract, setup engine, policy and staging/commit logic for
//! omabubbles device activation. Backend packages (`omabubbles-nac`) re-export
//! this facade and supply an [`Effects`] implementation.

mod engine;
pub mod effects;
pub mod hardware;
pub mod secret;
pub mod store;
pub mod types;

pub use effects::{AttemptCtx, Effects, LoginOutcome};
pub use engine::Account;
pub use secret::Secret;
pub use types::*;

/// Open an account actor with a backend's effects. Backend packages wrap this
/// with their own `open(AccountConfig)` that performs backend-specific checks.
pub fn open_with<E: Effects>(
    config: AccountConfig,
    backend: BackendKind,
    effects: E,
) -> Result<Account, OpenError> {
    engine::spawn_account(config, backend, effects)
}
