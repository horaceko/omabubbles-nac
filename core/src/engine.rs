use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, watch};

use crate::effects::{AttemptCtx, Effects, LoginOutcome};
use crate::store::Store;
use crate::types::*;

enum Command {
    Input {
        input: SetupInput,
        reply: std_mpsc::SyncSender<Result<(), Rejected>>,
    },
}

enum EffectEnd<T> {
    Done(T),
    Failed(Failure),
    Cancelled,
}

struct Shared {
    snapshot: AccountSnapshot,
}

/// App-facing actor handle. Cheap to keep in the app host; `snapshot` is the
/// latest published state and `subscribe` receives every change.
pub struct Account {
    tx: mpsc::UnboundedSender<Command>,
    shared: Arc<Mutex<Shared>>,
    watch: watch::Receiver<AccountSnapshot>,
}

impl Account {
    pub fn snapshot(&self) -> AccountSnapshot {
        self.shared.lock().expect("account snapshot lock").snapshot.clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<AccountSnapshot> {
        self.watch.clone()
    }

    /// Accepts or rejects a command synchronously. Accepted work runs in the
    /// actor; progress arrives through `subscribe`.
    pub fn submit(&self, input: SetupInput) -> Result<(), Rejected> {
        let (tx, rx) = std_mpsc::sync_channel(1);
        if self.tx.send(Command::Input { input, reply: tx }).is_err() {
            return Err(Rejected::Closed);
        }
        // The actor acknowledges accepted inputs before starting any effect;
        // a timeout here means the actor is stalled, not closed. The input may
        // still be processed, so the caller must reconcile via snapshot.
        rx.recv_timeout(Duration::from_secs(5)).unwrap_or(Err(Rejected::Timeout))
    }
}

enum Counted {
    Credentials,
    Code,
}

struct Limits {
    path: PathBuf,
    credentials: VecDeque<u64>,
    codes: VecDeque<u64>,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

impl Limits {
    fn new(path: PathBuf) -> Self {
        let mut limits = Self { path, credentials: VecDeque::new(), codes: VecDeque::new() };
        limits.load();
        limits
    }

    fn load(&mut self) {
        let Ok(text) = std::fs::read_to_string(&self.path) else { return };
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            let Some(kind) = parts.next() else { continue };
            let Some(ts) = parts.next().and_then(|v| v.parse::<u64>().ok()) else { continue };
            match kind {
                "credentials" => self.credentials.push_back(ts),
                "codes" => self.codes.push_back(ts),
                _ => {}
            }
        }
        self.prune(now_ms());
    }

    fn prune(&mut self, now: u64) {
        let window_ms = 600_000u64;
        for queue in [&mut self.credentials, &mut self.codes] {
            while let Some(front) = queue.front() {
                if now.saturating_sub(*front) >= window_ms {
                    queue.pop_front();
                } else {
                    break;
                }
            }
        }
    }

    fn persist(&self) {
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
            let _ = crate::store::set_dir_mode(parent);
        }
        let mut out = String::new();
        for ts in &self.credentials {
            out.push_str(&format!("credentials {ts}\n"));
        }
        for ts in &self.codes {
            out.push_str(&format!("codes {ts}\n"));
        }
        let tmp = self.path.with_extension("tmp");
        if std::fs::write(&tmp, out).is_ok() {
            let _ = crate::store::set_file_mode(&tmp);
            let _ = std::fs::rename(&tmp, &self.path);
        }
    }

    fn check(&mut self, which: Counted) -> Result<(), Rejected> {
        let now = now_ms();
        self.prune(now);
        let window_ms = 600_000u64;
        let (queue, max) = match which {
            Counted::Credentials => (&mut self.credentials, 3),
            Counted::Code => (&mut self.codes, 5),
        };
        if queue.len() >= max {
            let wait = window_ms.saturating_sub(now.saturating_sub(*queue.front().unwrap()));
            return Err(Rejected::RateLimited { retry_after_ms: wait });
        }
        queue.push_back(now);
        self.persist();
        Ok(())
    }
}

pub(crate) fn spawn_account<E: Effects>(
    config: AccountConfig,
    backend: BackendKind,
    effects: E,
) -> Result<Account, OpenError> {
    if config.data_dir.as_os_str().is_empty() {
        return Err(OpenError::InvalidDataDir);
    }
    let store = Store::new(config.data_dir.clone()).map_err(|e| OpenError::Storage(e.to_string()))?;
    let limits_path = store.limits_path();
    let account = effects.inspect_account(&store);
    let effects = Arc::new(effects);
    let phase = if account == AccountState::Unreadable {
        SetupPhase::Failed { kind: FailureKind::UnreadableAccount, message: None, retry_after_ms: None }
    } else {
        SetupPhase::Idle
    };
    let initial = AccountSnapshot {
        availability: Availability::Available,
        backend,
        account,
        apple_id: None,
        last_error: None,
        phase,
    };
    let shared = Arc::new(Mutex::new(Shared { snapshot: initial.clone() }));
    let (watch_tx, watch_rx) = watch::channel(initial);
    let (tx, rx) = mpsc::unbounded_channel();

    let actor = Actor {
        effects,
        store,
        shared: shared.clone(),
        watch: watch_tx,
        backend,
        rx: Some(rx),
        account,
        phase: if account == AccountState::Unreadable {
            SetupPhase::Failed { kind: FailureKind::UnreadableAccount, message: None, retry_after_ms: None }
        } else {
            SetupPhase::Idle
        },
        apple_id: None,
        last_error: None,
        attempt: None,
        limits: Limits::new(limits_path),
        login_step: None,
        code_prompt: None,
    };

    thread::Builder::new()
        .name("omabubbles-nac-account".into())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread().enable_time().build() {
                Ok(rt) => rt,
                Err(_) => return,
            };
            rt.block_on(actor.run());
        })
        .map_err(|e| OpenError::Storage(e.to_string()))?;

    Ok(Account { tx, shared, watch: watch_rx })
}

#[derive(Clone, Copy)]
enum LoginStep {
    Credentials,
    Code(CodeFor),
    ChoosePhone,
}

struct Actor<E: Effects> {
    effects: Arc<E>,
    store: Store,
    shared: Arc<Mutex<Shared>>,
    watch: watch::Sender<AccountSnapshot>,
    backend: BackendKind,
    rx: Option<mpsc::UnboundedReceiver<Command>>,
    account: AccountState,
    phase: SetupPhase,
    apple_id: Option<String>,
    last_error: Option<FailureInfo>,
    attempt: Option<AttemptCtx>,
    limits: Limits,
    login_step: Option<LoginStep>,
    code_prompt: Option<CodeFor>,
}

impl<E: Effects> Actor<E> {
    fn publish(&mut self) {
        self.shared.lock().expect("account snapshot lock").snapshot = AccountSnapshot {
            availability: Availability::Available,
            backend: self.backend,
            account: self.account,
            apple_id: self.apple_id.clone(),
            last_error: self.last_error.clone(),
            phase: self.phase.clone(),
        };
        let snap = self.shared.lock().expect("account snapshot lock").snapshot.clone();
        let _ = self.watch.send(snap);
    }

    fn set_phase(&mut self, phase: SetupPhase) {
        self.phase = phase;
        self.last_error = None;
        self.publish();
    }

    fn retry_phase(&mut self, phase: SetupPhase, failure: Failure) {
        self.phase = phase;
        self.last_error = Some(FailureInfo {
            kind: failure.kind,
            message: failure.message,
            retry_after_ms: failure.retry_after_ms,
        });
        self.publish();
    }

    fn fail(&mut self, failure: Failure) {
        self.apple_id = None;
        self.last_error = None;
        self.login_step = None;
        self.code_prompt = None;
        if let Some(ctx) = self.attempt.take() {
            self.effects.cleanup(&ctx);
        }
        let _ = self.store.discard_staging();
        self.set_phase(SetupPhase::Failed {
            kind: failure.kind,
            message: failure.message,
            retry_after_ms: failure.retry_after_ms,
        });
    }

    async fn run(mut self) {
        while let Some(cmd) = self.rx.as_mut().expect("command receiver").recv().await {
            match cmd {
                Command::Input { input, reply } => self.handle(input, reply).await,
            }
        }
    }

    async fn handle(&mut self, input: SetupInput, reply: std_mpsc::SyncSender<Result<(), Rejected>>) {
        if self.phase == SetupPhase::Completed {
            let _ = reply.send(Err(Rejected::Closed));
            return;
        }
        match input {
            SetupInput::Begin(mode) => {
                let res = self.begin(mode);
                let _ = reply.send(res);
            }
            SetupInput::HardwareCode(code) => {
                if !matches!(self.phase, SetupPhase::AwaitingHardware) {
                    let _ = reply.send(Err(Rejected::WrongPhase { current: self.phase.clone() }));
                    return;
                }
                let parsed = crate::hardware::parse_hardware_code(code.expose());
                match parsed {
                    Ok(hw) => {
                        if let Some(ctx) = self.attempt.as_mut() {
                            ctx.hardware = Some(hw);
                        }
                        self.set_phase(SetupPhase::AwaitingCredentials);
                        let _ = reply.send(Ok(()));
                    }
                    Err(_) => {
                        // A mistyped hardware code is an input error: keep the
                        // attempt and let the user type it again.
                        self.retry_phase(SetupPhase::AwaitingHardware, Failure::new(FailureKind::BadHardwareCode));
                        let _ = reply.send(Ok(()));
                    }
                }
            }
            SetupInput::Credentials { apple_id, password } => {
                if !matches!(self.phase, SetupPhase::AwaitingCredentials) {
                    let _ = reply.send(Err(Rejected::WrongPhase { current: self.phase.clone() }));
                    return;
                }
                if let Err(r) = self.limits.check(Counted::Credentials) {
                    let _ = reply.send(Err(r));
                    return;
                }
                self.apple_id = Some(apple_id.clone());
                self.login_step = Some(LoginStep::Credentials);
                self.code_prompt = None;
                self.set_phase(SetupPhase::Working(Working::SigningIn));
                let _ = reply.send(Ok(()));
                let ctx = self.attempt.clone().expect("attempt context");
                let effects = self.effects.clone();
                self.run_login(async move { effects.sign_in(&ctx, apple_id, password).await }).await;
            }
            SetupInput::Code { phase, value } => {
                let wanted = match phase {
                    CodeFor::Device => matches!(self.phase, SetupPhase::AwaitingDeviceCode),
                    CodeFor::Sms => matches!(self.phase, SetupPhase::AwaitingSmsCode),
                };
                if !wanted {
                    let _ = reply.send(Err(Rejected::WrongPhase { current: self.phase.clone() }));
                    return;
                }
                if let Err(r) = self.limits.check(Counted::Code) {
                    let _ = reply.send(Err(r));
                    return;
                }
                self.login_step = Some(LoginStep::Code(phase));
                self.set_phase(SetupPhase::Working(Working::SendingCode));
                let _ = reply.send(Ok(()));
                let ctx = self.attempt.clone().expect("attempt context");
                let effects = self.effects.clone();
                self.run_login(async move { effects.verify_code(&ctx, phase, value).await }).await;
            }
            SetupInput::ChoosePhone(id) => {
                let ok = matches!(&self.phase, SetupPhase::AwaitingPhoneChoice { phones } if phones.iter().any(|p| p.id == id));
                if !ok {
                    let _ = reply.send(Err(Rejected::WrongPhase { current: self.phase.clone() }));
                    return;
                }
                self.login_step = Some(LoginStep::ChoosePhone);
                self.set_phase(SetupPhase::Working(Working::SendingCode));
                let _ = reply.send(Ok(()));
                let ctx = self.attempt.clone().expect("attempt context");
                let effects = self.effects.clone();
                self.run_login(async move { effects.choose_phone(&ctx, id).await }).await;
            }
            SetupInput::Cancel => {
                let res = self.cancel();
                let _ = reply.send(res);
            }
            SetupInput::Dismiss => {
                match &self.phase {
                    SetupPhase::Failed { kind, .. } if *kind != FailureKind::UnreadableAccount => {
                        self.set_phase(SetupPhase::Idle);
                        let _ = reply.send(Ok(()));
                    }
                    _ => {
                        let _ = reply.send(Err(Rejected::WrongPhase { current: self.phase.clone() }));
                    }
                }
            }
        }
    }

    fn begin(&mut self, mode: SetupMode) -> Result<(), Rejected> {
        if !matches!(self.phase, SetupPhase::Idle | SetupPhase::Failed { .. }) {
            return Err(Rejected::WrongPhase { current: self.phase.clone() });
        }
        if self.account == AccountState::Unreadable {
            return Err(Rejected::UnreadableAccount);
        }
        match mode {
            SetupMode::Fresh => {
                if self.account == AccountState::Present {
                    return Err(Rejected::AlreadyRegistered);
                }
                if self.store.id_cache_present() {
                    return Err(Rejected::CleanDataDirRequired);
                }
            }
            SetupMode::Recover => {
                if self.account != AccountState::Present {
                    return Err(Rejected::NotRegistered);
                }
            }
        }
        self.apple_id = None;
        self.last_error = None;
        self.login_step = None;
        self.code_prompt = None;
        // Clean up any previous failed attempt before beginning a new one.
        if let Some(ctx) = self.attempt.take() {
            self.effects.cleanup(&ctx);
        }
        if let Err(e) = self.store.begin(mode) {
            self.set_phase(SetupPhase::Failed {
                kind: FailureKind::Storage,
                message: Some(e.to_string()),
                retry_after_ms: None,
            });
            return Ok(());
        }
        let ctx = AttemptCtx::new(self.store.data_dir().to_path_buf(), self.store.staging(), mode);
        if let Err(failure) = self.effects.prepare(&ctx) {
            let _ = self.store.discard_staging();
            self.set_phase(SetupPhase::Failed {
                kind: failure.kind,
                message: failure.message,
                retry_after_ms: failure.retry_after_ms,
            });
            return Ok(());
        }
        self.attempt = Some(ctx);
        match mode {
            SetupMode::Fresh => self.set_phase(SetupPhase::AwaitingHardware),
            SetupMode::Recover => self.set_phase(SetupPhase::AwaitingCredentials),
        }
        Ok(())
    }

    fn cancel(&mut self) -> Result<(), Rejected> {
        if self.phase == SetupPhase::Completed {
            return Err(Rejected::Closed);
        }
        if let Some(ctx) = self.attempt.take() {
            ctx.cancel();
            self.effects.cleanup(&ctx);
        }
        let _ = self.store.discard_staging();
        self.apple_id = None;
        self.last_error = None;
        self.login_step = None;
        self.code_prompt = None;
        self.set_phase(SetupPhase::Idle);
        Ok(())
    }

    /// Awaits an effect while remaining responsive to Cancel. Other inputs
    /// are refused with the current working phase.
    async fn await_effect<T>(
        &mut self,
        fut: Pin<Box<dyn Future<Output = Result<T, Failure>> + Send + '_>>,
    ) -> EffectEnd<T> {
        let mut fut = fut;
        let mut rx = self.rx.take().expect("command receiver");
        loop {
            tokio::select! {
                biased;
                cmd = rx.recv() => {
                    match cmd {
                        Some(Command::Input { input: SetupInput::Cancel, reply }) => {
                            if let Some(ctx) = self.attempt.as_ref() { ctx.cancel(); }
                            self.rx = Some(rx);
                            self.cancel_in_effect();
                            let _ = reply.send(Ok(()));
                            return EffectEnd::Cancelled;
                        }
                        Some(Command::Input { reply, .. }) => {
                            let _ = reply.send(Err(Rejected::WrongPhase { current: self.phase.clone() }));
                        }
                        None => {
                            if let Some(ctx) = self.attempt.as_ref() { ctx.cancel(); }
                            return EffectEnd::Cancelled;
                        }
                    }
                }
                res = &mut fut => {
                    self.rx = Some(rx);
                    return match res {
                        Ok(v) => EffectEnd::Done(v),
                        Err(f) => EffectEnd::Failed(f),
                    };
                }
            }
        }
    }

    fn cancel_in_effect(&mut self) {
        if let Some(ctx) = self.attempt.take() {
            self.effects.cleanup(&ctx);
        }
        let _ = self.store.discard_staging();
        self.apple_id = None;
        self.last_error = None;
        self.login_step = None;
        self.code_prompt = None;
        self.set_phase(SetupPhase::Idle);
    }

    async fn run_login(
        &mut self,
        fut: impl Future<Output = Result<LoginOutcome, Failure>> + Send,
    ) {
        let end = self.await_effect(Box::pin(fut)).await;
        match end {
            EffectEnd::Cancelled => {}
            EffectEnd::Failed(f) => self.login_failed(f),
            EffectEnd::Done(outcome) => match outcome {
                LoginOutcome::DeviceCode => {
                    self.code_prompt = Some(CodeFor::Device);
                    self.login_step = None;
                    self.set_phase(SetupPhase::AwaitingDeviceCode);
                }
                LoginOutcome::SmsCode => {
                    self.code_prompt = Some(CodeFor::Sms);
                    self.login_step = None;
                    self.set_phase(SetupPhase::AwaitingSmsCode);
                }
                LoginOutcome::SmsChoice(phones) => {
                    self.code_prompt = None;
                    self.login_step = None;
                    self.set_phase(SetupPhase::AwaitingPhoneChoice { phones })
                }
                LoginOutcome::Done => {
                    self.login_step = None;
                    self.code_prompt = None;
                    self.run_register().await;
                }
            },
        }
    }

    fn login_failed(&mut self, failure: Failure) {
        match self.login_step {
            Some(LoginStep::Credentials) if failure.kind == FailureKind::BadCredentials => {
                // Typed credentials can be corrected in place. Drop any
                // partial session and reset staging; keep the parsed hardware
                // identity and the attempt so the user only retypes the
                // credentials.
                if let Some(ctx) = self.attempt.as_ref() {
                    self.effects.cleanup(ctx);
                    let _ = self.store.begin(ctx.mode);
                }
                self.login_step = None;
                self.retry_phase(SetupPhase::AwaitingCredentials, failure);
            }
            Some(LoginStep::Code(prompt))
                if matches!(failure.kind, FailureKind::BadCode | FailureKind::BadCredentials) =>
            {
                // Keep the live session alive; the user retypes the code.
                self.login_step = None;
                let phase = match prompt {
                    CodeFor::Device => SetupPhase::AwaitingDeviceCode,
                    CodeFor::Sms => SetupPhase::AwaitingSmsCode,
                };
                self.retry_phase(phase, failure);
            }
            _ => self.fail(failure),
        }
    }

    async fn run_register(&mut self) {
        self.set_phase(SetupPhase::Working(Working::Registering));
        let ctx = self.attempt.clone().expect("attempt context");
        let effects = self.effects.clone();
        let end = self.await_effect(Box::pin(async move { effects.register(&ctx).await })).await;
        match end {
            EffectEnd::Cancelled => {}
            EffectEnd::Failed(f) => self.fail(f),
            EffectEnd::Done(()) => {
                if let Some(ctx) = self.attempt.take() {
                    self.effects.cleanup(&ctx);
                }
                match self.store.commit() {
                    Ok(()) => {
                        self.account = AccountState::Present;
                        self.apple_id = None;
                        self.set_phase(SetupPhase::Completed);
                    }
                    Err(e) => {
                        let _ = self.store.discard_staging();
                        self.apple_id = None;
                        self.set_phase(SetupPhase::Failed {
                            kind: FailureKind::Storage,
                            message: Some(e.to_string()),
                            retry_after_ms: None,
                        });
                    }
                }
            }
        }
    }
}
