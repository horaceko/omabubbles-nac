use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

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
        rx.recv_timeout(Duration::from_secs(2)).unwrap_or(Err(Rejected::Closed))
    }
}

enum Counted {
    Credentials,
    Code,
}

struct Limits {
    credentials: VecDeque<Instant>,
    codes: VecDeque<Instant>,
}

impl Limits {
    fn new() -> Self {
        Self { credentials: VecDeque::new(), codes: VecDeque::new() }
    }

    fn check(&mut self, which: Counted) -> Result<(), Rejected> {
        let now = Instant::now();
        let window = Duration::from_secs(600);
        let (queue, max) = match which {
            Counted::Credentials => (&mut self.credentials, 3),
            Counted::Code => (&mut self.codes, 5),
        };
        while let Some(front) = queue.front() {
            if now.duration_since(*front) >= window {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= max {
            let wait = window.saturating_sub(now.duration_since(*queue.front().unwrap()));
            return Err(Rejected::RateLimited { retry_after_ms: wait.as_millis() as u64 });
        }
        queue.push_back(now);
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
    let account = effects.inspect_account(&store);
    let effects = Arc::new(effects);
    let phase = if account == AccountState::Unreadable {
        SetupPhase::Failed { kind: FailureKind::UnreadableAccount, message: None }
    } else {
        SetupPhase::Idle
    };
    let initial = AccountSnapshot {
        availability: Availability::Available,
        backend,
        account,
        apple_id: None,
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
            SetupPhase::Failed { kind: FailureKind::UnreadableAccount, message: None }
        } else {
            SetupPhase::Idle
        },
        apple_id: None,
        attempt: None,
        limits: Limits::new(),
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
    attempt: Option<AttemptCtx>,
    limits: Limits,
}

impl<E: Effects> Actor<E> {
    fn publish(&mut self) {
        self.shared.lock().expect("account snapshot lock").snapshot = AccountSnapshot {
            availability: Availability::Available,
            backend: self.backend,
            account: self.account,
            apple_id: self.apple_id.clone(),
            phase: self.phase.clone(),
        };
        let snap = self.shared.lock().expect("account snapshot lock").snapshot.clone();
        let _ = self.watch.send(snap);
    }

    fn set_phase(&mut self, phase: SetupPhase) {
        self.phase = phase;
        self.publish();
    }

    fn fail(&mut self, failure: Failure) {
        self.apple_id = None;
        if let Some(ctx) = self.attempt.take() {
            self.effects.cleanup(&ctx);
        }
        let _ = self.store.discard_staging();
        self.set_phase(SetupPhase::Failed { kind: failure.kind, message: failure.message });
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
                        self.fail(Failure::new(FailureKind::BadHardwareCode));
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
        // Clean up any previous failed attempt before beginning a new one.
        if let Some(ctx) = self.attempt.take() {
            self.effects.cleanup(&ctx);
        }
        if let Err(e) = self.store.begin(mode) {
            self.set_phase(SetupPhase::Failed {
                kind: FailureKind::Storage,
                message: Some(e.to_string()),
            });
            return Ok(());
        }
        let ctx = AttemptCtx::new(self.store.data_dir().to_path_buf(), self.store.staging(), mode);
        if let Err(failure) = self.effects.prepare(&ctx) {
            let _ = self.store.discard_staging();
            self.set_phase(SetupPhase::Failed { kind: failure.kind, message: failure.message });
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
        self.set_phase(SetupPhase::Idle);
    }

    async fn run_login(
        &mut self,
        fut: impl Future<Output = Result<LoginOutcome, Failure>> + Send,
    ) {
        let end = self.await_effect(Box::pin(fut)).await;
        match end {
            EffectEnd::Cancelled => {}
            EffectEnd::Failed(f) => self.fail(f),
            EffectEnd::Done(outcome) => match outcome {
                LoginOutcome::DeviceCode => self.set_phase(SetupPhase::AwaitingDeviceCode),
                LoginOutcome::SmsCode => self.set_phase(SetupPhase::AwaitingSmsCode),
                LoginOutcome::SmsChoice(phones) => {
                    self.set_phase(SetupPhase::AwaitingPhoneChoice { phones })
                }
                LoginOutcome::Done => self.run_register().await,
            },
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
                        });
                    }
                }
            }
        }
    }
}
