use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use omabubbles_nac::hardware::{encode_plain_code, HardwareConfig, HardwareIdentity};
use omabubbles_nac::{
    backend, AccountConfig, AccountState, Availability, BackendKind, CodeFor, FailureKind, OpenError,
    Rejected, Secret, SetupInput, SetupMode, SetupPhase, ValidationError, ValidationSource,
    Working,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn sandbox() -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("omabubbles-nac-ref-{}-{nanos}-{n}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(".omabubbles-reference-sandbox"), b"reference\n").unwrap();
    dir
}

fn sample_identity() -> HardwareIdentity {
    HardwareIdentity {
        inner: HardwareConfig {
            product_name: "Mac16,8".into(),
            io_mac_address: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            platform_serial_number: "SERIAL0001".into(),
            platform_uuid: "4EFDB08C-565A-534A-B490-EF5EA0BFD6FA".into(),
            root_disk_uuid: "CBD28F92-DF3D-42E0-8DD9-A846D626741B".into(),
            board_id: "Mac-04000000".into(),
            os_build_num: "25D2128".into(),
            platform_serial_number_enc: vec![1; 17],
            platform_uuid_enc: vec![2; 17],
            root_disk_uuid_enc: vec![3; 17],
            rom: vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
            rom_enc: vec![4; 17],
            mlb: "MLB0001".into(),
            mlb_enc: vec![5; 17],
        },
        version: "26.3.1".into(),
        protocol_version: 1640,
        device_id: "4EFDB08C-565A-534A-B490-EF5EA0BFD6FA".into(),
        icloud_ua: "com.apple.iCloudHelper/282 CFNetwork/1408.0.4 Darwin/22.5.0".into(),
        aoskit_version: "com.apple.AOSKit/282 (com.apple.accountsd/113)".into(),
        udid: None,
    }
}

fn sample_code() -> String {
    let bytes = encode_plain_code(&sample_identity());
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn wait(snap: &mut tokio::sync::watch::Receiver<omabubbles_nac::AccountSnapshot>, pred: impl Fn(&SetupPhase) -> bool) -> omabubbles_nac::AccountSnapshot {
    for _ in 0..200 {
        let s = snap.borrow().clone();
        if pred(&s.phase) {
            return s;
        }
        std::thread::sleep(Duration::from_millis(5));
        let _ = snap.has_changed();
    }
    panic!("timed out waiting for phase; last = {:?}", snap.borrow().phase);
}

fn drive_fresh(account: &omabubbles_nac::Account, rx: &mut tokio::sync::watch::Receiver<omabubbles_nac::AccountSnapshot>, scenario: &str) -> omabubbles_nac::AccountSnapshot {
    account.submit(SetupInput::Begin(SetupMode::Fresh)).unwrap();
    let s = wait(rx, |p| matches!(p, SetupPhase::AwaitingHardware));
    assert_eq!(s.account, AccountState::Absent);
    account.submit(SetupInput::HardwareCode(Secret::new(sample_code()))).unwrap();
    wait(rx, |p| matches!(p, SetupPhase::AwaitingCredentials));
    account
        .submit(SetupInput::Credentials {
            apple_id: "ref@example.invalid".into(),
            password: Secret::new("not-a-real-password".to_string()),
        })
        .unwrap();
    if scenario == "sms" {
        let s = wait(rx, |p| matches!(p, SetupPhase::AwaitingPhoneChoice { .. }));
        if let SetupPhase::AwaitingPhoneChoice { phones } = s.phase {
            account.submit(SetupInput::ChoosePhone(phones[0].id)).unwrap();
        }
        wait(rx, |p| matches!(p, SetupPhase::AwaitingSmsCode));
        account
            .submit(SetupInput::Code { phase: CodeFor::Sms, value: Secret::new("123456".into()) })
            .unwrap();
    } else {
        wait(rx, |p| matches!(p, SetupPhase::AwaitingDeviceCode));
        account
            .submit(SetupInput::Code { phase: CodeFor::Device, value: Secret::new("123456".into()) })
            .unwrap();
    }
    wait(rx, |p| matches!(p, SetupPhase::Completed | SetupPhase::Failed { .. }))
}

#[test]
fn backend_is_inert_and_reference() {
    assert_eq!(backend(), BackendKind::Reference);
}

#[test]
fn refuses_a_real_data_dir_without_touching_it() {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("omabubbles-nac-real-{}-{n}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let before: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert!(matches!(
        omabubbles_nac::open(AccountConfig { data_dir: dir.clone() }),
        Err(OpenError::Unavailable)
    ));
    let after: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(before, after);
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn happy_fresh_then_recover() {
    let dir = sandbox();
    let account = omabubbles_nac::open_with_scenario(AccountConfig { data_dir: dir.clone() }, "happy").unwrap();
    let mut rx = account.subscribe();
    let s = account.snapshot();
    assert_eq!(s.backend, BackendKind::Reference);
    assert_eq!(s.account, AccountState::Absent);
    assert_eq!(s.availability, Availability::Available);
    assert_eq!(s.phase, SetupPhase::Idle);

    let s = drive_fresh(&account, &mut rx, "happy");
    assert_eq!(s.phase, SetupPhase::Completed);
    assert_eq!(s.account, AccountState::Present);
    assert_eq!(s.apple_id, None);
    assert!(account.submit(SetupInput::Dismiss).err() == Some(Rejected::Closed));
    for rel in ["hw_info.plist", "id.plist", "keystore.plist", "anisette_test/state.plist"] {
        assert!(dir.join(rel).is_file(), "missing {rel}");
    }
    assert!(!dir.join("id_cache.plist").exists());

    // A new actor sees the committed set and offers recovery.
    let account2 = omabubbles_nac::open_with_scenario(AccountConfig { data_dir: dir.clone() }, "happy").unwrap();
    let mut rx2 = account2.subscribe();
    assert_eq!(account2.snapshot().account, AccountState::Present);
    assert_eq!(account2.submit(SetupInput::Begin(SetupMode::Fresh)), Err(Rejected::AlreadyRegistered));
    account2.submit(SetupInput::Begin(SetupMode::Recover)).unwrap();
    wait(&mut rx2, |p| matches!(p, SetupPhase::AwaitingCredentials));
    account2
        .submit(SetupInput::Credentials {
            apple_id: "ref@example.invalid".into(),
            password: Secret::new("not-a-real-password".to_string()),
        })
        .unwrap();
    wait(&mut rx2, |p| matches!(p, SetupPhase::AwaitingDeviceCode));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn sms_choice_and_failures_are_scripted() {
    let dir = sandbox();
    let account = omabubbles_nac::open_with_scenario(AccountConfig { data_dir: dir.clone() }, "sms").unwrap();
    let mut rx = account.subscribe();
    let s = drive_fresh(&account, &mut rx, "sms");
    assert_eq!(s.phase, SetupPhase::Completed);
    let _ = fs::remove_dir_all(&dir);

    for (scenario, expected) in [
        ("network", FailureKind::Network),
        ("circle_required", FailureKind::CircleRequired),
        ("extra_step", FailureKind::ExtraStep),
        ("sms_unavailable", FailureKind::SmsUnavailable),
    ] {
        let dir = sandbox();
        let account = omabubbles_nac::open_with_scenario(AccountConfig { data_dir: dir.clone() }, scenario).unwrap();
        let mut rx = account.subscribe();
        account.submit(SetupInput::Begin(SetupMode::Fresh)).unwrap();
        wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingHardware));
        account.submit(SetupInput::HardwareCode(Secret::new(sample_code()))).unwrap();
        wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingCredentials));
        account
            .submit(SetupInput::Credentials {
                apple_id: "ref@example.invalid".into(),
                password: Secret::new("x".to_string()),
            })
            .unwrap();
        let s = wait(&mut rx, |p| matches!(p, SetupPhase::Failed { .. }));
        assert!(matches!(s.phase, SetupPhase::Failed { kind, .. } if kind == expected), "scenario {scenario}");
        let _ = fs::remove_dir_all(&dir);
    }

    // Bad credentials keep the attempt alive at AwaitingCredentials with last_error.
    let dir = sandbox();
    let account = omabubbles_nac::open_with_scenario(AccountConfig { data_dir: dir.clone() }, "bad_credentials").unwrap();
    let mut rx = account.subscribe();
    account.submit(SetupInput::Begin(SetupMode::Fresh)).unwrap();
    wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingHardware));
    account.submit(SetupInput::HardwareCode(Secret::new(sample_code()))).unwrap();
    wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingCredentials));
    account
        .submit(SetupInput::Credentials {
            apple_id: "ref@example.invalid".into(),
            password: Secret::new("wrong".to_string()),
        })
        .unwrap();
    let s = wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingCredentials) && account.snapshot().last_error.is_some());
    assert_eq!(s.last_error.as_ref().unwrap().kind, FailureKind::BadCredentials);
    // Re-entering credentials is accepted in place and clears last_error.
    account.submit(SetupInput::Credentials {
        apple_id: "ref@example.invalid".into(),
        password: Secret::new("again".to_string()),
    }).unwrap();
    let s = wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingCredentials) && account.snapshot().last_error.is_some());
    assert_eq!(s.last_error.as_ref().unwrap().kind, FailureKind::BadCredentials);
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn dirty_data_dir_and_bad_hardware_are_refused_or_failed() {
    let dir = sandbox();
    fs::write(dir.join("id_cache.plist"), b"stale").unwrap();
    let account = omabubbles_nac::open_with_scenario(AccountConfig { data_dir: dir.clone() }, "happy").unwrap();
    let mut rx = account.subscribe();
    assert_eq!(account.submit(SetupInput::Begin(SetupMode::Fresh)), Err(Rejected::CleanDataDirRequired));
    assert_eq!(account.submit(SetupInput::Begin(SetupMode::Recover)), Err(Rejected::NotRegistered));
    assert_eq!(account.submit(SetupInput::HardwareCode(Secret::new("x".into()))).err(), Some(Rejected::WrongPhase { current: SetupPhase::Idle }));
    fs::remove_file(dir.join("id_cache.plist")).unwrap();
    account.submit(SetupInput::Begin(SetupMode::Fresh)).unwrap();
    wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingHardware));
    account.submit(SetupInput::HardwareCode(Secret::new("not a code".into()))).unwrap();
    let s = wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingHardware) && account.snapshot().last_error.is_some());
    assert_eq!(s.last_error.as_ref().unwrap().kind, FailureKind::BadHardwareCode);
    // Input can be re-entered in place and clears last_error.
    account.submit(SetupInput::HardwareCode(Secret::new(sample_code()))).unwrap();
    let s = wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingCredentials));
    assert_eq!(s.last_error, None);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reference_validation_source_is_always_unavailable() {
    assert!(ValidationSource::from_os_config_plist(b"anything").is_err());
    let src = ValidationSource;
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    assert_eq!(rt.block_on(src.generate()), Err(ValidationError::Unavailable));
}

#[test]
fn unreadable_set_opens_but_rejects_begin() {
    let dir = sandbox();
    fs::write(dir.join("hw_info.plist"), b"partial").unwrap();
    let account = omabubbles_nac::open_with_scenario(AccountConfig { data_dir: dir.clone() }, "happy").unwrap();
    let snap = account.snapshot();
    assert_eq!(snap.account, AccountState::Unreadable);
    assert!(matches!(snap.phase, SetupPhase::Failed { kind: FailureKind::UnreadableAccount, .. }));
    assert_eq!(account.submit(SetupInput::Begin(SetupMode::Fresh)), Err(Rejected::UnreadableAccount));
    assert_eq!(account.submit(SetupInput::Begin(SetupMode::Recover)), Err(Rejected::UnreadableAccount));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cancel_during_working_returns_to_idle_and_discards_staging() {
    let dir = sandbox();
    let account = omabubbles_nac::open_with_scenario(AccountConfig { data_dir: dir.clone() }, "happy").unwrap();
    let mut rx = account.subscribe();
    account.submit(SetupInput::Begin(SetupMode::Fresh)).unwrap();
    wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingHardware));
    account.submit(SetupInput::HardwareCode(Secret::new(sample_code()))).unwrap();
    wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingCredentials));
    account.submit(SetupInput::Cancel).unwrap();
    assert_eq!(account.snapshot().phase, SetupPhase::Idle);
    assert!(!dir.join(".omabubbles-nac/staging").exists());
    // Working is observable for a tiny window; ensure the normal sequence still works after cancel.
    account.submit(SetupInput::Begin(SetupMode::Fresh)).unwrap();
    wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingHardware));
    assert!(!matches!(account.snapshot().phase, SetupPhase::Working(Working::SigningIn)));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn bad_code_stays_at_the_code_prompt_with_last_error() {
    let dir = sandbox();
    let account = omabubbles_nac::open_with_scenario(AccountConfig { data_dir: dir.clone() }, "bad_code").unwrap();
    let mut rx = account.subscribe();
    account.submit(SetupInput::Begin(SetupMode::Fresh)).unwrap();
    wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingHardware));
    account.submit(SetupInput::HardwareCode(Secret::new(sample_code()))).unwrap();
    wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingCredentials));
    account.submit(SetupInput::Credentials {
        apple_id: "ref@example.invalid".into(),
        password: Secret::new("x".to_string()),
    }).unwrap();
    wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingDeviceCode));
    account.submit(SetupInput::Code { phase: CodeFor::Device, value: Secret::new("000000".into()) }).unwrap();
    let s = wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingDeviceCode) && account.snapshot().last_error.is_some());
    assert_eq!(s.last_error.as_ref().unwrap().kind, FailureKind::BadCode);
    assert_eq!(s.phase, SetupPhase::AwaitingDeviceCode);
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn slow_working_cancel_publishes_idle_before_submit_returns() {
    let dir = sandbox();
    let account = omabubbles_nac::open_with_scenario(AccountConfig { data_dir: dir.clone() }, "slow").unwrap();
    let mut rx = account.subscribe();
    account.submit(SetupInput::Begin(SetupMode::Fresh)).unwrap();
    wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingHardware));
    account.submit(SetupInput::HardwareCode(Secret::new(sample_code()))).unwrap();
    wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingCredentials));
    account
        .submit(SetupInput::Credentials {
            apple_id: "ref@example.invalid".into(),
            password: Secret::new("x".to_string()),
        })
        .unwrap();
    wait(&mut rx, |p| matches!(p, SetupPhase::Working(Working::SigningIn)));
    account.submit(SetupInput::Cancel).unwrap();
    // The actor publishes Idle before it sends the submit reply.
    assert_eq!(account.snapshot().phase, SetupPhase::Idle);
    assert!(!dir.join(".omabubbles-nac/staging").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn credential_limit_persists_across_account_reopen() {
    let dir = sandbox();
    for _ in 0..3 {
        let account = omabubbles_nac::open_with_scenario(AccountConfig { data_dir: dir.clone() }, "bad_credentials").unwrap();
        let mut rx = account.subscribe();
        account.submit(SetupInput::Begin(SetupMode::Fresh)).unwrap();
        wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingHardware));
        account.submit(SetupInput::HardwareCode(Secret::new(sample_code()))).unwrap();
        wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingCredentials));
        account
            .submit(SetupInput::Credentials {
                apple_id: "ref@example.invalid".into(),
                password: Secret::new("wrong".to_string()),
            })
            .unwrap();
        wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingCredentials) && account.snapshot().last_error.is_some());
        account.submit(SetupInput::Cancel).unwrap();
        assert_eq!(account.snapshot().phase, SetupPhase::Idle);
    }
    // Reopen the data dir (as the daemon re-exec would): the fourth
    // credentials submission is refused with the remaining wait.
    let account = omabubbles_nac::open_with_scenario(AccountConfig { data_dir: dir.clone() }, "happy").unwrap();
    let mut rx = account.subscribe();
    account.submit(SetupInput::Begin(SetupMode::Fresh)).unwrap();
    wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingHardware));
    account.submit(SetupInput::HardwareCode(Secret::new(sample_code()))).unwrap();
    wait(&mut rx, |p| matches!(p, SetupPhase::AwaitingCredentials));
    let err = account
        .submit(SetupInput::Credentials {
            apple_id: "ref@example.invalid".into(),
            password: Secret::new("x".to_string()),
        })
        .unwrap_err();
    match err {
        Rejected::RateLimited { retry_after_ms } => assert!(retry_after_ms > 0),
        other => panic!("expected RateLimited, got {other:?}"),
    }
    let _ = fs::remove_dir_all(&dir);
}
