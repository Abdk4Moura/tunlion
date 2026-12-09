//! tunlion-fido: one WebAuthn ceremony with a security key (USB) or a phone
//! (hybrid: QR plus Bluetooth), for tunlion's roaming owner keys.
//!
//! Protocol (the CLI owns every word the person reads):
//! - stdin, first line: the request, a JSON object (see `Request`). Later
//!   lines: a PIN, one per `pin_needed` event. A PIN never travels in argv or
//!   the environment.
//! - stdout: JSON lines. Events `{"event": ...}` while the ceremony runs, then
//!   one result line `{"ok": true, ...}` or `{"ok": false, "reason": ...}`.
//! - Ending the process (SIGTERM, or stdin closed while a PIN is awaited)
//!   cancels the ceremony.
//!
//! Nothing here decides whether an assertion is good: the CLI verifies every
//! byte it returns with the fleet's verifier before anything is recorded.

use std::io::BufRead as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use libwebauthn::ops::webauthn::{
    GetAssertionRequest, MakeCredentialRequest, OriginValidation, RequestOrigin, RequestSettings,
};
use libwebauthn::pin::PinNotSetReason;
use libwebauthn::proto::CtapError;
use libwebauthn::transport::hid::channel::HidChannelHandle;
use libwebauthn::transport::hid::{list_devices, HidDevice};
use libwebauthn::transport::hybrid::channel::{HybridUxUpdate, PxpUpdate};
use libwebauthn::transport::hybrid::qr_code_device::{PxpQrCodeDevice, PxpTransports, QrCodeOperationHint};
use libwebauthn::transport::{Channel as _, ChannelSettings, Device};
use libwebauthn::webauthn::{WebAuthn, WebAuthnError};
use libwebauthn::UvUpdate;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::{mpsc, watch, Mutex};

#[derive(Deserialize)]
struct Request {
    /// "create" or "assert".
    op: String,
    rp_id: String,
    origin: String,
    /// base64url, no padding.
    challenge: String,
    /// "usb" or "phone".
    transport: String,
    /// "required" or "discouraged".
    uv: String,
    timeout_ms: u64,
    /// create only: base64url, no padding.
    #[serde(default)]
    user_id: String,
}

fn say(v: Value) {
    println!("{v}");
}

fn fail(reason: &str, detail: &str) -> ! {
    say(json!({"ok": false, "reason": reason, "detail": detail}));
    std::process::exit(1);
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The open security key channel's handle, kept so Esc can send
/// CTAPHID_CANCEL explicitly before the channel is dropped (which sends it
/// again), as the key-only ceremony always did.
type KeyHandle = Arc<std::sync::Mutex<Option<HidChannelHandle>>>;

fn keep_handle(slot: &KeyHandle, h: HidChannelHandle) {
    if let Ok(mut s) = slot.lock() {
        *s = Some(h);
    }
}

/// The PINs the CLI sends, one per line after the request.
type Pins = std::sync::Arc<Mutex<mpsc::UnboundedReceiver<String>>>;

async fn on_uv(update: UvUpdate, pins: &Pins) {
    match update {
        UvUpdate::PresenceRequired => say(json!({"event": "touch"})),
        UvUpdate::UvRetry { attempts_left } => say(json!({"event": "uv_retry", "retries": attempts_left})),
        UvUpdate::PinRequired(req) => {
            say(json!({"event": "pin_needed", "retries": req.attempts_left}));
            match pins.lock().await.recv().await {
                Some(pin) => {
                    let _ = req.send_pin(&pin);
                }
                None => fail("cancelled", "no PIN given"),
            }
        }
        UvUpdate::PinNotSet(u) => {
            let what = match u.reason {
                PinNotSetReason::PinNotSet => "pin_not_set",
                _ => "pin_change_required",
            };
            fail(what, "the security key has no usable PIN");
        }
    }
}

fn reason_of<E: std::fmt::Display>(e: &WebAuthnError<E>) -> &'static str {
    match e {
        WebAuthnError::Ctap(c) => match c {
            CtapError::NoCredentials | CtapError::InvalidCredential => "no_credentials",
            CtapError::KeyStoreFull => "no_room",
            CtapError::UnsupportedAlgorithm | CtapError::UnsupportedOption | CtapError::UnsupportedExtension => "unsupported",
            CtapError::UserActionTimeout | CtapError::ActionTimeout | CtapError::Timeout => "timeout",
            CtapError::KeepAliveCancel => "cancelled",
            CtapError::OperationDenied | CtapError::NotAllowed => "declined",
            CtapError::PINInvalid => "pin_wrong",
            CtapError::PINBlocked | CtapError::PINAuthBlocked | CtapError::UvBlocked => "pin_blocked",
            CtapError::PINNotSet => "pin_not_set",
            _ => "failed",
        },
        _ => "failed",
    }
}

fn origin_and_settings(req: &Request) -> (RequestOrigin, RequestSettings<'static>) {
    let origin: RequestOrigin = req
        .origin
        .as_str()
        .try_into()
        .unwrap_or_else(|_| fail("bad_request", "origin"));
    // The CLI fixes the origin to https://<rp id>; there is no web page to
    // check it against.
    (origin, RequestSettings { origin: OriginValidation::Trust })
}

/// `cred_protect`: ask a security key for credProtect level 3. A phone is
/// not asked: it verifies the person itself on every use, and a phone that
/// does not offer the extension would refuse the whole request.
fn create_json(req: &Request, cred_protect: bool) -> String {
    json!({
        "rp": {"id": req.rp_id, "name": "tunlion"},
        "user": {"id": req.user_id, "name": "tunlion owner", "displayName": "tunlion owner"},
        "challenge": req.challenge,
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
        "timeout": req.timeout_ms,
        "authenticatorSelection": {"residentKey": "required", "userVerification": req.uv},
        "attestation": "none",
        "extensions": if cred_protect && req.uv == "required" {
            json!({"credProtect": {"policy": "userVerificationRequired", "enforcePolicy": true}})
        } else {
            json!({})
        },
    })
    .to_string()
}

fn assert_json(req: &Request) -> String {
    json!({
        "challenge": req.challenge,
        "timeout": req.timeout_ms,
        "rpId": req.rp_id,
        "userVerification": req.uv,
        "allowCredentials": [],
    })
    .to_string()
}

/// x and y of a COSE EC2 P-256 ES256 key, or why not.
fn cose_xy(cose: &[u8]) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    use serde_cbor_2::Value as C;
    let C::Map(m) = serde_cbor_2::from_slice::<C>(cose).map_err(|_| "key is not CBOR")? else {
        return Err("key is not a map");
    };
    let get = |k: i128| m.get(&C::Integer(k));
    if get(1) != Some(&C::Integer(2)) || get(3) != Some(&C::Integer(-7)) || get(-1) != Some(&C::Integer(1)) {
        return Err("key is not ES256 P-256");
    }
    match (get(-2), get(-3)) {
        (Some(C::Bytes(x)), Some(C::Bytes(y))) if x.len() == 32 && y.len() == 32 => Ok((x.clone(), y.clone())),
        _ => Err("key has no coordinates"),
    }
}

/// A ceremony's end: the result line, or a reason and a detail.
type Res = Result<Value, (&'static str, String)>;

/// Run the ceremony on a connected channel; the result line, not printed.
macro_rules! ceremony {
    ($channel:expr, $req:expr, $transport:expr) => {{
        let channel = &mut $channel;
        let req = $req;
        let (origin, settings) = origin_and_settings(req);
        let res: Res = if req.op == "create" {
            match MakeCredentialRequest::prepare(&origin, &create_json(req, $transport == "usb"), &settings).await {
                Err(e) => Err(("bad_request", format!("{e:?}"))),
                Ok(mc) => match channel.webauthn_make_credential(&mc).await {
                    Ok(r) => {
                        let ad = &r.authenticator_data;
                        match &ad.attested_credential {
                            None => Err(("failed", "no new credential".to_string())),
                            // Refuse early what the CLI would refuse; the CLI
                            // reads the key from the authenticator data itself.
                            Some(cred) => match cose_xy(&cred.credential_public_key) {
                                Err(e) => Err(("unsupported", e.to_string())),
                                Ok(_) => {
                                    let raw = ad.raw.clone().unwrap_or_default();
                                    Ok(json!({"ok": true, "transport": $transport, "auth_data": b64(&raw)}))
                                }
                            },
                        }
                    }
                    Err(e) => Err((reason_of(&e), e.to_string())),
                },
            }
        } else {
            match GetAssertionRequest::prepare(&origin, &assert_json(req), &settings).await {
                Err(e) => Err(("bad_request", format!("{e:?}"))),
                Ok(ga) => match channel.webauthn_get_assertion(&ga).await {
                    Ok(r) => {
                        let list: Vec<Value> = r
                            .assertions
                            .iter()
                            .map(|a| {
                                json!({"auth_data": b64(&a.authenticator_data.raw.clone().unwrap_or_default()),
                                    "signature": b64(&a.signature),
                                    "user_id": a.user.as_ref().map(|u| b64(&u.id))})
                            })
                            .collect();
                        Ok(json!({"ok": true, "transport": $transport,
                            "client_data_json": b64(ga.client_data_json().as_bytes()), "assertions": list}))
                    }
                    Err(e) => Err((reason_of(&e), e.to_string())),
                },
            }
        };
        res
    }};
}

/// A reason from the phone's side, so the CLI can say where it happened:
/// `declined` becomes `phone_declined`, and so on.
fn from_phone(reason: &'static str) -> &'static str {
    match reason {
        "declined" | "cancelled" => "phone_declined",
        "timeout" => "phone_timeout",
        "no_credentials" => "phone_no_credentials",
        "unsupported" => "phone_unsupported",
        "bad_request" => "bad_request",
        _ => "phone_failed",
    }
}

/// The security key side, first half: wait for a key to be plugged in
/// (saying so once), then, when a phone is offered too, for a touch that
/// selects it (CTAP 2.1 selection, as browsers do), so a key that stays
/// plugged in does not win the race by being there. With no phone offered
/// the key is taken as found, and the ceremony asks for its touch. Dropping
/// this future (the phone answered first, or Esc) drops the channel, which
/// sends CTAPHID_CANCEL.
async fn select_key(phone: watch::Receiver<Option<bool>>, slot: KeyHandle) -> Result<HidDevice, (&'static str, String)> {
    let mut said = false;
    let mut device = loop {
        let found = list_devices().await.unwrap_or_default();
        if let Some(d) = found.into_iter().next() {
            break d;
        }
        if !said {
            say(json!({"event": "waiting_for_key"}));
            said = true;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    if !phone_offered(phone).await {
        return Ok(device);
    }
    {
        let mut channel = device.channel(ChannelSettings::default()).await.map_err(|e| ("failed", e.to_string()))?;
        keep_handle(&slot, channel.get_handle());
        say(json!({"event": "touch"}));
        loop {
            // The key's own selection window; it is asked again until the
            // race ends.
            match channel.blink_and_wait_for_user_presence(KEY_SELECTION_WINDOW).await {
                Ok(true) => break,
                Ok(false) => tokio::time::sleep(Duration::from_millis(300)).await,
                Err(e) => return Err(("failed", e.to_string())),
            }
        }
    }
    Ok(device)
}

/// How long one selection request waits for a touch before it is repeated.
const KEY_SELECTION_WINDOW: Duration = Duration::from_secs(30);

/// Once a phone has connected, its ceremony ends after this long whatever
/// libwebauthn's per-message timeouts allow.
const PHONE_CAP: Duration = Duration::from_secs(120);

/// Whether the phone side offers a phone: waits for its decision (the
/// Bluetooth check), which is quick except for macOS's first permission
/// prompt. A phone side that ended without deciding offers none.
async fn phone_offered(mut phone: watch::Receiver<Option<bool>>) -> bool {
    loop {
        if let Some(offered) = *phone.borrow() {
            return offered;
        }
        if phone.changed().await.is_err() {
            return false;
        }
    }
}

/// The security key side, second half: the ceremony on the selected key.
async fn run_key(mut device: HidDevice, req: &Request, pins: Pins, slot: KeyHandle) -> Res {
    let mut channel = device.channel(ChannelSettings::default()).await.map_err(|e| ("failed", e.to_string()))?;
    keep_handle(&slot, channel.get_handle());
    let mut ux = channel.get_ux_update_receiver();
    tokio::spawn(async move {
        while let Ok(u) = ux.recv().await {
            on_uv(u, &pins).await;
        }
    });
    ceremony!(channel, req, "usb")
}

/// Whether a phone can be offered: a Bluetooth adapter that is on and that
/// this process may use. Read through the same btleplug libwebauthn uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bluetooth {
    Usable,
    /// No adapter, or no Bluetooth service at all.
    Absent,
    Off,
    /// macOS: the person declined Bluetooth for the terminal app.
    Denied,
}

async fn bluetooth() -> Bluetooth {
    use btleplug::api::{Central as _, CentralState, Manager as _};
    let denied = |e: &btleplug::Error| matches!(e, btleplug::Error::PermissionDenied);
    let manager = match btleplug::platform::Manager::new().await {
        Ok(m) => m,
        Err(e) if denied(&e) => return Bluetooth::Denied,
        Err(_) => return Bluetooth::Absent,
    };
    let adapter = match manager.adapters().await {
        Ok(list) => match list.into_iter().next() {
            Some(a) => a,
            None => return Bluetooth::Absent,
        },
        Err(e) if denied(&e) => return Bluetooth::Denied,
        Err(_) => return Bluetooth::Absent,
    };
    match adapter.adapter_state().await {
        Ok(CentralState::PoweredOff) => Bluetooth::Off,
        // Unknown: try, the scan says the rest.
        _ => Bluetooth::Usable,
    }
}

/// How the phone side ended before a ceremony could run on it. Then only
/// the security key is offered, and the race goes on without the phone.
enum PhoneOut {
    Done(Res),
    Unavailable,
}

/// The phone side: when Bluetooth is usable, show the QR code (as an event;
/// the CLI draws it), wait for the phone's proximity advert and tunnel, then
/// run the ceremony on it. `required`: the request asked for the phone only,
/// so a phone that cannot be offered is the result.
async fn phone_side(req: &Request, required: bool, engaged: &Arc<AtomicBool>, decided: &watch::Sender<Option<bool>>) -> PhoneOut {
    // Said before Bluetooth is touched: on macOS a terminal app that may not
    // ask for Bluetooth gets this process killed right here, and the CLI,
    // seeing the probe never end, runs the security key alone.
    say(json!({"event": "bluetooth_probe"}));
    let state = bluetooth().await;
    if state == Bluetooth::Absent {
        say(json!({"event": "no_bluetooth"}));
    }
    match state {
        Bluetooth::Usable => {}
        other => {
            let (event, reason) = match other {
                Bluetooth::Off => ("bluetooth_off", "bluetooth_off"),
                Bluetooth::Denied => ("bluetooth_denied", "bluetooth_denied"),
                _ => ("no_bluetooth", "no_bluetooth"),
            };
            if required {
                return PhoneOut::Done(Err((reason, "Bluetooth is not usable".to_string())));
            }
            // No adapter: the security key alone, without a word (the
            // event only ends the probe). Off or denied: the CLI says how to
            // get the phone back.
            if other != Bluetooth::Absent {
                say(json!({"event": event}));
            }
            let _ = decided.send(Some(false));
            return PhoneOut::Unavailable;
        }
    }
    let hint = if req.op == "create" { QrCodeOperationHint::MakeCredential } else { QrCodeOperationHint::GetAssertionRequest };
    let mut device = match PxpQrCodeDevice::new_transient(hint, PxpTransports::CloudAssistedOrLocal) {
        Ok(d) => d,
        Err(e) => {
            if required {
                return PhoneOut::Done(Err(("phone_failed", format!("{e:?}"))));
            }
            say(json!({"event": "phone_error", "detail": format!("{e:?}")}));
            let _ = decided.send(Some(false));
            return PhoneOut::Unavailable;
        }
    };
    say(json!({"event": "qr", "url": device.qr_code.to_string()}));
    let _ = decided.send(Some(true));
    // The channel connects lazily: the scan for the phone's advert and the
    // tunnel run inside the ceremony below, and `Connected` says they are up.
    let mut channel = match device.channel(ChannelSettings::default()).await {
        Ok(c) => c,
        Err(e) => {
            if required {
                return PhoneOut::Done(Err(("phone_failed", format!("{e:?}"))));
            }
            say(json!({"event": "phone_error", "detail": format!("{e:?}")}));
            return PhoneOut::Unavailable;
        }
    };
    let connected = Arc::new(tokio::sync::Notify::new());
    // Read after the ceremony, without racing the task below: every update
    // sent before the ceremony returned is in this receiver.
    let mut seen = channel.get_ux_update_receiver();
    let mut ux = channel.get_ux_update_receiver();
    let (on_connect, waiting) = (connected.clone(), engaged.clone());
    tokio::spawn(async move {
        while let Ok(u) = ux.recv().await {
            match u {
                // The phone verifies the person on its own screen; no PIN
                // or touch is asked for here.
                HybridUxUpdate::UvUpdate(_) => {}
                HybridUxUpdate::PxpUpdate(PxpUpdate::Connected) => {
                    // From now on the phone keeps its own window.
                    on_connect.notify_one();
                    waiting.store(true, Ordering::SeqCst);
                    say(json!({"event": "phone_connected"}))
                }
                HybridUxUpdate::PxpUpdate(PxpUpdate::Error(e)) => say(json!({"event": "phone_error", "detail": e.to_string()})),
                HybridUxUpdate::PxpUpdate(_) => {}
            }
        }
    });
    // Once connected, the phone has PHONE_CAP to answer.
    let cap = async {
        connected.notified().await;
        tokio::time::sleep(PHONE_CAP).await;
    };
    let res = tokio::select! {
        r = async { ceremony!(channel, req, "phone") } => r,
        _ = cap => Err(("timeout", "the phone did not answer in time".to_string())),
    };
    channel.close().await;
    let mut was_connected = false;
    loop {
        match seen.try_recv() {
            Ok(HybridUxUpdate::PxpUpdate(PxpUpdate::Connected)) => was_connected = true,
            Ok(_) | Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {}
            Err(_) => break,
        }
    }
    match phone_ending(res, was_connected, required) {
        Some(res) => PhoneOut::Done(res),
        None => {
            say(json!({"event": "phone_error", "detail": "the phone did not connect"}));
            PhoneOut::Unavailable
        }
    }
}

/// What a phone ceremony's end means for the race. A phone that never
/// connected and gave no answer of its own (the scan or the tunnel failed)
/// ends nothing: `None`, the security key is still offered. An answer from
/// the phone (a decline, a timeout it reports, a result), or any end once it
/// connected, is the result, with the phone's reasons. Pure.
fn phone_ending(res: Res, connected: bool, required: bool) -> Option<Res> {
    let answered = match &res {
        Ok(_) => true,
        // "failed": a transport error, not the phone's answer.
        Err((reason, _)) => *reason != "failed",
    };
    if !connected && !answered && !required {
        return None;
    }
    Some(res.map_err(|(r, d)| (from_phone(r), d)))
}

/// Which sides a request runs.
fn sides(transport: &str) -> Option<(bool, bool)> {
    match transport {
        "usb" => Some((true, false)),
        "phone" => Some((false, true)),
        // A security key and a phone at once, as browsers offer them: the
        // first to answer wins and the other is cancelled.
        "any" => Some((true, true)),
        _ => None,
    }
}

/// How the security key side ended before its ceremony, for the race.
type Selected<K> = Result<K, (&'static str, String)>;

/// The race, with each side as a future so it is tested without hardware:
/// `select` resolves when a key is chosen (touched, when a phone is
/// offered), `run` is that key's ceremony, `phone` the whole phone side.
/// - The phone answers first: its result; the key side is dropped.
/// - A key is selected first: the phone side is dropped (its tunnel and scan
///   close) and the key's ceremony is the result.
/// - The key side fails before a selection: it drops out, the phone goes on.
///   Only when no phone is offered either is its error the result.
/// - The phone side cannot offer a phone: the key goes on alone.
async fn race_core<K, S, R, RF, P>(select: S, run: R, phone: P) -> Res
where
    S: std::future::Future<Output = Selected<K>>,
    R: FnOnce(K) -> RF,
    RF: std::future::Future<Output = Res>,
    P: std::future::Future<Output = PhoneOut>,
{
    enum Step<K> {
        Key(Selected<K>),
        Phone(PhoneOut),
    }
    let mut select = Box::pin(select);
    let mut phone = Some(Box::pin(phone));
    let mut key_error: Option<(&'static str, String)> = None;
    loop {
        let (key_live, phone_live) = (key_error.is_none(), phone.is_some());
        // Both futures are dropped when the select ends, before the step is
        // acted on.
        let step = tokio::select! {
            k = &mut select, if key_live => Step::Key(k),
            p = async { phone.as_mut().expect("live").await }, if phone_live => Step::Phone(p),
            else => return Err(("failed", "neither side is left".to_string())),
        };
        match step {
            Step::Key(Ok(key)) => {
                // The person chose the key: the phone side ends now.
                if phone.take().is_some() {
                    say(json!({"event": "key_selected"}));
                }
                return run(key).await;
            }
            Step::Key(Err(e)) => {
                if !phone_live {
                    return Err(e);
                }
                say(json!({"event": "key_error", "detail": e.1.clone()}));
                key_error = Some(e);
            }
            Step::Phone(PhoneOut::Done(res)) => return res,
            Step::Phone(PhoneOut::Unavailable) => {
                phone = None;
                if let Some(e) = key_error.take() {
                    return Err(e);
                }
            }
        }
    }
}

/// Run the sides of a request until one answers (see `race_core`).
async fn race(req: &Request, pins: Pins, engaged: &Arc<AtomicBool>, slot: &KeyHandle) -> Res {
    let Some((usb, phone)) = sides(&req.transport) else {
        return Err(("bad_request", req.transport.clone()));
    };
    let (decided, decision) = watch::channel(if phone { None } else { Some(false) });
    let select = async {
        if usb {
            select_key(decision, slot.clone()).await
        } else {
            std::future::pending::<Selected<HidDevice>>().await
        }
    };
    let run = |device: HidDevice| {
        // A key was chosen: from now on it keeps its own window.
        engaged.store(true, Ordering::SeqCst);
        run_key(device, req, pins, slot.clone())
    };
    let phone_fut = async {
        if !phone {
            return PhoneOut::Unavailable;
        }
        let out = phone_side(req, !usb, engaged, &decided).await;
        // Whatever happened, the key side is not left waiting on a decision.
        if decided.borrow().is_none() {
            let _ = decided.send(Some(false));
        }
        out
    };
    race_core(select, run, phone_fut).await
}

#[tokio::main]
async fn main() {
    // The lock is released before the PIN reader takes stdin.
    let first = {
        let mut first = String::new();
        std::io::stdin().lock().read_line(&mut first).ok();
        first
    };
    if first.trim().is_empty() {
        fail("bad_request", "no request");
    }
    let req: Request = serde_json::from_str(&first).unwrap_or_else(|e| fail("bad_request", &e.to_string()));
    if sides(&req.transport).is_none() {
        fail("bad_request", &req.transport);
    }
    let (pin_tx, pin_rx) = mpsc::unbounded_channel();
    // Stdin closing is the CLI's Esc: the ceremony is cancelled on the key.
    let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            if pin_tx.send(line).is_err() {
                break;
            }
        }
        let _ = eof_tx.send(());
    });
    // Registered before the ceremony starts, so a SIGTERM at any point
    // (the QR on screen, a key not yet plugged in) cancels it cleanly.
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .unwrap_or_else(|_| fail("failed", "no signal handler"));
    let cancelled = async move {
        tokio::select! {
            _ = eof_rx => {}
            _ = term.recv() => {}
        }
    };
    let pins: Pins = std::sync::Arc::new(Mutex::new(pin_rx));
    let deadline = Duration::from_millis(req.timeout_ms);
    // The deadline is for the wait: no key plugged in and no phone
    // connected. A key that was found, or a phone that connected, keeps its
    // own window (a key's touch timeout, the phone's own screen).
    let engaged = Arc::new(AtomicBool::new(false));
    let waited = {
        let engaged = engaged.clone();
        async move {
            tokio::time::sleep(deadline).await;
            if engaged.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
        }
    };
    // The losing side, and on Esc both, are dropped here, before the result
    // is printed: a security key gets CTAPHID_CANCEL, a phone's tunnel and
    // the Bluetooth scan close.
    let slot: KeyHandle = Arc::new(std::sync::Mutex::new(None));
    // Pinned here, not inside the select: on Esc the key's channel is still
    // open while CTAPHID_CANCEL is sent, so the key stops waiting for a touch
    // now rather than at the end of its own window; dropping it afterwards
    // sends it again, and closes a phone's tunnel and scan.
    let mut racing = Box::pin(race(&req, pins, &engaged, &slot));
    let res = tokio::select! {
        r = &mut racing => r,
        _ = waited => Err(("timeout", "no security key and no phone in time".to_string())),
        _ = cancelled => {
            let handle = slot.lock().ok().and_then(|mut s| s.take());
            if let Some(handle) = handle {
                handle.cancel_ongoing_operation().await;
            }
            Err(("cancelled", "cancelled here".to_string()))
        }
    };
    drop(racing);
    match res {
        Ok(v) => say(v),
        Err((reason, detail)) => fail(reason, &detail),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::AtomicUsize;

    fn ok(by: &str) -> Res {
        Ok(json!({"ok": true, "transport": by}))
    }

    /// Counts drops, so a test sees that a losing side was cancelled.
    struct Dropped(Arc<AtomicUsize>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    async fn after<T>(ms: u64, v: T) -> T {
        tokio::time::sleep(Duration::from_millis(ms)).await;
        v
    }

    /// A key that stays plugged in and is never touched does not win: the
    /// phone that answers does.
    #[tokio::test]
    async fn an_untouched_key_does_not_stop_the_phone() {
        let never = std::future::pending::<Selected<u8>>();
        let res = race_core(never, |_| async { ok("usb") }, after(30, PhoneOut::Done(ok("phone")))).await;
        assert_eq!(res.unwrap()["transport"], "phone");
    }

    /// The key failing before it is touched (an error, its own timeout)
    /// drops out of the race; the phone goes on and answers.
    #[tokio::test]
    async fn a_key_error_before_a_touch_leaves_the_phone() {
        let failed = after(5, Err::<u8, _>(("timeout", "the key's window".to_string())));
        let res = race_core(failed, |_| async { ok("usb") }, after(40, PhoneOut::Done(ok("phone")))).await;
        assert_eq!(res.unwrap()["transport"], "phone");
        // And a phone that declines is the result, not the key's error.
        let failed = after(5, Err::<u8, _>(("failed", "gone".to_string())));
        let declined = after(40, PhoneOut::Done(Err(("phone_declined", String::new()))));
        assert_eq!(race_core(failed, |_| async { ok("usb") }, declined).await.unwrap_err().0, "phone_declined");
    }

    /// A touch on the key wins: the phone side is dropped (its tunnel and
    /// scan close) and the key's ceremony is the result.
    #[tokio::test]
    async fn a_touched_key_wins_and_the_phone_is_cancelled() {
        let drops = Arc::new(AtomicUsize::new(0));
        let guard = Dropped(drops.clone());
        let phone = async move {
            let _guard = guard;
            std::future::pending::<PhoneOut>().await
        };
        let res = race_core(after(10, Ok::<u8, _>(1)), |k| async move { assert_eq!(k, 1); ok("usb") }, phone).await;
        assert_eq!(res.unwrap()["transport"], "usb");
        assert_eq!(drops.load(Ordering::SeqCst), 1, "the phone side was dropped");
    }

    /// No phone to offer: the key alone, and its error is the result.
    #[tokio::test]
    async fn without_a_phone_the_key_is_the_result() {
        let res = race_core(after(20, Ok::<u8, _>(1)), |_| async { ok("usb") }, async { PhoneOut::Unavailable }).await;
        assert_eq!(res.unwrap()["transport"], "usb");
        let res = race_core(
            after(20, Err::<u8, _>(("pin_blocked", String::new()))),
            |_| async { ok("usb") },
            async { PhoneOut::Unavailable },
        )
        .await;
        assert_eq!(res.unwrap_err().0, "pin_blocked");
        // The key dropped out first, then the phone could not be offered.
        let res = race_core(
            after(5, Err::<u8, _>(("failed", String::new()))),
            |_| async { ok("usb") },
            after(30, PhoneOut::Unavailable),
        )
        .await;
        assert_eq!(res.unwrap_err().0, "failed");
    }

    /// A phone that never connected and gave no answer of its own leaves the
    /// key offered; its decline, even a quick one, is the result.
    #[test]
    fn a_phone_ending_is_read_from_what_it_said() {
        let transport = || Err(("failed", "tunnel".to_string()));
        assert!(phone_ending(transport(), false, false).is_none());
        assert_eq!(phone_ending(transport(), true, false).unwrap().unwrap_err().0, "phone_failed");
        assert_eq!(phone_ending(transport(), false, true).unwrap().unwrap_err().0, "phone_failed");
        let declined = Err(("declined", String::new()));
        assert_eq!(phone_ending(declined, false, false).unwrap().unwrap_err().0, "phone_declined");
        assert!(phone_ending(ok("phone"), false, false).unwrap().is_ok());
    }

    #[test]
    fn a_request_runs_the_sides_it_names() {
        assert_eq!(sides("usb"), Some((true, false)));
        assert_eq!(sides("phone"), Some((false, true)));
        assert_eq!(sides("any"), Some((true, true)));
        assert_eq!(sides("nfc"), None);
    }

    /// The phone's refusals keep their own names, so the CLI says "on your
    /// phone" and never blames a security key.
    #[test]
    fn the_phone_reasons_name_the_phone() {
        assert_eq!(from_phone("declined"), "phone_declined");
        assert_eq!(from_phone("cancelled"), "phone_declined");
        assert_eq!(from_phone("timeout"), "phone_timeout");
        assert_eq!(from_phone("pin_wrong"), "phone_failed");
    }

    /// A phone is never asked for credProtect; a security key is, when
    /// verification is required.
    #[test]
    fn only_a_security_key_is_asked_for_cred_protect() {
        let req: Request = serde_json::from_str(
            r#"{"op":"create","rp_id":"tunlion.autumated.com","origin":"https://tunlion.autumated.com","challenge":"AA","transport":"any","uv":"required","timeout_ms":1,"user_id":"AA"}"#,
        )
        .unwrap();
        let usb: Value = serde_json::from_str(&create_json(&req, true)).unwrap();
        assert_eq!(usb["extensions"]["credProtect"]["policy"], "userVerificationRequired");
        let phone: Value = serde_json::from_str(&create_json(&req, false)).unwrap();
        assert!(phone["extensions"].get("credProtect").is_none());
        assert_eq!(phone["authenticatorSelection"]["userVerification"], "required");
    }
}
