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
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use libwebauthn::ops::webauthn::{
    GetAssertionRequest, MakeCredentialRequest, OriginValidation, RequestOrigin, RequestSettings,
};
use libwebauthn::pin::PinNotSetReason;
use libwebauthn::proto::CtapError;
use libwebauthn::transport::hid::list_devices;
use libwebauthn::transport::hybrid::channel::{HybridUxUpdate, PxpUpdate};
use libwebauthn::transport::hybrid::is_available;
use libwebauthn::transport::hybrid::qr_code_device::{PxpQrCodeDevice, PxpTransports, QrCodeOperationHint};
use libwebauthn::transport::{Channel as _, ChannelSettings, Device};
use libwebauthn::webauthn::{WebAuthn, WebAuthnError};
use libwebauthn::UvUpdate;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::{mpsc, Mutex};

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

fn create_json(req: &Request) -> String {
    json!({
        "rp": {"id": req.rp_id, "name": "tunlion"},
        "user": {"id": req.user_id, "name": "tunlion owner", "displayName": "tunlion owner"},
        "challenge": req.challenge,
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
        "timeout": req.timeout_ms,
        "authenticatorSelection": {"residentKey": "required", "userVerification": req.uv},
        "attestation": "none",
        "extensions": if req.uv == "required" {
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

/// Run the ceremony on a connected channel and print the result line.
macro_rules! ceremony {
    ($channel:expr, $req:expr, $transport:expr) => {{
        let channel = &mut $channel;
        let req = $req;
        let (origin, settings) = origin_and_settings(req);
        if req.op == "create" {
            let mc = MakeCredentialRequest::prepare(&origin, &create_json(req), &settings)
                .await
                .unwrap_or_else(|e| fail("bad_request", &format!("{e:?}")));
            match channel.webauthn_make_credential(&mc).await {
                Ok(r) => {
                    let ad = &r.authenticator_data;
                    let Some(cred) = &ad.attested_credential else { fail("failed", "no new credential") };
                    // Refuse early what the CLI would refuse; the CLI reads the
                    // key from the authenticator data itself.
                    cose_xy(&cred.credential_public_key).unwrap_or_else(|e| fail("unsupported", e));
                    let raw = ad.raw.clone().unwrap_or_default();
                    say(json!({"ok": true, "transport": $transport, "auth_data": b64(&raw)}));
                }
                Err(e) => fail(reason_of(&e), &e.to_string()),
            }
        } else {
            let ga = GetAssertionRequest::prepare(&origin, &assert_json(req), &settings)
                .await
                .unwrap_or_else(|e| fail("bad_request", &format!("{e:?}")));
            match channel.webauthn_get_assertion(&ga).await {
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
                    say(json!({"ok": true, "transport": $transport,
                        "client_data_json": b64(ga.client_data_json().as_bytes()), "assertions": list}));
                }
                Err(e) => fail(reason_of(&e), &e.to_string()),
            }
        }
    }};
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
    let cancelled = async move {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .unwrap_or_else(|_| fail("failed", "no signal handler"));
        tokio::select! {
            _ = eof_rx => {}
            _ = term.recv() => {}
        }
    };
    let pins: Pins = std::sync::Arc::new(Mutex::new(pin_rx));
    let deadline = Instant::now() + Duration::from_millis(req.timeout_ms);

    match req.transport.as_str() {
        "usb" => {
            // Wait for a key to be plugged in, saying so once.
            let mut device = loop {
                let found = list_devices().await.unwrap_or_default();
                if let Some(d) = found.into_iter().next() {
                    break d;
                }
                if Instant::now() > deadline {
                    fail("timeout", "no security key");
                }
                say(json!({"event": "waiting_for_key"}));
                tokio::time::sleep(Duration::from_millis(500)).await;
            };
            let mut channel = device
                .channel(ChannelSettings::default())
                .await
                .unwrap_or_else(|e| fail("failed", &e.to_string()));
            let mut ux = channel.get_ux_update_receiver();
            let p = pins.clone();
            tokio::spawn(async move {
                while let Ok(u) = ux.recv().await {
                    on_uv(u, &p).await;
                }
            });
            let handle = channel.get_handle();
            let mut was_cancelled = false;
            tokio::select! {
                _ = async { ceremony!(channel, &req, "usb"); } => {}
                _ = cancelled => { was_cancelled = true; }
            }
            if was_cancelled {
                // CTAPHID_CANCEL, so the key stops waiting for a touch now
                // rather than at the end of its own window; dropping the
                // channel sends it again.
                handle.cancel_ongoing_operation().await;
                drop(channel);
                fail("cancelled", "cancelled here");
            }
        }
        "phone" => {
            if !is_available().await {
                fail("no_bluetooth", "no Bluetooth adapter, or it is off");
            }
            let hint = if req.op == "create" { QrCodeOperationHint::MakeCredential } else { QrCodeOperationHint::GetAssertionRequest };
            let mut device = PxpQrCodeDevice::new_transient(hint, PxpTransports::CloudAssistedOrLocal)
                .unwrap_or_else(|e| fail("failed", &format!("{e:?}")));
            say(json!({"event": "qr", "url": device.qr_code.to_string()}));
            let mut channel = device
                .channel(ChannelSettings::default())
                .await
                .unwrap_or_else(|e| fail("failed", &format!("{e:?}")));
            let mut ux = channel.get_ux_update_receiver();
            let p = pins.clone();
            tokio::spawn(async move {
                while let Ok(u) = ux.recv().await {
                    match u {
                        HybridUxUpdate::UvUpdate(u) => on_uv(u, &p).await,
                        HybridUxUpdate::PxpUpdate(PxpUpdate::Connected) => say(json!({"event": "phone_connected"})),
                        HybridUxUpdate::PxpUpdate(PxpUpdate::Error(e)) => say(json!({"event": "phone_error", "detail": e.to_string()})),
                        HybridUxUpdate::PxpUpdate(_) => {}
                    }
                }
            });
            let mut was_cancelled = false;
            tokio::select! {
                _ = async { ceremony!(channel, &req, "phone"); } => {}
                _ = cancelled => { was_cancelled = true; }
            }
            channel.close().await;
            if was_cancelled {
                fail("cancelled", "cancelled here");
            }
        }
        other => fail("bad_request", other),
    }
}
