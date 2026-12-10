//! Join key, my device (option B), for the app: the joining side's "waiting
//! for your approval" state, and the owner phone's cards and answers.
//!
//! The rules are `filament_peerloop::join_mine`: a key join with "one of my
//! devices" joins as a temporary member, then files one device-signed ask for
//! `Enrol { itself }`. The owner's approval is that `Enrol`, signed by this
//! phone's chip key after the person picks the number the joining device
//! shows and touches the sensor ([`crate::owner_key::enrol_device`]). A
//! decline, or a wrong number, is this phone's signed answer. Silence expires.
//! Every sentence comes from the core.

use std::path::Path;

use filament_peerloop::access_store::{device_id, now_utc_secs, parse_hash_id, PersistentAccessStore};
use filament_peerloop::join_mine::{self as jm, words, AskState};
use filament_peerloop::owner_ask::{bridged, engine_of};

use crate::owner_key::OwnerSigner;
use crate::CoreError;

/// The joiner's choice at join time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum CoreJoinAs {
    /// A temporary member, as a join key always made. The default.
    Temporary,
    /// One of the owner's devices: joins as a temporary member, then asks the
    /// owner, who approves it on one of their devices. Never without that.
    Mine,
}

/// Where this device's ask to be one of the owner's devices stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum JoinApprovalState {
    /// Waiting for the owner. Show `number` and `device_short` large.
    Waiting,
    /// This is one of the owner's devices now.
    Approved,
    /// The owner declined. It stays temporary.
    Declined,
    /// Nobody answered within an hour. It stays temporary.
    Expired,
    /// Closed or never filed (`line` says why). It stays temporary.
    Closed,
}

/// The joining device's "waiting for your approval" state.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct JoinApproval {
    /// The ask's hash, 64 hex; empty when no ask was filed. Never shown.
    pub ask_id: String,
    /// The number the owner's screen asks for (10 to 99); 0 when no ask.
    pub number: u8,
    /// This device's short key (8 hex), shown beside the number.
    pub device_short: String,
    /// UTC seconds; 0 when no ask.
    pub expires_at: u64,
    pub state: JoinApprovalState,
    /// The line to show, word for word.
    pub line: String,
}

fn state_of(s: AskState) -> JoinApprovalState {
    match s {
        AskState::Waiting => JoinApprovalState::Waiting,
        AskState::Approved => JoinApprovalState::Approved,
        AskState::Declined => JoinApprovalState::Declined,
        AskState::Expired => JoinApprovalState::Expired,
        AskState::Closed => JoinApprovalState::Closed,
    }
}

fn approval_of(f: &jm::Filed, s: AskState) -> JoinApproval {
    JoinApproval {
        ask_id: hex::encode(f.ask),
        number: f.number,
        device_short: f.device.clone(),
        expires_at: f.expires_at,
        state: state_of(s),
        line: words::joiner_line(f, s),
    }
}

/// Right after a key join with [`CoreJoinAs::Mine`]: file the ask. A refusal
/// (an ephemeral key's member) is a `Closed` state with the reason, not an
/// error: the join itself succeeded.
pub(crate) fn file(dir: &Path) -> JoinApproval {
    match jm::file(dir, now_utc_secs()) {
        Ok(f) => approval_of(&f, AskState::Waiting),
        Err(e) => JoinApproval {
            ask_id: String::new(),
            number: 0,
            device_short: String::new(),
            expires_at: 0,
            state: JoinApprovalState::Closed,
            line: format!("{e:#}. This device stays temporary."),
        },
    }
}

/// This device's own latest ask, for the waiting screen. `None`: it never asked.
pub(crate) fn approval(dir: &Path) -> Option<JoinApproval> {
    jm::mine(dir, now_utc_secs()).map(|(f, s)| approval_of(&f, s))
}

/// One open ask, as the owner's phone shows it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct JoinAskCard {
    /// Pass back to `answer_join_ask`; never shown.
    pub ask_id: String,
    /// The asking device's key, 64 hex; never shown (its short form is in `detail`).
    pub device_key: String,
    pub title: String,
    pub detail: Vec<String>,
    pub caution: String,
    pub question: String,
    /// Exactly 3, in display order; one is the number the device shows.
    pub choices: Vec<u8>,
    /// UTC seconds.
    pub expires_at: u64,
}

/// The question above the number buttons.
pub const QUESTION: &str = "Which number does it show?";

fn open_view(dir: &Path) -> Result<(PersistentAccessStore, tunlion_objects::DeviceKey), CoreError> {
    let me = filament_peerloop::recv::store::OverlayKey::new(dir.join("overlay.ed25519"))
        .public_key_bytes()
        .map_err(|e| CoreError::Identity(format!("this device's key: {e}")))?;
    if !PersistentAccessStore::has_files(dir) {
        return Err(CoreError::Refused("this phone is not one of your devices yet".into()));
    }
    let ps = PersistentAccessStore::open(dir).map_err(|e| CoreError::Engine(e.to_string()))?;
    Ok((ps, me))
}

/// The open asks this phone may answer: none unless it is one of the owner's
/// devices. Local read; poll it with the owner asks.
pub(crate) fn asks(dir: &Path) -> Result<Vec<JoinAskCard>, CoreError> {
    let (ps, me) = open_view(dir)?;
    let (b, now) = bridged(ps.store(), Some(&me), ps.local_state(), now_utc_secs());
    let engine = engine_of(&b, now);
    if !engine.owner_enrolled(&device_id(&me)) {
        return Ok(Vec::new());
    }
    Ok(jm::open_asks(ps.store(), &engine, now)
        .into_iter()
        .map(|a| {
            let name = filament_peerloop::owner_ask::record_name(dir, &a.device)
                .map(|n| format!("\"{n}\""))
                .unwrap_or_else(|| "a device".into());
            JoinAskCard {
                ask_id: hex::encode(a.ask),
                device_key: hex::encode(a.device),
                title: words::title(&name),
                detail: words::detail(&a),
                caution: words::caution(&a),
                question: QUESTION.into(),
                choices: jm::choices(&a.ask).to_vec(),
                expires_at: a.expires_at,
            }
        })
        .collect())
}

/// What an answer did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum JoinAskResult {
    /// The chip key signed the `Enrol`: one of the owner's devices now.
    Approved,
    /// Declined, signed by this phone. It stays temporary.
    Declined,
    /// The picked number is not the device's: declined, nothing signed.
    WrongNumber,
    /// The ask is no longer open (answered elsewhere, expired, withdrawn).
    Gone,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct JoinAskAnswer {
    pub result: JoinAskResult,
    /// The line to show, word for word.
    pub line: String,
}

/// The person's answer to the card `ask_id`. `accept` with the picked
/// number: a right number opens the chip prompt for exactly `Enrol { that
/// device }`; a wrong one declines. `accept` false declines, with no
/// prompt. Blocking: call it off the UI thread.
pub(crate) fn answer(dir: &Path, ask_id: &str, number: u8, accept: bool, signer: &dyn OwnerSigner) -> Result<JoinAskAnswer, CoreError> {
    let ask = parse_hash_id(ask_id.trim()).ok_or_else(|| CoreError::Usage("the ask id must be 64 hex characters".into()))?;
    let (ps, me) = open_view(dir)?;
    let (b, now) = bridged(ps.store(), Some(&me), ps.local_state(), now_utc_secs());
    let engine = engine_of(&b, now);
    if !engine.owner_enrolled(&device_id(&me)) {
        return Err(CoreError::Refused("this phone is not one of your devices".into()));
    }
    let gone = || JoinAskAnswer { result: JoinAskResult::Gone, line: "No longer waiting".into() };
    let Ok((dev, _)) = jm::approval(ps.store(), &engine, &ask, now) else { return Ok(gone()) };
    drop(engine);
    drop(ps);
    let decline = |result: JoinAskResult, line: &str| -> Result<JoinAskAnswer, CoreError> {
        jm::decline(dir, &ask, now_utc_secs()).map_err(|e| CoreError::Refused(format!("{e:#}")))?;
        Ok(JoinAskAnswer { result, line: line.into() })
    };
    if !accept {
        return decline(JoinAskResult::Declined, "Declined. It stays temporary.");
    }
    if !jm::number_matches(&ask, number) {
        return decline(JoinAskResult::WrongNumber, words::WRONG_NUMBER);
    }
    // After the touch, before recording: the ask must still be open in a
    // fresh read (a decline from another device, a withdraw, the expiry).
    let still_open = |ps: &PersistentAccessStore| -> Result<(), CoreError> {
        let (b, now) = bridged(ps.store(), Some(&me), ps.local_state(), now_utc_secs());
        match jm::approval(ps.store(), &engine_of(&b, now), &ask, now) {
            Ok((d, _)) if d == dev => Ok(()),
            _ => Err(CoreError::Refused("the request closed before it was used; nothing was published".into())),
        }
    };
    let receipt = crate::owner_key::enrol_device_checked(dir, &dev, signer, &still_open)?;
    Ok(JoinAskAnswer { result: JoinAskResult::Approved, line: format!("Done. {} is one of your devices now.", receipt.name) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_that_never_asked_has_no_approval_state() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(approval(dir.path()), None);
        let f = file(dir.path());
        assert_eq!(f.state, JoinApprovalState::Closed);
        assert!(f.line.ends_with("This device stays temporary."), "{}", f.line);
        assert!(f.ask_id.is_empty() && f.number == 0);
        assert!(asks(dir.path()).is_err(), "no mesh here");
    }
}
