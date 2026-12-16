//! The one decision about a VERIFIED `l3-announce`: take it or refuse it, and
//! in the words the log says it in.
//!
//! Two handlers used to make it each for itself (the channel-ready replay in
//! `handlers/channel_ready.rs`, the control message in
//! `handlers/control_fleet.rs`, and a third look at the sequence where the
//! route installs in `phases/store_done.rs`), with the same four refusals in
//! the same order spelled out three times: a key that is this device's own, a
//! revoked or cut key, a relayed link whose peer does not carry datagrams, a
//! sequence already seen. They drifted: one logged a cut key as "revoked",
//! one as "replay refused".
//!
//! Pure over facts the caller reads (each from its one source: `overlay_key_refused`,
//! `check_peer_cut`, `route_ok`, `L3::seq_is_fresh`). Taking an announce does
//! NOT spend its sequence: `L3::accept_seq` records it where the route
//! installs, so a refused or superseded check leaves the same announce fresh
//! for the next look.

/// What the verified announce is judged on.
#[derive(Debug, Clone, Copy)]
pub(in crate::recv::dispatch) struct AnnounceFacts {
    pub seq: u64,
    /// The announced key is this device's own overlay key (a peer echoing it).
    pub own_device_key: bool,
    /// The key's certificate is revoked here, or the delegated access that
    /// admitted it ended (`overlay_key_refused`).
    pub key_refused: bool,
    /// The access store cut the key (removed or frozen).
    pub cut_in_store: bool,
    /// The link is direct, or the peer advertises relay datagrams (`route_ok`).
    pub route_carries_datagrams: bool,
    /// What the store says the sender is to this mesh (`peer_overlay`,
    /// `overlay_admission_now`); a link with a pair secret is `Route`.
    pub admission: crate::access_gate::OverlayAdmission,
    /// The sequence is newer than the last one installed for the key.
    pub seq_fresh: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::recv::dispatch) enum AnnounceRefusal {
    OwnDeviceKey,
    KeyRevoked,
    CutInStore,
    RelayedWithoutDatagrams,
    NotMember,
    MemberNoRoute,
    StaleSequence(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::recv::dispatch) enum AnnounceVerdict {
    Take,
    Refuse(AnnounceRefusal),
}

/// The verdict, checks in this order (the cheapest and the most final first;
/// the sequence last, so a refusal never depends on, or spends, the replay
/// record).
pub(in crate::recv::dispatch) fn judge_announce(f: &AnnounceFacts) -> AnnounceVerdict {
    use AnnounceRefusal::*;
    let refusal = if f.own_device_key {
        OwnDeviceKey
    } else if f.key_refused {
        KeyRevoked
    } else if f.cut_in_store {
        CutInStore
    } else if !f.route_carries_datagrams {
        RelayedWithoutDatagrams
    } else if f.admission == crate::access_gate::OverlayAdmission::NotMember {
        NotMember
    } else if f.admission == crate::access_gate::OverlayAdmission::MemberNoRoute {
        MemberNoRoute
    } else if !f.seq_fresh {
        StaleSequence(f.seq)
    } else {
        return AnnounceVerdict::Take;
    };
    AnnounceVerdict::Refuse(refusal)
}

impl AnnounceRefusal {
    /// The debug line for a refused announce from `pid`.
    pub(in crate::recv::dispatch) fn log_text(&self, pid: &str) -> String {
        format!("  {}", self.message(pid))
    }

    /// The refusal as one sentence, without the log indent (the store lane
    /// hands it back to the loop, which indents it).
    pub(in crate::recv::dispatch) fn message(&self, pid: &str) -> String {
        let why = match self {
            Self::OwnDeviceKey => crate::recv::fleet_bind::OWN_DEVICE_KEY.to_string(),
            Self::KeyRevoked | Self::CutInStore => "its key is revoked here".to_string(),
            Self::RelayedWithoutDatagrams => "relayed link and peer does not advertise relay datagrams".to_string(),
            Self::NotMember => "this device is not a member of the mesh, so it has no overlay route".to_string(),
            Self::MemberNoRoute => {
                return format!("l3-announce from {pid}: a member that joined with a group key has no overlay route");
            }
            Self::StaleSequence(seq) => format!("stale sequence {seq}"),
        };
        format!("l3-announce from {pid} ignored: {why}")
    }

    /// The line for a route withheld where it would install (`who` is the
    /// peer's name): the same reason, said at the install.
    pub(in crate::recv::dispatch) fn withheld_text(&self, who: &str) -> String {
        match self {
            Self::RelayedWithoutDatagrams => {
                format!("  L3 route for {who} withheld: relayed link and peer does not advertise relay datagrams")
            }
            other => other.log_text(who),
        }
    }

    /// The fleet trace step the own-key refusal files, when it files one.
    pub(in crate::recv::dispatch) fn fleet_step(&self) -> Option<&'static str> {
        matches!(self, Self::OwnDeviceKey).then_some(concat!("announce-", "own-device-key"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean() -> AnnounceFacts {
        AnnounceFacts {
            seq: 7,
            own_device_key: false,
            key_refused: false,
            cut_in_store: false,
            route_carries_datagrams: true,
            admission: crate::access_gate::OverlayAdmission::Route,
            seq_fresh: true,
        }
    }

    #[test]
    fn a_clean_fresh_announce_is_taken() {
        assert_eq!(judge_announce(&clean()), AnnounceVerdict::Take);
    }

    #[test]
    fn each_refusal_is_its_own_reason() {
        use AnnounceRefusal::*;
        let one = |f: AnnounceFacts| judge_announce(&f);
        let r = |x| AnnounceVerdict::Refuse(x);
        assert_eq!(one(AnnounceFacts { own_device_key: true, ..clean() }), r(OwnDeviceKey));
        assert_eq!(one(AnnounceFacts { key_refused: true, ..clean() }), r(KeyRevoked));
        assert_eq!(one(AnnounceFacts { cut_in_store: true, ..clean() }), r(CutInStore));
        assert_eq!(one(AnnounceFacts { route_carries_datagrams: false, ..clean() }), r(RelayedWithoutDatagrams));
        assert_eq!(one(AnnounceFacts { admission: crate::access_gate::OverlayAdmission::NotMember, ..clean() }), r(NotMember));
        assert_eq!(one(AnnounceFacts { admission: crate::access_gate::OverlayAdmission::MemberNoRoute, ..clean() }), r(MemberNoRoute));
        assert_eq!(one(AnnounceFacts { seq_fresh: false, ..clean() }), r(StaleSequence(7)));
    }

    /// Everything wrong at once: the own-key refusal wins, then revoked, cut,
    /// relay, and only then the sequence. A stale sequence is the last thing
    /// said, so a refused announce is never reported as a replay.
    #[test]
    fn the_order_is_own_key_revoked_cut_relay_admission_then_sequence() {
        use AnnounceRefusal::*;
        let mut f = AnnounceFacts {
            seq: 1,
            own_device_key: true,
            key_refused: true,
            cut_in_store: true,
            route_carries_datagrams: false,
            admission: crate::access_gate::OverlayAdmission::NotMember,
            seq_fresh: false,
        };
        let mut said = Vec::new();
        loop {
            let AnnounceVerdict::Refuse(why) = judge_announce(&f) else { break };
            said.push(why);
            match why {
                OwnDeviceKey => f.own_device_key = false,
                KeyRevoked => f.key_refused = false,
                CutInStore => f.cut_in_store = false,
                RelayedWithoutDatagrams => f.route_carries_datagrams = true,
                NotMember | MemberNoRoute => f.admission = crate::access_gate::OverlayAdmission::Route,
                StaleSequence(_) => f.seq_fresh = true,
            }
        }
        assert_eq!(said, [OwnDeviceKey, KeyRevoked, CutInStore, RelayedWithoutDatagrams, NotMember, StaleSequence(1)]);
    }

    /// The words are fixed here: a cut key and a revoked one read the same, and
    /// the own-key refusal alone files a fleet step.
    #[test]
    fn the_refusal_texts_are_one_set() {
        use AnnounceRefusal::*;
        assert_eq!(KeyRevoked.log_text("p1"), "  l3-announce from p1 ignored: its key is revoked here");
        assert_eq!(CutInStore.log_text("p1"), KeyRevoked.log_text("p1"));
        assert_eq!(StaleSequence(9).log_text("p1"), "  l3-announce from p1 ignored: stale sequence 9");
        assert!(RelayedWithoutDatagrams.log_text("p1").ends_with("does not advertise relay datagrams"));
        assert!(OwnDeviceKey.log_text("p1").starts_with("  l3-announce from p1 ignored: "));
        assert_eq!(OwnDeviceKey.fleet_step(), Some("announce-own-device-key"));
        assert_eq!(StaleSequence(1).fleet_step(), None);
    }

    /// The announce's refusal texts are composed here and nowhere else: a
    /// handler that spells one out again is a second place the same refusal
    /// can drift (a cut key logged as "revoked" in one and "replay refused" in
    /// the other was the reason this file exists).
    #[test]
    fn the_refusal_texts_are_composed_in_one_file() {
        let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/recv/dispatch");
        let mut files = Vec::new();
        for sub in ["handlers", "phases"] {
            for e in std::fs::read_dir(here.join(sub)).unwrap() {
                let p = e.unwrap().path();
                if p.extension().is_some_and(|x| x == "rs") {
                    files.push(p);
                }
            }
        }
        let banned = [
            concat!("ignored: stale ", "sequence"),
            concat!("its key is ", "revoked here"),
            concat!("does not advertise ", "relay datagrams"),
            concat!("refused: cut in ", "access store"),
            concat!("not a member of ", "the mesh, so it has no overlay route"),
            concat!("joined with a group key has no ", "overlay route"),
        ];
        let mut found = Vec::new();
        for f in files {
            let src = std::fs::read_to_string(&f).unwrap();
            // Test modules may quote a text to assert it.
            let code = src.split("#[cfg(test)]").next().unwrap();
            for b in banned {
                if code.contains(b) {
                    found.push(format!("{}: `{b}`", f.file_name().unwrap().to_string_lossy()));
                }
            }
        }
        assert!(found.is_empty(), "announce refusal texts composed outside announce_gate.rs: {found:?}");
    }
}
