//! The one pure view-model projection every surface renders
//! (docs/design-view-model.md).
//!
//! `project` is a pure function of an owned snapshot and a passed-in
//! `now`: no I/O, no clock reads, no locks, no state. The daemon builds
//! the snapshot (verdicts mapped to `LinkInput`, names already resolved
//! by the DeviceRef resolver, asks and typed outcomes as they stand) and
//! calls `project`; surfaces render the result and derive nothing.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub mod wording;

pub const VIEW_MODEL_VERSION: u32 = 1;

/// A device key, as the snapshot carries it.
pub type DeviceKey = [u8; 32];

fn ser_key<S>(key: &DeviceKey, ser: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    ser.serialize_str(&hex_of(key))
}

fn de_key<'de, D>(de: D) -> Result<DeviceKey, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s = String::deserialize(de)?;
    parse_key(&s).map_err(serde::de::Error::custom)
}

fn parse_key(s: &str) -> Result<DeviceKey, String> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return Err(format!("device key must be 64 hex characters, got {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_val(bytes[2 * i])?;
        let lo = hex_val(bytes[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex character {}", b as char)),
    }
}

fn hex_of(key: &DeviceKey) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for b in key {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

/// Whether `s` carries a run of at least `n` contiguous hex digits (a
/// key fragment reading as a name).
fn has_hex_run(s: &str, n: usize) -> bool {
    let mut run = 0usize;
    for b in s.bytes() {
        if b.is_ascii_hexdigit() {
            run += 1;
            if run >= n {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// How a device's display name was resolved. The resolver owns this
/// decision; the projection only passes it through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum NameKind {
    /// A verified label a person gave this device.
    Verified,
    /// No verified label. Carries no text: the shared wording table
    /// renders the words for this kind; the model never invents them.
    Unnamed,
}

/// A resolved display name, as the DeviceRef resolver produced it.
/// Fields are private: the only ways in are the constructors, so an
/// invalid verified label (empty, a key, a long hex run, the short-key
/// fallback) cannot be smuggled in as a display name. The projection
/// re-checks at its boundary anyway, because a snapshot decoded from
/// JSON bypasses the constructors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DisplayName {
    text: Option<String>,
    kind: NameKind,
}

impl DisplayName {
    /// A verified label. An empty or key-like text is not a name, so it
    /// becomes textless `Unnamed` instead.
    pub fn verified(text: impl Into<String>) -> Self {
        let text = text.into();
        let trimmed = text.trim();
        if trimmed.is_empty() || has_hex_run(trimmed, 16) {
            Self::unnamed()
        } else {
            Self { text: Some(trimmed.to_string()), kind: NameKind::Verified }
        }
    }

    pub fn unnamed() -> Self {
        Self { text: None, kind: NameKind::Unnamed }
    }

    pub fn text(&self) -> Option<&str> {
        self.text.as_deref()
    }

    pub fn kind(&self) -> NameKind {
        self.kind
    }

    /// The boundary from a resolver label: the short-key fallback (and
    /// any empty or key-like label) is not a display name, so it becomes
    /// `Unnamed`, textless. Every other label passes through verified.
    pub fn from_resolved_label(label: &str, short_key: &str) -> Self {
        let label = label.trim();
        if label.is_empty() || label == short_key || has_hex_run(label, 16) {
            Self::unnamed()
        } else {
            Self::verified(label.to_string())
        }
    }
}

/// One device's link state, as the snapshot carries it. The publisher
/// maps the production verdict into this; the projection maps it to the
/// person-facing output word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum LinkInput {
    Up { rtt_ms: u64 },
    Dialing,
    Proving,
    Suspect,
    Down,
    Absent,
}

/// The observed facts the output route word is derived from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RouteFacts {
    pub relayed: bool,
    pub on_link: bool,
    pub interface: Option<String>,
    pub readable: bool,
}

/// A device reference as the resolver produced it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceRefInput {
    #[serde(serialize_with = "ser_key", deserialize_with = "de_key")]
    pub key: DeviceKey,
    pub short_key: String,
    pub key_name: String,
    pub display: DisplayName,
}

/// One device in the snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceInput {
    pub device_ref: DeviceRefInput,
    pub link: LinkInput,
    pub route: RouteFacts,
    pub last_seen: Option<u64>,
    pub owner_enrolled: bool,
    pub lockdown: bool,
}

/// One pending ask: the device it waits on and when it expires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AskInput {
    #[serde(serialize_with = "ser_key", deserialize_with = "de_key")]
    pub key: DeviceKey,
    pub expires_at: Option<u64>,
}

/// A typed ceremony/request outcome. Wording for these lives only in
/// the shared wording table; the model carries the kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum OutcomeKind {
    PeerRefused,
    ConfirmFailed,
    TimedOut,
    Transport,
    Protocol,
}

/// One typed outcome in the snapshot. The device reference travels
/// whole, already resolved, so the projection derives nothing from a
/// key here either.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OutcomeInput {
    pub device_ref: DeviceRefInput,
    pub kind: OutcomeKind,
}

/// The daemon's facts at one instant: the projection's only input.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CoreSnapshot {
    pub devices: Vec<DeviceInput>,
    pub asks: Vec<AskInput>,
    pub outcomes: Vec<OutcomeInput>,
}

/// The person-facing state word a surface renders. Internal verdict
/// names never reach a surface. One list only: serde wire names, with
/// the derived schema enum generated from the same variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum DeviceState {
    #[serde(rename = "online")]
    Online,
    #[serde(rename = "connecting")]
    Connecting,
    #[serde(rename = "reconnecting")]
    Reconnecting,
    #[serde(rename = "offline")]
    Offline,
    #[serde(rename = "notReached")]
    NotReachedYet,
}

/// The route kind a surface renders. Identifiers only: wording for
/// these lives in the shared wording table, nowhere else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum RouteKind {
    Lan,
    Direct,
    Relay,
    Unknown,
}

fn de_interface<'de, D>(de: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<String>::deserialize(de)?;
    match &v {
        Some(iface) if iface.is_empty() || iface.chars().any(|c| c.is_whitespace()) => {
            Err(serde::de::Error::custom("route interface must be a nonempty name without whitespace"))
        }
        _ => Ok(v),
    }
}

fn schema_interface_present(
    gen: &mut schemars::gen::SchemaGenerator,
) -> schemars::schema::Schema {
    let _ = gen;
    let mut s = schemars::schema::SchemaObject::default();
    s.instance_type = Some(schemars::schema::SingleOrVec::Single(Box::new(
        schemars::schema::InstanceType::String,
    )));
    s.string = Some(Box::new(schemars::schema::StringValidation {
        pattern: Some("^\\S+$".to_string()),
        ..Default::default()
    }));
    s.into()
}

/// The route a surface renders: its kind, plus the interface it arrived
/// on when that is known (only for a direct route). Data, not a phrase:
/// the wording table renders "direct over eth0" from this structure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RouteView {
    pub kind: RouteKind,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "de_interface")]
    #[schemars(schema_with = "schema_interface_present")]
    pub interface: Option<String>,
}

fn schema_label(gen: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
    // Required, and null only for Unnamed: the schema for the label
    // field when present is string-or-null, and the field itself is
    // never omitted by the producer.
    gen.subschema_for::<Option<String>>()
}

/// A device reference as every surface renders it: the resolved label
/// (or none, for `Unnamed`) and the full key as machine identity only.
/// Addressing aliases (short key, key name) are resolver-internal and
/// never published, so no surface can mistake one for a display name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceRefView {
    #[schemars(schema_with = "schema_label")]
    pub label: Option<String>,
    #[serde(rename = "nameKind")]
    pub name_kind: NameKind,
    /// Machine identity only: never rendered by a surface. The
    /// resolver's addressing forms (short key, key name) stay internal
    /// to resolution and are not published.
    #[schemars(regex(pattern = "^[0-9a-f]{64}$"))]
    pub key: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum MembershipBy {
    Owner,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MembershipView {
    pub by: MembershipBy,
}

/// Schema for a present optional u64: the producer omits absent
/// optionals, so an explicit null is invalid, not a spelling of absent.
fn schema_u64_present(gen: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
    // JS-safe cap: values are unix seconds, RTTs, and counts, all far
    // below 2^53 in practice; the schema hard-stops anything a JS
    // number consumer could silently lose precision on.
    let mut obj = gen.subschema_for::<u64>().into_object();
    let mut number = obj.number.take().unwrap_or_default();
    number.maximum = Some(9_007_199_254_740_991.0);
    obj.number = Some(number);
    obj.into()
}

fn schema_usize_capped(gen: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
    let mut obj = gen.subschema_for::<usize>().into_object();
    let mut number = obj.number.take().unwrap_or_default();
    number.maximum = Some(9_007_199_254_740_991.0);
    obj.number = Some(number);
    obj.into()
}

fn schema_membership_present(
    gen: &mut schemars::gen::SchemaGenerator,
) -> schemars::schema::Schema {
    gen.subschema_for::<MembershipView>()
}

/// One device row of the published model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceView {
    #[serde(rename = "ref")]
    pub device_ref: DeviceRefView,
    pub state: DeviceState,
    pub route: RouteView,
    #[serde(default, rename = "rttMs", skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "schema_u64_present")]
    pub rtt_ms: Option<u64>,
    #[serde(default, rename = "lastSeen", skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "schema_u64_present")]
    pub last_seen: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "schema_membership_present")]
    pub membership: Option<MembershipView>,
    pub lockdown: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AsksView {
    #[schemars(schema_with = "schema_usize_capped")]
    pub pending: usize,
}

/// One typed outcome, joined to its device reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OutcomeView {
    pub device: DeviceRefView,
    pub kind: OutcomeKind,
}

/// The model version on the wire: exactly 1. Any other version is
/// rejected at decode, and the schema constrains it to the same value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Version1;

impl Serialize for Version1 {
    fn serialize<S>(&self, ser: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        ser.serialize_u32(VIEW_MODEL_VERSION)
    }
}

impl<'de> Deserialize<'de> for Version1 {
    fn deserialize<D>(de: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let v = u32::deserialize(de)?;
        if v == VIEW_MODEL_VERSION {
            Ok(Self)
        } else {
            Err(serde::de::Error::custom(format!("unsupported view model version {v}")))
        }
    }
}

impl JsonSchema for Version1 {
    fn is_referenceable() -> bool {
        false
    }
    fn schema_name() -> String {
        "Version1".to_string()
    }
    fn json_schema(gen: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
        let _ = gen;
        let mut s = schemars::schema::SchemaObject::default();
        s.instance_type = Some(schemars::schema::SingleOrVec::Single(Box::new(
            schemars::schema::InstanceType::Integer,
        )));
        s.const_value = Some(schemars::_serde_json::Value::Number(VIEW_MODEL_VERSION.into()));
        s.into()
    }
}

/// The published model: links, asks and outcomes composed once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ViewModel {
    pub v: Version1,
    pub devices: Vec<DeviceView>,
    pub asks: AsksView,
    pub outcomes: Vec<OutcomeView>,
}

fn ref_view(input: &DeviceRefInput) -> DeviceRefView {
    // Pass-through with one guard: a snapshot decoded from JSON can
    // carry a "verified" text the constructors would never produce
    // (empty, the short-key fallback, or a key-like hex run). That is
    // not a display name, so it renders textless unnamed here too.
    let valid = match (input.display.kind(), input.display.text()) {
        (NameKind::Verified, Some(text)) => {
            !text.trim().is_empty() && text != input.short_key && !has_hex_run(text, 16)
        }
        _ => false,
    };
    let (label, name_kind) = if valid {
        (input.display.text().map(str::to_string), NameKind::Verified)
    } else {
        (None, NameKind::Unnamed)
    };
    DeviceRefView { label, name_kind, key: hex_of(&input.key) }
}

fn route_of(facts: &RouteFacts) -> RouteView {
    if !facts.readable {
        RouteView { kind: RouteKind::Unknown, interface: None }
    } else if facts.relayed {
        RouteView { kind: RouteKind::Relay, interface: None }
    } else if facts.on_link {
        RouteView { kind: RouteKind::Lan, interface: None }
    } else {
        let interface = facts
            .interface
            .as_deref()
            .map(str::trim)
            .filter(|iface| !iface.is_empty())
            .map(str::to_string);
        RouteView { kind: RouteKind::Direct, interface }
    }
}

/// Project a core snapshot at `now` into the published model. Pure:
/// no I/O, no clock reads (`now` is passed in), no locks, no state.
/// Names pass through from the resolver exactly as supplied; `lastSeen`
/// is history and never promotes a device to online; `rttMs` appears
/// only in state `online`, from the verdict that earned it.
pub fn project(snapshot: &CoreSnapshot, now: u64) -> ViewModel {
    let devices: Vec<DeviceView> = snapshot
        .devices
        .iter()
        .map(|d| {
            let (state, rtt_ms) = match d.link {
                LinkInput::Up { rtt_ms } => (DeviceState::Online, Some(rtt_ms)),
                LinkInput::Dialing | LinkInput::Proving => (DeviceState::Connecting, None),
                LinkInput::Suspect => (DeviceState::Reconnecting, None),
                LinkInput::Down => (DeviceState::Offline, None),
                LinkInput::Absent => (DeviceState::NotReachedYet, None),
            };
            DeviceView {
                device_ref: ref_view(&d.device_ref),
                state,
                route: route_of(&d.route),
                rtt_ms,
                last_seen: d.last_seen,
                membership: d.owner_enrolled.then_some(MembershipView { by: MembershipBy::Owner }),
                lockdown: d.lockdown,
            }
        })
        .collect();
    let pending = snapshot
        .asks
        .iter()
        .filter(|a| a.expires_at.is_none_or(|exp| exp > now))
        .count();
    let outcomes = snapshot
        .outcomes
        .iter()
        .map(|o| OutcomeView { device: ref_view(&o.device_ref), kind: o.kind })
        .collect();
    ViewModel {
        v: Version1,
        devices,
        asks: AsksView { pending },
        outcomes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixture derivations for building resolver inputs in tests only;
    // production code derives neither field (the resolver owns them).
    fn short_of(key: &DeviceKey) -> String {
        let h = hex_of(key);
        format!("key {} {}", &h[..4], &h[4..8])
    }
    fn name_of(key: &DeviceKey) -> String {
        hex_of(key)[..20].to_string()
    }

    fn key(seed: u8) -> DeviceKey {
        [seed; 32]
    }

    fn device(k: DeviceKey, display: DisplayName, link: LinkInput) -> DeviceInput {
        DeviceInput {
            device_ref: DeviceRefInput {
                key: k,
                short_key: short_of(&k),
                key_name: name_of(&k),
                display,
            },
            link,
            route: RouteFacts { relayed: false, on_link: false, interface: None, readable: true },
            last_seen: None,
            owner_enrolled: false,
            lockdown: false,
        }
    }

    fn snap(devices: Vec<DeviceInput>) -> CoreSnapshot {
        CoreSnapshot { devices, asks: Vec::new(), outcomes: Vec::new() }
    }

    #[test]
    fn resolved_label_boundary_never_makes_a_key_the_display_name() {
        let k = key(0xab);
        let short = short_of(&k);
        // The resolver's short-key fallback: textless unnamed, the short
        // form stays only in its own labelled field (asserted in goldens).
        assert_eq!(DisplayName::from_resolved_label(&short, &short), DisplayName::unnamed());
        assert_eq!(DisplayName::from_resolved_label("", &short), DisplayName::unnamed());
        assert_eq!(DisplayName::from_resolved_label("   ", &short), DisplayName::unnamed());
        // A key (or a long hex run) presented as a label is not a name.
        assert_eq!(
            DisplayName::from_resolved_label(&hex_of(&k), &short),
            DisplayName::unnamed()
        );
        assert_eq!(
            DisplayName::from_resolved_label("laptop 0123456789abcdef0", &short),
            DisplayName::unnamed()
        );
        // A real label passes through, trimmed.
        assert_eq!(
            DisplayName::from_resolved_label(" Pixel ", &short),
            DisplayName::verified("Pixel".to_string())
        );
        assert_eq!(DisplayName::unnamed().text(), None);
    }

    #[test]
    fn route_words_follow_the_observed_facts_only() {
        let view = |kind: RouteKind, interface: Option<&str>| RouteView {
            kind,
            interface: interface.map(str::to_string),
        };
        let cases = [
            (RouteFacts { relayed: false, on_link: false, interface: None, readable: true }, view(RouteKind::Direct, None)),
            (RouteFacts { relayed: false, on_link: true, interface: Some("eth0".into()), readable: true }, view(RouteKind::Lan, None)),
            (RouteFacts { relayed: true, on_link: true, interface: Some("eth0".into()), readable: true }, view(RouteKind::Relay, None)),
            (RouteFacts { relayed: false, on_link: false, interface: Some("eth0".into()), readable: true }, view(RouteKind::Direct, Some("eth0"))),
            (RouteFacts { relayed: false, on_link: false, interface: Some("  eth0  ".into()), readable: true }, view(RouteKind::Direct, Some("eth0"))),
            (RouteFacts { relayed: false, on_link: false, interface: Some("   ".into()), readable: true }, view(RouteKind::Direct, None)),
            (RouteFacts { relayed: false, on_link: true, interface: None, readable: false }, view(RouteKind::Unknown, None)),
            (RouteFacts { relayed: true, on_link: true, interface: None, readable: false }, view(RouteKind::Unknown, None)),
        ];
        for (facts, want) in cases {
            assert_eq!(route_of(&facts), want, "{facts:?}");
        }
        // Producer, decoder and schema agree on the interface shape.
        assert!(serde_json::from_str::<RouteView>(r#"{"kind":"direct","interface":" "}"#).is_err());
        assert!(serde_json::from_str::<RouteView>(r#"{"kind":"direct","interface":" eth0"}"#).is_err());
        assert!(serde_json::from_str::<RouteView>(r#"{"kind":"direct","interface":"eth0"}"#).is_ok());
        assert!(serde_json::from_str::<RouteView>(r#"{"kind":"carrier"}"#).is_err());
    }

    #[test]
    fn state_words_and_rtt_only_online() {
        let k = key(1);
        let cases = [
            (LinkInput::Up { rtt_ms: 3 }, "online", Some(3)),
            (LinkInput::Dialing, "connecting", None),
            (LinkInput::Proving, "connecting", None),
            (LinkInput::Suspect, "reconnecting", None),
            (LinkInput::Down, "offline", None),
            (LinkInput::Absent, "notReached", None),
        ];
        for (link, want_state, want_rtt) in cases {
            let mut d = device(k, DisplayName::verified("Pixel"), link);
            d.last_seen = Some(u64::MAX); // history never promotes
            let m = project(&snap(vec![d]), 0);
            let v = serde_json::to_value(&m.devices[0]).unwrap();
            assert_eq!(v["state"], want_state, "{link:?}");
            assert_eq!(m.devices[0].rtt_ms, want_rtt, "{link:?}");
            assert_eq!(v.get("rttMs").is_some(), want_rtt.is_some(), "{link:?}");
        }
    }

    #[test]
    fn asks_expire_at_their_deadline() {
        let mut s = snap(vec![]);
        s.asks = vec![
            AskInput { key: key(1), expires_at: Some(100) },
            AskInput { key: key(2), expires_at: Some(200) },
            AskInput { key: key(3), expires_at: None },
        ];
        assert_eq!(project(&s, 99).asks.pending, 3);
        assert_eq!(project(&s, 100).asks.pending, 2);
        assert_eq!(project(&s, 200).asks.pending, 1);
        assert_eq!(project(&s, u64::MAX).asks.pending, 1);
    }

    #[test]
    fn checked_in_schema_matches_generated() {
        // Read and (in update mode) write by package-relative path: a
        // manifest-dir escape here would mark the whole crate "open"
        // to the CI impact planner, forcing the crate shard on every
        // diff (scripts/ci_impact.py). Cargo runs tests from the
        // package root, as the peerloop guard tests assume.
        let path = "schema/view-model-v1.json";
        let generated = serde_json::to_string_pretty(&schemars::schema_for!(ViewModel))
            .expect("schema serializes")
            + "\n";
        if std::env::var_os("VIEW_MODEL_UPDATE_SCHEMA").is_some() {
            std::fs::write(path, &generated).unwrap();
            return;
        }
        let checked = include_str!("../schema/view-model-v1.json");
        assert_eq!(checked, generated, "schema drift: regenerate on purpose");
    }

    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            self.0 >> 11
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    fn has_hex_run_at_least(s: &str, n: usize) -> bool {
        let mut run = 0usize;
        for b in s.bytes() {
            if b.is_ascii_hexdigit() {
                run += 1;
                if run >= n {
                    return true;
                }
            } else {
                run = 0;
            }
        }
        false
    }


    #[test]
    fn invalid_verified_labels_cannot_bypass_construction_or_decode() {
        let k = key(0xab);
        // Construction: a key or long hex run presented as verified is
        // not a name.
        assert_eq!(DisplayName::verified(hex_of(&k)), DisplayName::unnamed());
        assert_eq!(DisplayName::verified(""), DisplayName::unnamed());
        // The short-key fallback through verified(): the projection
        // guard catches it against the ref's own short_key field.
        let short = short_of(&k);
        let d = device(k, DisplayName::verified(short.clone()), LinkInput::Up { rtt_ms: 1 });
        let m = project(&snap(vec![d]), 0);
        assert_eq!(m.devices[0].device_ref.label, None);
        assert_eq!(m.devices[0].device_ref.name_kind, NameKind::Unnamed);
        // Snapshot decoding: JSON bypasses constructors entirely.
        let hex = hex_of(&k);
        let json = format!(
            r#"{{"devices":[{{"device_ref":{{"key":"{hex}","short_key":"{short}","key_name":"{}","display":{{"text":"{hex}","kind":"verified"}}}},"link":{{"Up":{{"rtt_ms":1}}}},"route":{{"relayed":false,"on_link":false,"interface":null,"readable":true}},"last_seen":null,"owner_enrolled":false,"lockdown":false}}],"asks":[],"outcomes":[]}}"#,
            name_of(&k)
        );
        let snapshot: CoreSnapshot = serde_json::from_str(&json).unwrap();
        let m = project(&snapshot, 0);
        assert_eq!(m.devices[0].device_ref.label, None);
        assert_eq!(m.devices[0].device_ref.name_kind, NameKind::Unnamed);
        // Inconsistent name fields cannot bypass either: text with
        // kind Unnamed, and no text with kind Verified, both render
        // textless unnamed on rows and on outcomes.
        for display in [
            DisplayName { text: Some("Pixel".to_string()), kind: NameKind::Unnamed },
            DisplayName { text: None, kind: NameKind::Verified },
        ] {
            let d = device(k, display, LinkInput::Up { rtt_ms: 1 });
            let mut s2 = snap(vec![]);
            s2.outcomes = vec![OutcomeInput { device_ref: d.device_ref.clone(), kind: OutcomeKind::TimedOut }];
            s2.devices = vec![d];
            let m = project(&s2, 0);
            assert_eq!(m.devices[0].device_ref.label, None);
            assert_eq!(m.outcomes[0].device.label, None);
            assert_eq!(m.outcomes[0].device.name_kind, NameKind::Unnamed);
        }
    }

    #[test]
    fn unknown_state_route_and_version_are_rejected() {
        assert!(serde_json::from_str::<DeviceState>(r#""sideways""#).is_err());
        assert!(serde_json::from_str::<DeviceState>(r#""notReached""#).is_ok());
        assert!(serde_json::from_str::<DeviceState>(r#""not reached yet""#).is_err());
        let v2 = r#"{"v":2,"devices":[],"asks":{"pending":0},"outcomes":[]}"#;
        assert!(serde_json::from_str::<ViewModel>(v2).is_err());
        let v1 = r#"{"v":1,"devices":[],"asks":{"pending":0},"outcomes":[]}"#;
        assert!(serde_json::from_str::<ViewModel>(v1).is_ok());
    }

    #[test]
    fn invariants_hold_over_generated_snapshots() {
        let mut rng = Lcg(0x5eed);
        for round in 0..200 {
            let now = rng.next() % 10_000;
            let mut devices = Vec::new();
            for i in 0..rng.below(5) {
                let seed = rng.next() as u8;
                let mut k = key(seed);
                k[31] = i as u8;
                let short = short_of(&k);
                let label = match rng.below(5) {
                    0 => format!("Pixel{i}"),
                    1 => short.clone(),
                    2 => hex_of(&k),
                    3 => String::new(),
                    _ => format!("laptop-{i}"),
                };
                let link = match rng.below(5) {
                    0 => LinkInput::Up { rtt_ms: rng.next() % 500 },
                    1 => LinkInput::Proving,
                    2 => LinkInput::Suspect,
                    3 => LinkInput::Down,
                    _ => LinkInput::Absent,
                };
                let mut d = device(k, DisplayName::from_resolved_label(&label, &short), link);
                d.route = RouteFacts {
                    relayed: rng.below(3) == 0,
                    on_link: rng.below(2) == 0,
                    interface: (rng.below(2) == 0).then(|| "eth0".to_string()),
                    readable: rng.below(4) != 0,
                };
                d.last_seen = (rng.below(2) == 0).then(|| rng.next() % 10_000);
                d.owner_enrolled = rng.below(2) == 0;
                d.lockdown = rng.below(4) == 0;
                devices.push(d);
            }
            let asks: Vec<AskInput> = (0..rng.below(4))
                .map(|i| AskInput {
                    key: key(i as u8),
                    expires_at: (rng.below(3) != 0).then(|| rng.next() % 10_000),
                })
                .collect();
            let mut snapshot = snap(devices.clone());
            snapshot.asks = asks.clone();
            snapshot.outcomes = devices
                .iter()
                .take(2)
                .map(|d| OutcomeInput { device_ref: d.device_ref.clone(), kind: OutcomeKind::PeerRefused })
                .collect();
            let model = project(&snapshot, now);
            assert_eq!(model.v, Version1, "round {round}");
            assert_eq!(
                model.asks.pending,
                asks.iter().filter(|a| a.expires_at.is_none_or(|e| e > now)).count(),
                "round {round}"
            );
            for (input, view) in devices.iter().zip(&model.devices) {
                // rttMs only online.
                assert_eq!(view.rtt_ms.is_some(), view.state == DeviceState::Online, "round {round}");
                // The label is exactly the resolver's display text, or
                // absent for unnamed; never a key fragment.
                assert_eq!(view.device_ref.label, input.device_ref.display.text().map(str::to_string), "round {round}");
                assert_eq!(view.device_ref.name_kind, input.device_ref.display.kind(), "round {round}");
                if let Some(label) = &view.device_ref.label {
                    assert!(!has_hex_run_at_least(label, 16), "round {round}: label {label:?}");
                }
                // lan only from readable, on-link, non-relayed facts.
                if view.route.kind == RouteKind::Lan {
                    assert!(input.route.readable && input.route.on_link && !input.route.relayed, "round {round}");
                }
                // History never promotes: only Up is online.
                if !matches!(input.link, LinkInput::Up { .. }) { assert_ne!(view.state, DeviceState::Online, "round {round}"); }
                // Short key is its own field, never the label.
                assert_ne!(view.device_ref.label.as_deref(), Some(input.device_ref.short_key.as_str()), "round {round}");
            }
        }
    }
}
