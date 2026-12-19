//! The one reader of the daemon's `list-warm` reply.
//!
//! The daemon publishes the links it holds at the registry's Up verdict
//! (`daemon_ctl::handle_list_warm`). Every consumer that turns that list into
//! an answer about a device (the CLI's online word and route, the core's
//! presence and its "N of M online", `status`'s linked list) asks THIS type,
//! so there is one rule for which link is which device: by the key the link
//! authenticated. A name is never matched against a link. A name is turned
//! into a key where the person typed it (`device_names`), and the key is what
//! comes here; two devices that share a name are two, and a name's case is
//! not a second way to be the same device.

use serde_json::Value;

/// One held link, as the daemon listed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmLink {
    /// The device key the link authenticated; None for a link that proved no
    /// key (it can be shown, never matched to a device).
    pub key: Option<[u8; 32]>,
    /// The name the link is listed under, for display.
    pub name: String,
    /// The daemon's route label (`lan`, `direct-quic`, `relay`, ...).
    pub route: Option<String>,
    /// The name the device announced for itself on the link: a claim, for
    /// display and for resolving a typed name to a key, never a match.
    pub said: Option<String>,
}

/// The held links of one `list-warm` reply.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WarmView {
    links: Vec<WarmLink>,
}

impl WarmView {
    /// The links of a `list-warm` reply (`{"links": [...]}`); a reply that is
    /// not a successful one holds none. Pure.
    pub fn parse(reply: &Value) -> WarmView {
        if reply.get("ok").and_then(Value::as_bool) == Some(false) {
            return WarmView::default();
        }
        let links = reply
            .get("links")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|l| l["warm"].as_bool() != Some(false))
            .map(|l| WarmLink {
                key: l["key"]
                    .as_str()
                    .and_then(|h| hex::decode(h).ok())
                    .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok()),
                name: l["name"].as_str().unwrap_or_default().to_string(),
                route: l["route"].as_str().map(str::to_string),
                said: l["said"].as_str().map(str::to_string),
            })
            .collect();
        WarmView { links }
    }

    /// The link held to the device with this key.
    pub fn link(&self, key: &[u8; 32]) -> Option<&WarmLink> {
        self.links.iter().find(|l| l.key.as_ref() == Some(key))
    }

    /// Whether the daemon holds a link to the device with this key.
    pub fn online(&self, key: &[u8; 32]) -> bool {
        self.link(key).is_some()
    }

    /// The route word of the link to this device (`lan`, `direct`, `relay`),
    /// or None with no held link or a label this does not know: it says less
    /// rather than guess.
    pub fn route_kind(&self, key: &[u8; 32]) -> Option<&'static str> {
        crate::route_kind::RouteKind::parse(self.link(key)?.route.as_deref()?).map(crate::route_kind::RouteKind::word)
    }

    /// The words for the same link's route ("local network", "direct",
    /// "relayed"): what every surface shows, said here once.
    pub fn route_shown(&self, key: &[u8; 32]) -> Option<&'static str> {
        crate::route_kind::RouteKind::parse(self.link(key)?.route.as_deref()?).map(crate::route_kind::RouteKind::shown)
    }

    /// The held links as devices the one resolver may match a typed name
    /// against (`device_name::key_named`): each link that proved a key, under
    /// its listed name and under the name it said. A link that proved no key
    /// names no device. This is not a second resolver: it only adds what the
    /// links hold to the list the resolver reads.
    pub fn as_known(&self) -> Vec<crate::device_name::Known> {
        let known = |name: &str, key: [u8; 32]| crate::device_name::Known {
            name: name.to_string(),
            key: Some(key),
            addr: None,
            is_self: false,
        };
        self.links
            .iter()
            .filter_map(|l| l.key.map(|k| (l, k)))
            .flat_map(|(l, k)| std::iter::once(known(&l.name, k)).chain(l.said.as_deref().map(|s| known(s, k))))
            .collect()
    }

    /// The (listed name, said name) of the link held to this device.
    pub fn names_of(&self, key: &[u8; 32]) -> Option<(&str, Option<&str>)> {
        let l = self.link(key)?;
        Some((l.name.as_str(), l.said.as_deref()))
    }

    /// The names the held links are listed under, sorted, for display only.
    pub fn names(&self) -> Vec<String> {
        let mut n: Vec<String> = self.links.iter().map(|l| l.name.clone()).collect();
        n.sort();
        n.dedup();
        n
    }

    /// Every key a link was held to.
    pub fn keys(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.links.iter().filter_map(|l| l.key.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn key(b: u8) -> [u8; 32] {
        [b; 32]
    }

    fn link(name: &str, k: Option<u8>, route: &str) -> Value {
        json!({ "name": name, "warm": true, "key": k.map(|b| hex::encode(key(b))), "route": route })
    }

    /// Two devices that share a name are two: the one with a link is online,
    /// the other is not, and each has only its own route.
    #[test]
    fn two_devices_with_one_name_are_told_apart_by_key() {
        let w = WarmView::parse(&json!({ "ok": true, "links": [link("mac", Some(1), "relay")] }));
        assert!(w.online(&key(1)));
        assert!(!w.online(&key(2)), "a same-named device with no link is offline");
        assert_eq!(w.route_kind(&key(1)), Some("relay"));
        assert_eq!(w.route_shown(&key(1)), Some("relayed"), "the words go out with the kind; no surface makes its own");
        assert_eq!(w.route_kind(&key(2)), None);
        assert_eq!(w.route_shown(&key(2)), None);
    }

    /// A key arriving in capitals, or a name differing in case, is not a
    /// second device and not a missed one.
    #[test]
    fn a_keys_hex_case_does_not_matter_and_a_names_case_is_never_read() {
        let upper = json!({ "ok": true, "links": [{ "name": "Mac", "warm": true, "key": hex::encode(key(0xab)).to_uppercase(), "route": "lan" }] });
        let w = WarmView::parse(&upper);
        assert!(w.online(&key(0xab)));
        assert_eq!(w.route_kind(&key(0xab)), Some("lan"));
        assert_eq!(w.route_shown(&key(0xab)), Some("local network"));
    }

    /// A link that proved no key is shown by name and matches no device.
    #[test]
    fn a_link_with_no_key_matches_no_device() {
        let w = WarmView::parse(&json!({ "ok": true, "links": [link("old", None, "direct-quic")] }));
        assert_eq!(w.names(), vec!["old".to_string()]);
        assert_eq!(w.keys().count(), 0);
        assert!(!w.online(&key(1)));
    }

    #[test]
    fn the_held_links_are_devices_for_the_one_resolver() {
        let w = WarmView::parse(&json!({ "ok": true, "links": [
            { "name": "ab12", "said": "nas", "warm": true, "key": hex::encode(key(7)) },
            { "name": "old", "warm": true },
        ]}));
        let known = w.as_known();
        let given = std::collections::HashMap::new();
        let named = |n: &str| crate::device_name::key_named(&known, &given, n);
        assert_eq!(named("nas"), Some(key(7)));
        assert_eq!(named("ab12"), Some(key(7)));
        assert_eq!(named("old"), None, "a link that proved no key names no device");
    }

    #[test]
    fn a_failed_reply_holds_no_links_and_route_words_are_read_in_one_place() {
        assert_eq!(WarmView::parse(&json!({ "ok": false })), WarmView::default());
        use crate::route_kind::RouteKind;
        assert_eq!(RouteKind::parse("direct over eth0").map(RouteKind::word), Some("direct"));
        assert_eq!(RouteKind::parse("something-new"), None);
    }
}
