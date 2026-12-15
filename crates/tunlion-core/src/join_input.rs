//! What a person typed or pasted into the one join field. The core decides:
//! every client (the phone, the desktop app, the CLI's accept entry) draws the
//! kind, the cleaned text and the one hint this returns, and keeps no copy of
//! the rules. Pure: no store, no network, no identity.

use filament_pair::{canonical_code_input, format_code_input, norm_code};

const INVITE_PREFIX: &str = "filament-invite:";
const KEY_PREFIX: &str = "tlk_";
/// `norm_code` caps a code at 48 characters; anything longer is not a code.
const MAX_CODE: usize = 48;
/// The join link every QR carries: the code is the fragment.
const JOIN_LINK_PREFIX: &str = "https://tunlion.net/j#";

pub const KEY_CUT: &str = "That join key looks cut off. Paste all of it.";
const TOO_LONG: &str = "That's longer than any code. Check what you typed.";
const KEEP_GOING: &str = "Keep going: a code is words, then a 4 digit number";
const ADD_WORDS: &str = "Add the words before the number";
const ENDS_IN_NUMBER: &str = "Keep going: a code ends in a 4 digit number";
const NUMBER_SHORT: &str = "Keep going: the number has 4 digits";
const NUMBER_TOO_LONG: &str = "The number has 4 digits. Check the last part.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum JoinTextKind {
    Empty,
    /// Invitation text, held whole.
    Invitation,
    /// A whole `tlk_` join key, held whole.
    JoinKey,
    /// A pairing code: words, then four digits.
    PairingCode,
    /// A one-time file code: that receives files, it does not join.
    FileCode,
    /// Not a whole code yet; `hint` says what is missing.
    Partial,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct JoinTextView {
    pub kind: JoinTextKind,
    /// The text as it is used: the cleaned code, or the trimmed invitation or key.
    pub text: String,
    /// Secret material (an invitation or a join key): held whole, never drawn.
    pub secret: bool,
    /// The one steering line while the text is not yet whole.
    pub hint: Option<String>,
    /// The hint names a mistake (a cut key, text longer than any code), not just the next step.
    pub problem: bool,
}

fn is_pairing_code(code: &str) -> bool {
    let parts: Vec<&str> = code.split('-').collect();
    !code.starts_with('-')
        && parts.len() >= 3
        && parts.last().is_some_and(|last| last.len() == 4 && last.chars().all(|c| c.is_ascii_digit()))
        && code.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn is_file_code(code: &str) -> bool {
    let parts: Vec<&str> = code.split('-').collect();
    parts.len() == 3
        && !parts[0].is_empty()
        && !parts[1].is_empty()
        && parts[0].chars().all(|c| c.is_ascii_lowercase())
        && parts[1].chars().all(|c| c.is_ascii_lowercase())
        && (2..=3).contains(&parts[2].len())
        && parts[2].chars().all(|c| c.is_ascii_digit())
}

fn partial_hint(code: &str) -> &'static str {
    let parts: Vec<&str> = code.split('-').collect();
    let last = parts.last().copied().unwrap_or("");
    let digits = !last.is_empty() && last.chars().all(|c| c.is_ascii_digit());
    if parts.len() == 1 && digits {
        ADD_WORDS
    } else if parts.len() == 1 {
        KEEP_GOING
    } else if digits && last.len() > 4 {
        NUMBER_TOO_LONG
    } else if digits {
        NUMBER_SHORT
    } else if parts.len() < 3 || !digits {
        ENDS_IN_NUMBER
    } else {
        KEEP_GOING
    }
}

/// The code inside a join link, cleaned as typed words are, or None when `raw`
/// is not one. The fragment is the code alone: no path, query or second
/// fragment may follow it.
fn link_code(raw: &str) -> Option<String> {
    let fragment = raw.trim().strip_prefix(JOIN_LINK_PREFIX)?;
    if fragment.is_empty() || fragment.chars().any(|c| c == '/' || c == '?' || c == '#' || c.is_whitespace()) {
        return None;
    }
    Some(canonical_code_input(fragment)).filter(|c| !c.is_empty())
}

/// What `raw` is. A join link is the code it carries.
#[uniffi::export]
pub fn classify_join_text(raw: String) -> JoinTextView {
    let t = raw.trim();
    let view = |kind, text: &str, secret, hint: Option<&str>| JoinTextView {
        kind,
        text: text.to_string(),
        secret,
        hint: hint.map(str::to_string),
        problem: hint == Some(KEY_CUT) || hint == Some(TOO_LONG),
    };
    if t.is_empty() {
        return view(JoinTextKind::Empty, "", false, None);
    }
    if let Some(code) = link_code(t) {
        return classify_join_text(code);
    }
    if t.starts_with(INVITE_PREFIX) {
        return view(JoinTextKind::Invitation, t, true, None);
    }
    if t.starts_with(KEY_PREFIX) {
        return if filament_peerloop::authkey_access::AuthKeyToken::parse(t).is_ok() {
            view(JoinTextKind::JoinKey, t, true, None)
        } else {
            view(JoinTextKind::Partial, t, true, Some(KEY_CUT))
        };
    }
    let code = canonical_code_input(t);
    if code.is_empty() {
        return view(JoinTextKind::Empty, "", false, None);
    }
    let normalized = norm_code(&code);
    let normalized = normalized.trim_matches('-');
    if is_pairing_code(normalized) {
        return view(JoinTextKind::PairingCode, &code, false, None);
    }
    if is_file_code(normalized) {
        return view(JoinTextKind::FileCode, &code, false, None);
    }
    let hint = if code.len() > MAX_CODE { TOO_LONG } else { partial_hint(&code) };
    view(JoinTextKind::Partial, &code, false, Some(hint))
}

/// The field's cleanup while typing or pasting: a code keeps its trailing dash
/// (the next word is expected), secret material is only trimmed.
#[uniffi::export]
pub fn format_join_text(raw: String) -> String {
    let t = raw.trim_start();
    if t.starts_with(INVITE_PREFIX) || t.starts_with(KEY_PREFIX) {
        return raw.trim().chars().take(16_384).collect();
    }
    format_code_input(&raw).chars().take(MAX_CODE + 8).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(raw: &str) -> JoinTextKind {
        classify_join_text(raw.into()).kind
    }

    fn real_key() -> String {
        let root = [3u8; 32];
        filament_peerloop::authkey_access::AuthKeyToken::generate(&root).unwrap().encode()
    }

    #[test]
    fn a_pairing_code_is_words_then_four_digits() {
        let v = classify_join_text("Brave Otter 3141".into());
        assert_eq!((v.kind, v.text.as_str(), v.secret), (JoinTextKind::PairingCode, "brave-otter-3141", false));
        assert_eq!(kind("brave-otter-ruby-3141"), JoinTextKind::PairingCode);
        assert_eq!(kind("brave-3141"), JoinTextKind::Partial);
        assert_eq!(kind("brave-otter-31415"), JoinTextKind::Partial);
        assert_eq!(kind("brave@@@otter###3141"), JoinTextKind::PairingCode);
    }

    #[test]
    fn two_or_three_digits_is_a_file_code_not_a_join() {
        assert_eq!(kind("brave otter 314"), JoinTextKind::FileCode);
        assert_eq!(kind("brave-otter-31"), JoinTextKind::FileCode);
    }

    #[test]
    fn partial_input_steers() {
        let hint = |raw: &str| classify_join_text(raw.into()).hint.unwrap();
        assert_eq!(kind(""), JoinTextKind::Empty);
        assert_eq!(kind("  !!  "), JoinTextKind::Empty);
        assert_eq!(hint("brave"), KEEP_GOING);
        assert_eq!(hint("3141"), ADD_WORDS);
        assert_eq!(hint("brave-otter"), ENDS_IN_NUMBER);
        assert_eq!(hint("brave-otter-3"), NUMBER_SHORT);
        assert_eq!(hint("brave-otter-ruby-31"), NUMBER_SHORT);
        assert_eq!(hint("brave-otter-31415"), NUMBER_TOO_LONG);
        assert_eq!(hint(&"a".repeat(49)), TOO_LONG);
    }

    #[test]
    fn an_invitation_is_held_whole_and_never_cleaned() {
        let v = classify_join_text("  filament-invite:v2:AbC+/==\n".into());
        assert_eq!((v.kind, v.text.as_str(), v.secret), (JoinTextKind::Invitation, "filament-invite:v2:AbC+/==", true));
    }

    #[test]
    fn a_join_key_is_known_by_the_cores_own_parse() {
        let key = real_key();
        let v = classify_join_text(key.clone());
        assert_eq!((v.kind, v.secret), (JoinTextKind::JoinKey, true));
        for cut in [key[..key.len() - 6].to_string(), "tlk_0OIl".into(), "tlk_".into()] {
            let v = classify_join_text(cut);
            assert_eq!((v.kind, v.hint.as_deref()), (JoinTextKind::Partial, Some(KEY_CUT)));
        }
    }

    #[test]
    fn a_join_link_is_the_code_it_carries() {
        let v = classify_join_text("  https://tunlion.net/j#brave-otter-3141\n".into());
        assert_eq!((v.kind, v.text.as_str()), (JoinTextKind::PairingCode, "brave-otter-3141"));
        for not_link in ["http://tunlion.net/j#brave-otter-3141", "https://example.com/j#brave-otter-3141", "https://tunlion.net/j", "https://tunlion.net/j#"] {
            assert!(link_code(not_link).is_none(), "{not_link}");
        }
    }

    #[test]
    fn typing_keeps_the_trailing_dash() {
        assert_eq!(format_join_text("brave!!!".into()), "brave-");
        assert_eq!(format_join_text("Brave otter ".into()), "brave-otter-");
        assert_eq!(format_join_text("   ".into()), "");
        assert_eq!(format_join_text("filament-invite:v2:x\n".into()), "filament-invite:v2:x");
    }
}
