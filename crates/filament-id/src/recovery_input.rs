//! What a person types or scans to restore an identity, checked before any of
//! it is used. The CLI's `id recover` and the library's restore read the same
//! input the same way, so a printed sheet's QR restores on either.

use bip39::{Language, Mnemonic};
use zeroize::Zeroizing;

/// PROTOCOL LITERAL: frozen, do not rename. The prefix of the recovery QR
/// export; released builds printed QRs with exactly this text, and restore
/// must keep reading them for as long as anyone holds one.
pub const RECOVERY_QR_PREFIX: &str = "filament-recovery:v1:";

/// A recovery phrase is exactly this many words.
pub const RECOVERY_WORD_COUNT: usize = 12;

/// The recovery words inside whatever the user supplied: the bare 12 words,
/// or the full text of the recovery QR (`filament-recovery:v1:<words>`), which
/// is what a phone's QR scanner hands back.
pub fn recovery_words(input: &str) -> &str {
    let t = input.trim();
    t.strip_prefix(RECOVERY_QR_PREFIX).map(str::trim).unwrap_or(t)
}

/// [`recovery_words`], then lower case with one space between words: typed
/// words (a phone keyboard capitalises the first one) and a scanned sheet
/// (the bare words, or the prefixed export) reach the same 12 words.
pub fn normalize_recovery_input(input: &str) -> Zeroizing<String> {
    let words = recovery_words(input);
    let mut out = Zeroizing::new(String::with_capacity(words.len()));
    for (i, word) in words.split_whitespace().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        for c in word.chars() {
            out.extend(c.to_lowercase());
        }
    }
    out
}

/// Why words are not a recovery phrase. It never carries a word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhraseProblem {
    /// Not 12 words: the count given.
    WordCount(usize),
    /// The word at this position (from 1) is not on the recovery word list.
    UnknownWord(usize),
    /// Every word is on the list, but the 12 do not carry their own checksum:
    /// one is wrong or out of order.
    Checksum,
}

/// The full check of normalized words ([`normalize_recovery_input`]): 12
/// words, each on the list, and the phrase's own checksum. The same parse
/// [`crate::UserKey::restore`] runs, so words that pass here restore.
pub fn check_recovery_phrase(normalized: &str) -> Result<(), PhraseProblem> {
    let count = normalized.split_whitespace().count();
    if count != RECOVERY_WORD_COUNT {
        return Err(PhraseProblem::WordCount(count));
    }
    match Mnemonic::parse_in(Language::English, normalized) {
        Ok(_) => Ok(()),
        Err(bip39::Error::UnknownWord(index)) => Err(PhraseProblem::UnknownWord(index + 1)),
        Err(_) => Err(PhraseProblem::Checksum),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORDS: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn bare_words_and_the_qr_export_read_the_same() {
        assert_eq!(recovery_words(WORDS), WORDS);
        assert_eq!(recovery_words(&format!("  {WORDS}\n")), WORDS);
        assert_eq!(recovery_words(&format!("{RECOVERY_QR_PREFIX}{WORDS}\n")), WORDS);
    }

    #[test]
    fn typed_words_are_lower_cased_with_single_spaces() {
        let typed = "Abandon  abandon\tABANDON abandon abandon abandon abandon abandon abandon abandon abandon About\n";
        assert_eq!(normalize_recovery_input(typed).as_str(), WORDS);
        let scanned = format!("{RECOVERY_QR_PREFIX} {WORDS}");
        assert_eq!(normalize_recovery_input(&scanned).as_str(), WORDS);
    }

    #[test]
    fn the_full_check_names_count_word_and_checksum() {
        assert_eq!(check_recovery_phrase(WORDS), Ok(()));
        let eleven = WORDS.rsplit_once(' ').unwrap().0;
        assert_eq!(check_recovery_phrase(eleven), Err(PhraseProblem::WordCount(11)));
        assert_eq!(check_recovery_phrase(""), Err(PhraseProblem::WordCount(0)));
        let unknown = WORDS.replacen("abandon", "abandonx", 3).replacen("abandonx", "abandon", 2);
        assert_eq!(check_recovery_phrase(&unknown), Err(PhraseProblem::UnknownWord(3)));
        // Twelve list words whose checksum does not hold ("about" is the
        // checksum word for eleven "abandon").
        let wrong = WORDS.replace("about", "abandon");
        assert_eq!(check_recovery_phrase(&wrong), Err(PhraseProblem::Checksum));
    }

    #[test]
    fn words_that_pass_the_check_are_the_ones_restore_derives() {
        assert_eq!(
            hex::encode(crate::UserKey::public_key_for_phrase(WORDS).unwrap()),
            "2562276a8902accb0bff0b4f09bc8014bf10639be6734fb4c2ceda9594964205"
        );
        assert!(crate::UserKey::public_key_for_phrase(&WORDS.replace("about", "abandon")).is_err());
    }

    /// Pinned by the SHA-256 of the original prefix
    /// (`printf '%s' 'filament-recovery:v1:' | sha256sum`).
    #[test]
    fn recovery_qr_prefix_is_frozen() {
        use sha2_pake::{Digest, Sha256};
        assert_eq!(
            hex::encode(Sha256::digest(RECOVERY_QR_PREFIX.as_bytes())),
            "bf1a055f157070e84038dd122108ee8f7c68d621bd4118125f40fa1632e0495c"
        );
    }
}
