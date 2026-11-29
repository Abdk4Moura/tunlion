use super::{sha256_matches, valid_sha256};

const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn accepts_only_a_well_formed_sha256() {
    assert!(valid_sha256(HASH));
    assert!(valid_sha256(&HASH.to_uppercase()));
    assert!(!valid_sha256("abcd"));
    assert!(!valid_sha256(&format!("{HASH}00")));
    assert!(!valid_sha256(&"z".repeat(64)));
}

#[test]
fn compares_digest_hex_case_insensitively_and_requires_a_digest() {
    assert!(sha256_matches(HASH, Some(HASH)));
    assert!(sha256_matches(HASH, Some(&HASH.to_uppercase())));
    assert!(!sha256_matches(HASH, None));
    assert!(!sha256_matches(HASH, Some(&"f".repeat(64))));
    assert!(!sha256_matches("invalid", Some(HASH)));
}
