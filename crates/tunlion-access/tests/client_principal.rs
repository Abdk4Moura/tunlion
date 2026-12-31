//! The client principal is decided in one place. A CONNECT-IP client (`Object::ClientEnrol`) is a
//! subject for connect and route asks that name it, and nothing else; the model
//! (`proofs/access_model.py`, `client_check`) and its vectors pin what it decides. This test pins where
//! the engine decides it: a second reader of the object would be a second copy of the rule.

fn engine() -> String {
    tunlion_source_scan::production(&tunlion_source_scan::source!("../src/engine.rs"))
}

fn count(src: &str, needle: &str) -> usize {
    src.matches(needle).count()
}

/// Only `Engine::client_until` reads the enrolment. Everything else (inside the mesh, grant ends, what a
/// client may ask) goes through it, so a client has one end and one meaning.
#[test]
fn only_client_until_reads_the_client_enrolment() {
    let engine = engine();
    assert_eq!(count(&engine, "Object::ClientEnrol"), 1, "a second reader of ClientEnrol in the engine");
    let at = engine.find("Object::ClientEnrol").unwrap();
    let before = &engine[..at];
    assert!(before.rfind("pub fn client_until").is_some_and(|f| !before[f..].contains("\n    }\n")), "the reader is not client_until");
}

/// The mesh selectors are built from `live` members, never from clients: no rule over all, a group,
/// the default group or a pattern can reach one.
#[test]
fn no_selector_reads_a_client() {
    let selector = tunlion_source_scan::production(&tunlion_source_scan::source!("../src/selector.rs"));
    assert_eq!(count(&selector, "ClientEnrol"), 0, "selectors must not know clients");
    assert_eq!(count(&selector, "client_until"), 0, "selectors must not know clients");
}
