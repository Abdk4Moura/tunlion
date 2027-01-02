//! Rendering only: shared enrollment facts never become effective-access claims.
use filament_id::enrollment::{EnrollmentReview, Relationship};

const TERMINAL_WARNING: &str = "  Terminal access is included: OWNER-EQUIVALENT command execution as the serving user.";

pub(crate) fn lines(review: &EnrollmentReview) -> Vec<String> {
    lines_named(review, None)
}

/// [`lines`], naming the device when the owner named it. One of the owner's
/// own devices gets one line (what it becomes and may do) and, when it asks
/// for a shell, the owner-equivalent warning.
fn lines_named(review: &EnrollmentReview, name: Option<&str>) -> Vec<String> {
    if review.relationship == Relationship::OwnDevice {
        let mut lines = vec![crate::render::wording_own_device_intro(name, &review.requested_capabilities)];
        if review.requests("shell") {
            lines.push(TERMINAL_WARNING.into());
        }
        return lines;
    }
    let relationship = match review.relationship {
        Relationship::OrdinaryPair => "ordinary pairing (no fleet membership)",
        Relationship::OwnDevice => "your device (requests fleet membership)",
        Relationship::OtherPerson => "someone else's device (no fleet membership)",
        Relationship::TemporaryWorker => "temporary worker (not a lasting fleet member)",
        Relationship::Unknown => "relationship not stated by this invitation",
    };
    let mut lines = vec![format!("  Relationship: {relationship}")];
    if review.relationship.requests_fleet_membership() {
        lines.push("  Certified siblings discover each other and can send files into their inboxes by default.".into());
    }
    lines.push(format!("  Requested permissions: {}", if review.requested_capabilities.is_empty() {
        "none".into()
    } else {
        review.requested_capabilities.join(", ")
    }));
    if review.requests("mount") {
        lines.push("  Folder access is included in this request, subject to the receiver's share bounds.".into());
    }
    if review.requests("shell") {
        lines.push(TERMINAL_WARNING.into());
    }
    lines.push("  This reviews the request; access is not confirmed until enrollment and the receiver's checks succeed.".into());
    lines
}

pub(crate) fn show(relationship: Relationship, capabilities: &[String]) {
    show_named(relationship, capabilities, None);
}

/// [`show`] for a device the owner named (`tunlion add laptop`).
pub(crate) fn show_named(relationship: Relationship, capabilities: &[String], name: Option<&str>) {
    let review = EnrollmentReview::new(relationship, capabilities);
    for line in lines_named(&review, name) { crate::ui::say(&line); }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_and_code_reviews_share_the_same_facts() {
        let requested = vec!["transfer".into(), "mount".into()];
        let review = EnrollmentReview::new(Relationship::OtherPerson, &requested);
        let text = lines(&review).join("\n");
        assert!(text.contains("Folder access is included"));
        assert!(!text.contains("Terminal access is included"));
        assert!(text.contains("access is not confirmed"));
        assert!(!text.contains("will not get access to folders"));
    }

    /// The owner's own device: one short line that says what happens and what
    /// it may do, nothing else unless it asks for a shell.
    #[test]
    fn an_own_device_is_one_line_unless_it_asks_for_a_shell() {
        let plain = lines(&EnrollmentReview::new(Relationship::OwnDevice, &["transfer".into()]));
        assert_eq!(plain, vec!["  Adding one of your own devices. It may send you files.".to_string()]);
        let named = lines_named(&EnrollmentReview::new(Relationship::OwnDevice, &["transfer".into(), "mount".into()]), Some("studio"));
        assert_eq!(named, vec!["  Adding studio as one of your own devices. It may open your shared folder and send you files.".to_string()]);
        let shell = lines(&EnrollmentReview::new(Relationship::OwnDevice, &["transfer".into(), "shell".into()])).join("\n");
        assert!(shell.contains("OWNER-EQUIVALENT"), "{shell}");
        for text in [plain.join("\n"), named.join("\n"), shell] {
            assert!(!text.contains('\u{2014}') && !text.contains('\u{b7}'), "{text}");
        }
    }

    #[test]
    fn workers_and_external_people_are_never_described_as_fleet_members() {
        for relationship in [Relationship::TemporaryWorker, Relationship::OtherPerson] {
            let text = lines(&EnrollmentReview::new(relationship, &["transfer".into()])).join("\n");
            assert!(!text.contains("requests fleet membership"));
            assert!(!text.contains("Certified siblings"));
        }
    }

    #[test]
    fn terminal_authority_is_named_only_when_requested() {
        let review = EnrollmentReview::new(Relationship::OtherPerson, &["shell".into()]);
        assert!(lines(&review).join("\n").contains("OWNER-EQUIVALENT"));
    }
}
