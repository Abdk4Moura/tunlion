//! Checking the person's copy of the recovery words, and naming what is wrong
//! with typed words at restore.
//!
//! First run shows the 12 words once, clears them, and asks for three random
//! positions typed from the copy. A wrong word gets one line of prose and the
//! same position again; Esc goes back to the words. Three words prove the copy
//! exists, not that every word on it is right, so restore checks the full
//! phrase (count, word list, checksum) and says which of those failed.
//!
//! Interactive only: `init --recovery-file`, `init --json`, and a setup that
//! exported the phrase with `--phrase-out` never reach this module. A piped
//! stdin never gets here either: `init` refuses its missing flags first, so a
//! script cannot block on a check.
//!
//! The wording matches the Android app (android-ux-spec section 22.1) word for
//! word, except where the table names a button the CLI does not have: the CLI
//! prints the two controls in its key legend and asks the fields as lines.
//! Change both platforms or neither.

use crate::codeentry::{self, LineAnswer, LineOpts};
use crate::ui;
use anyhow::Result;
use tunlion_owner_proof::phrase::{PhraseProblem, WORDS};
use zeroize::Zeroizing;

/// How many positions the check asks for.
pub(crate) const ASKED: usize = 3;

/// The words screen: the existing CLI screen, plus the quiet line from
/// section 22.1 with the CLI's "on this computer".
pub(crate) const SHOW_TITLE: &str = "TUNLION / YOUR WAY BACK";
pub(crate) const SHOW_WARN: &str = "Anyone with these words can become you.";
pub(crate) const SHOW_KEEP: &str = "Write them somewhere offline. Tunlion cannot reset them.";
pub(crate) const SHOW_QUIET: &str =
    "Your identity is saved on this computer only after you confirm. Going back discards these words.";

/// The check screen, from section 22.1. The controls are the same words the
/// app uses on its buttons; here they sit in the live key legend.
pub(crate) const CHECK_TITLE: &str = "Check three words";
pub(crate) const FINISH: &str = "Finish setup";
pub(crate) const SHOW_AGAIN: &str = "Show the words again";

/// The question for one position (1-based), as a line prompt.
pub(crate) fn word_prompt(position: usize) -> String {
    format!("  Word {position}: ")
}

/// The sentence above the fields: the three positions, ascending.
pub(crate) fn check_lead(asked: [usize; ASKED]) -> String {
    format!(
        "Type words {}, {} and {} from your paper.",
        asked[0], asked[1], asked[2]
    )
}

/// The two controls, in the CLI's live key legend.
pub(crate) fn controls_line() -> String {
    format!("  Enter  {FINISH}  \u{b7}  Esc  {SHOW_AGAIN}")
}

/// The answer to a word that is not the one at `position`.
pub(crate) fn mismatch_text(position: usize) -> String {
    format!("That doesn't match word {position}. Check your paper and try again.")
}

/// The prose for typed recovery words that do not restore.
pub(crate) fn problem_text(problem: PhraseProblem) -> String {
    match problem {
        PhraseProblem::Count(n) => format!("A recovery phrase is {} words; this has {n}.", WORDS),
        PhraseProblem::UnknownWord(at) => {
            format!("Word {at} is not a recovery word. Check its spelling on your copy.")
        }
        PhraseProblem::Checksum => {
            "These words do not form a recovery phrase: one is wrong, or two are swapped. Check each against your copy."
                .to_string()
        }
    }
}

/// Check typed words for restore: the prose for what is wrong, or the words
/// as restore reads them (lowercase, single spaces).
pub(crate) fn checked_phrase(text: &str) -> std::result::Result<Zeroizing<String>, String> {
    tunlion_owner_proof::phrase::check(text).map_err(problem_text)?;
    Ok(Zeroizing::new(
        text.split_whitespace().map(str::to_lowercase).collect::<Vec<_>>().join(" "),
    ))
}

/// Three distinct positions (1-based, ascending) drawn from `next_byte`.
/// Bytes of 252 and up are skipped so every position is equally likely.
pub(crate) fn positions_from(mut next_byte: impl FnMut() -> u8) -> [usize; ASKED] {
    let mut picked: Vec<usize> = Vec::with_capacity(ASKED);
    while picked.len() < ASKED {
        let byte = next_byte();
        if usize::from(byte) >= 252 {
            continue;
        }
        let position = usize::from(byte) % WORDS + 1;
        if !picked.contains(&position) {
            picked.push(position);
        }
    }
    picked.sort_unstable();
    [picked[0], picked[1], picked[2]]
}

fn random_byte() -> u8 {
    let mut byte = [0u8; 1];
    getrandom::getrandom(&mut byte).expect("the system random source is available");
    byte[0]
}

/// Whether `typed` is `expected`: case and surrounding spaces do not matter.
pub(crate) fn matches(expected: &str, typed: &str) -> bool {
    typed.trim().eq_ignore_ascii_case(expected)
}

/// What one answer does to the check.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Right word: ask the next position.
    Next,
    /// Wrong word: say so and ask the same position.
    Again,
    /// Esc: show the words again.
    ShowWords,
}

/// Pure: the step one answer at `position` takes.
pub(crate) fn step(words: &[&str], position: usize, answer: &LineAnswer) -> Step {
    match answer {
        LineAnswer::Line(typed) if matches(words[position - 1], typed) => Step::Next,
        LineAnswer::Line(_) => Step::Again,
        _ => Step::ShowWords,
    }
}

/// Print the 12 words in a 3 by 4 grid with their positions, and the quiet
/// line that says nothing is saved until the check passes.
pub(crate) fn show_words(words: &[&str]) {
    ui::critical(&ui::paint(ui::Tone::Brand, &format!("  {SHOW_TITLE}")));
    ui::critical("");
    ui::critical(&format!("  {SHOW_WARN}"));
    ui::critical(&format!("  {SHOW_KEEP}"));
    ui::critical("");
    for line in word_grid(words) {
        ui::critical(&line);
    }
    ui::critical("");
    ui::critical(&ui::paint(ui::Tone::Dim, &format!("  {SHOW_QUIET}")));
}

/// The grid rows: positions with their words, four to a row. Pure.
pub(crate) fn word_grid(words: &[&str]) -> Vec<String> {
    words
        .chunks(4)
        .enumerate()
        .map(|(row, chunk)| {
            let cells = chunk
                .iter()
                .enumerate()
                .map(|(column, word)| format!("{:>2}  {:<10}", row * 4 + column + 1, word))
                .collect::<Vec<_>>()
                .join("   ");
            format!("     {cells}")
        })
        .collect()
}

fn clear_screen() -> Result<()> {
    crossterm::execute!(
        std::io::stderr(),
        crossterm::terminal::Clear(crossterm::terminal::ClearType::All),
        crossterm::cursor::MoveTo(0, 0)
    )?;
    Ok(())
}

/// The check loop, with its screen and input injected so every step (a wrong
/// word at each position, Esc, the order of the questions) is tested without
/// a terminal.
///
/// `show` draws the words and waits for the person (a QR export lives there
/// too); `clear` wipes the screen between the words and the check; `read` asks
/// one position; `say` prints one line of the check screen.
fn check_copy_with(
    words: &[&str],
    asked: [usize; ASKED],
    show: &mut dyn FnMut() -> Result<()>,
    clear: &mut dyn FnMut() -> Result<()>,
    read: &mut dyn FnMut(usize) -> Result<LineAnswer>,
    say: &mut dyn FnMut(&str),
) -> Result<()> {
    'shown: loop {
        clear()?;
        show()?;
        // The check reads the copy the person WROTE DOWN, so the words leave
        // the screen first. The caller is on the alternate screen, so the
        // words never reach the scrollback.
        clear()?;
        say(&ui::paint(ui::Tone::Brand, &format!("  {CHECK_TITLE}")));
        say("");
        say(&format!("  {}", check_lead(asked)));
        say("");
        say(&controls_line());
        say("");
        for &position in &asked {
            loop {
                let answer = read(position)?;
                let next = step(words, position, &answer);
                if let LineAnswer::Line(typed) = answer {
                    drop(Zeroizing::new(typed));
                }
                match next {
                    Step::Next => break,
                    Step::Again => say(&format!("  {}", mismatch_text(position))),
                    Step::ShowWords => continue 'shown,
                }
            }
        }
        return Ok(());
    }
}

/// Show the words (`show` draws them and waits for the person), clear them,
/// and ask for three random positions. Esc at a position shows the words
/// again and returns to the check with the same positions. Nothing is saved
/// unless all three match.
pub(crate) fn check_copy(words: &[&str], mut show: impl FnMut() -> Result<()>) -> Result<()> {
    use std::io::IsTerminal as _;
    let asked = positions_from(random_byte);
    let mut clear = clear_screen;
    let mut read = |position: usize| -> Result<LineAnswer> {
        let answer = codeentry::read_line(&word_prompt(position), LineOpts::default())?;
        if answer == LineAnswer::Interrupted {
            codeentry::leave_alt_screen();
            crate::exit_codes::interrupted_exit(crate::exit_codes::INTERRUPTED);
        }
        // End of a piped stdin is not Esc: there is no one to show the words
        // to. This path is interactive-only, so it should not happen; if it
        // does, refuse instead of looping.
        if answer == LineAnswer::Cancelled && !std::io::stdin().is_terminal() {
            return Err(crate::policy::cancelled());
        }
        Ok(answer)
    };
    let mut say = |line: &str| ui::critical(line);
    check_copy_with(words, asked, &mut show, &mut clear, &mut read, &mut say)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The BIP39 test vector for entropy 0x7f..: a real, checksum-valid phrase.
    const WORDS12: [&str; 12] = [
        "legal", "winner", "thank", "year", "wave", "sausage", "worth", "useful", "legal", "winner",
        "thank", "yellow",
    ];

    fn line(text: &str) -> LineAnswer {
        LineAnswer::Line(text.to_string())
    }

    /// The word the check expects at a 1-based position.
    fn word_at(position: usize) -> &'static str {
        WORDS12[position - 1]
    }

    /// Run the check with scripted answers; return the positions asked (in
    /// order, including repeats after a mismatch) and the lines it printed.
    fn drive(answers: Vec<LineAnswer>) -> (Vec<usize>, Vec<String>) {
        let mut answers = answers.into_iter();
        let mut asked = Vec::new();
        let mut said = Vec::new();
        let mut read = |position: usize| -> Result<LineAnswer> {
            asked.push(position);
            Ok(answers.next().expect("the script has an answer for every question"))
        };
        let mut show = || -> Result<()> { Ok(()) };
        let mut clear = || -> Result<()> { Ok(()) };
        let mut say = |text: &str| said.push(text.to_string());
        check_copy_with(&WORDS12, [2, 5, 8], &mut show, &mut clear, &mut read, &mut say)
            .expect("the scripted check finishes");
        (asked, said)
    }

    #[test]
    fn three_distinct_positions_in_range() {
        let mut bytes = [255u8, 0, 12, 24, 5, 3].into_iter();
        // 255 is skipped, 0, 12 and 24 are all position 1, then 5 -> 6, 3 -> 4.
        assert_eq!(positions_from(|| bytes.next().unwrap()), [1, 4, 6]);
        for seed in 0..=255u8 {
            let mut n = seed;
            let p = positions_from(|| {
                n = n.wrapping_mul(37).wrapping_add(11);
                n
            });
            assert!(p[0] < p[1] && p[1] < p[2] && p[0] >= 1 && p[2] <= WORDS, "{p:?}");
        }
    }

    #[test]
    fn a_word_matches_ignoring_case_and_surrounding_spaces() {
        assert!(matches("legal", "legal"));
        assert!(matches("legal", "  LEGAL "));
        assert!(!matches("legal", "LeGa l"));
        assert!(!matches("legal", "legality"));
        assert!(!matches("legal", ""));
    }

    /// A wrong answer at each of the three positions re-asks THAT position,
    /// and the right answer then moves on.
    #[test]
    fn every_wrong_word_re_asks_its_own_position() {
        let (asked, said) = drive(vec![
            line("nope"),
            line(&word_at(2).to_uppercase()), // case is not what is checked
            line("nope"),
            line(word_at(5)),
            line("nope"),
            line(word_at(8)),
        ]);
        assert_eq!(asked, vec![2, 2, 5, 5, 8, 8]);
        for position in [2usize, 5, 8] {
            let expected = format!("  {}", mismatch_text(position));
            assert!(said.contains(&expected), "missing {expected:?} in {said:?}");
        }
    }

    /// Esc at the check shows the words again and returns to the check with
    /// the same three positions; nothing before the last word has finished it.
    #[test]
    fn esc_shows_the_words_and_returns_to_the_same_positions() {
        let mut answers = vec![
            LineAnswer::Cancelled,
            line(word_at(2)),
            line(word_at(5)),
            line(word_at(8)),
        ]
        .into_iter();
        let mut asked = Vec::new();
        let mut screens = 0usize;
        let mut read = |position: usize| -> Result<LineAnswer> {
            asked.push(position);
            Ok(answers.next().expect("scripted"))
        };
        let mut show = || -> Result<()> {
            screens += 1;
            Ok(())
        };
        let mut clear = || -> Result<()> { Ok(()) };
        let mut say = |_: &str| {};
        check_copy_with(&WORDS12, [2, 5, 8], &mut show, &mut clear, &mut read, &mut say)
            .expect("the check finishes after the words are shown again");
        assert_eq!(screens, 2, "Esc draws the words a second time");
        assert_eq!(asked, vec![2, 2, 5, 8], "the same positions, from the start");
    }

    #[test]
    fn the_screen_uses_the_spec_strings() {
        assert_eq!(CHECK_TITLE, "Check three words");
        assert_eq!(FINISH, "Finish setup");
        assert_eq!(SHOW_AGAIN, "Show the words again");
        assert_eq!(
            check_lead([4, 9, 11]),
            "Type words 4, 9 and 11 from your paper."
        );
        assert_eq!(word_prompt(4), "  Word 4: ");
        assert_eq!(
            mismatch_text(11),
            "That doesn't match word 11. Check your paper and try again."
        );
        assert!(controls_line().contains(FINISH) && controls_line().contains(SHOW_AGAIN));
        assert!(SHOW_QUIET.contains("on this computer"));
        assert!(!SHOW_QUIET.contains("phone"));
    }

    #[test]
    fn the_grid_numbers_every_word() {
        let grid = word_grid(&WORDS12);
        assert_eq!(grid.len(), 3);
        assert!(grid[0].contains(" 1  legal") && grid[0].contains(" 4  year"), "{:?}", grid[0]);
        assert!(grid[2].contains("12  yellow"), "{:?}", grid[2]);
    }

    /// Restore says which part of the phrase is wrong.
    #[test]
    fn restore_names_the_problem() {
        let good = WORDS12.join(" ");
        assert_eq!(checked_phrase(&good.to_uppercase()).unwrap().as_str(), good.as_str());
        assert_eq!(
            checked_phrase("legal winner").unwrap_err(),
            "A recovery phrase is 12 words; this has 2."
        );
        let typo = good.replacen("wave", "wavv", 1);
        assert!(checked_phrase(&typo).unwrap_err().starts_with("Word 5 is not a recovery word"));
        let swapped = good.replacen("yellow", "year", 1);
        assert!(checked_phrase(&swapped).unwrap_err().contains("one is wrong, or two are swapped"));
    }
}
