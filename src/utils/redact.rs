//! Hides secrets (passwords, option values) in text a child printed (pure).
//!
//! The text is cleaned here, before the last search: it is cleaned whenever it
//! is shown, and what [`crate::utils::untrusted`] drops then (colours, NUL, …)
//! could be all that keeps the two halves of a secret apart.

use std::cmp::Reverse;

use crate::utils::bounded_process::without_cut_line;
use crate::utils::untrusted::clean_lines;

/// Shortest secret worth looking for, in bytes: the minimum of a password. A
/// shorter one could be a part of any word.
pub const SECRET_MIN_LEN: usize = 8;

/// What a secret is replaced by.
const MASK: &str = "***";

/// `text`, cleaned ([`clean_lines`]), with every secret replaced by `***`: as it
/// is, and as the cleaned text would show it, whatever white space is in it. A
/// changed form (e.g. escaped, reversed or cut) is not recognized, so a line that
/// e2sp itself cut is dropped ([`without_cut_line`]).
///
/// # Arguments
///
/// * `text` - What a child printed.
/// * `secrets` - In any order; not empty strings.
pub fn hide_secrets(text: &str, secrets: &[&str]) -> String {
    // First as it is: a control sequence in front can take a part of it along.
    let hidden = longest_first(secrets.to_vec())
        .iter()
        .fold(without_cut_line(text).into_owned(), |text, secret| {
            text.replace(secret, MASK)
        });
    let shown = secrets.iter().filter_map(|secret| shown_form(secret));
    longest_first(shown.collect())
        .iter()
        .fold(clean_lines(&hidden), |text, secret| {
            hide_shown(&text, secret)
        })
}

/// `secrets` ordered so that one which is a part of another comes after it.
fn longest_first<T: AsRef<str>>(mut secrets: Vec<T>) -> Vec<T> {
    secrets.sort_by_key(|secret| Reverse(secret.as_ref().len()));
    secrets
}

/// `secret` as cleaned text can show it, each run of white space as one space;
/// `None` if that is too short to look for ([`SECRET_MIN_LEN`]).
fn shown_form(secret: &str) -> Option<String> {
    let clean = clean_lines(secret);
    let form = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    (form.len() >= SECRET_MIN_LEN).then_some(form)
}

/// Replaces each occurrence of `form` in `text`.
///
/// # Arguments
///
/// * `text` - Cleaned text.
/// * `form` - From [`shown_form`].
fn hide_shown(text: &str, form: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(first) = rest.chars().next() {
        if let Some(after) = strip_form(rest, form) {
            out.push_str(MASK);
            rest = after;
        } else {
            out.push(first);
            rest = &rest[first.len_utf8()..];
        }
    }
    out
}

/// What follows `form` at the start of `text`, if it is there. A space of `form`
/// stands for any white space, also line breaks: the terminal layout turns all
/// of it into one space.
fn strip_form<'a>(text: &'a str, form: &str) -> Option<&'a str> {
    let mut words = form.split(' ');
    let first = text.strip_prefix(words.next()?)?;
    words.try_fold(first, |rest, word| {
        let next = rest.trim_start();
        (next.len() < rest.len())
            .then(|| next.strip_prefix(word))
            .flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::bounded_process::truncated;
    use crate::utils::untrusted::{clean_line, inline, quoted, quoted_block};

    /// Everything the cleaner drops, alone and combined.
    const DROPPED: [&str; 12] = [
        "\0",
        "\u{1}",
        "\u{7}",
        "\u{8}",
        "\u{7f}",
        "\u{85}",
        "\u{1b}[0m",
        "\u{1b}[1;31m",
        "\u{1b}]0;title\u{7}",
        "\u{9b}0m",
        "\u{1b}(B",
        "\u{1b}[0m\0\u{1b}[1m",
    ];

    /// Asserts that no way to show `text` after hiding `secrets` has one of
    /// them, or a mask too few.
    fn assert_hidden(text: &str, secrets: &[&str], masks: usize) {
        let hidden = hide_secrets(text, secrets);
        let cleaned = hidden.split('\n').map(clean_line).collect::<String>();
        let forms = [quoted(&hidden), quoted_block(&hidden), inline(&hidden)];
        for shown in forms.iter().chain([&hidden, &cleaned]) {
            for secret in secrets {
                let one_line = secret.split_whitespace().collect::<Vec<_>>().join(" ");
                for form in [*secret, &clean_lines(secret), &one_line] {
                    assert!(!shown.contains(form), "{text:?} -> {shown:?}");
                }
            }
            assert_eq!(shown.matches(MASK).count(), masks, "{text:?} -> {shown:?}");
        }
    }

    #[test]
    fn a_secret_is_hidden_wherever_something_is_dropped_from_it() {
        let secret = "Aé1-Pass w0rd";
        for dropped in DROPPED {
            for (at, _) in secret.char_indices() {
                let (start, end) = secret.split_at(at);
                let split = format!("Error: '{start}{dropped}{end}' and {start}{dropped}{end}\n");
                assert_hidden(&split, &[secret], 2);
            }
            // Between any two characters at once.
            let everywhere: String = secret
                .chars()
                .flat_map(|c| [c.into(), dropped.to_string()])
                .collect();
            assert_hidden(&everywhere, &[secret], 1);
        }
    }

    /// `ESC [` takes the next letter with it: the rest would be shown.
    #[test]
    fn a_control_sequence_in_front_cannot_cut_a_secret() {
        for start in ["\u{1b}[", "\u{9b}", "\u{1b}", "\u{1b}[1"] {
            let hidden = hide_secrets(&format!("x {start}Secret-pass-1"), &["Secret-pass-1"]);
            assert!(!hidden.contains("ecret"), "{hidden:?}");
        }
    }

    /// Option values can hold anything, and are shown cleaned too.
    #[test]
    fn a_secret_that_is_changed_by_cleaning_is_hidden() {
        for secret in [
            "li\u{1b}[31mcence\0-1234",
            "key\u{200b}-123456",
            "\ttabs\tand  spaces ",
            "two lines\r\nof a value\n",
        ] {
            assert_hidden(&format!("a {secret} b"), &[secret], 1);
            let mut halves = format!("a {secret} b");
            halves.insert(3, '\0');
            assert_hidden(&halves, &[secret], 1);
        }
    }

    /// Runs of white space are shown as one space, line breaks too.
    #[test]
    fn white_space_does_not_tell_a_secret_apart() {
        for text in [
            "my  pass\tphrase",
            "my\npass\r\nphrase",
            "my \0 pass\u{a0}phrase",
        ] {
            assert_hidden(text, &["my pass phrase"], 1);
        }
        for other in ["mypass phrase", "my pass-phrase", "my pass"] {
            assert_eq!(hide_secrets(other, &["my pass phrase"]), other);
        }
    }

    #[test]
    fn a_secret_that_is_a_part_of_another_leaves_no_rest() {
        let secrets = ["Secret-1", "Secret-1-long", "Se\0\0\0\0\0\0cret-1"];
        for text in ["Secret-1-long Secret-1", "Secr\0et-1-long Secr\0et-1"] {
            assert_eq!(hide_secrets(text, &secrets), "*** ***");
        }
    }

    /// Whatever part of the secret was kept.
    #[test]
    fn a_secret_cut_at_the_output_limit_is_not_shown() {
        let secret = "Secret-pass-1";
        for end in 1..=secret.len() {
            let text = truncated(&format!("a {secret}\nb {}", &secret[..end]));
            assert_eq!(hide_secrets(&text, &[secret]), truncated("a ***"));
        }
    }

    /// `aab` starts at the second character: a search must not skip it.
    #[test]
    fn a_secret_after_a_part_of_itself_is_found() {
        assert_eq!(hide_secrets("aaab 123456", &["aab 123456"]), "a***");
    }

    /// What is left of it when cleaned is too short to be told from other text.
    #[test]
    fn a_secret_of_dropped_characters_hides_only_itself() {
        let secret = "a\0\0\0\0\0\0\0\0";
        assert_eq!(
            hide_secrets(&format!("a cat {secret}"), &[secret]),
            "a cat ***"
        );
        assert_eq!(shown_form("a\0bcdefg"), None);
        assert_eq!(shown_form("a\0bcdefgh").as_deref(), Some("abcdefgh"));
    }

    #[test]
    fn other_text_is_only_cleaned() {
        let text = "\u{1b}[31mError:\u{1b}[0m é\tnot  found\r\n\nend\n";
        let expected = "Error: é\tnot  found\n\n\nend\n";
        assert_eq!(hide_secrets(text, &["Secret-pass-1"]), expected);
        assert_eq!(hide_secrets(text, &[]), expected);
        assert_eq!(quoted(expected), quoted(text), "it is shown the same");
    }
}
