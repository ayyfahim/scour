//! Rulebook helpers: built-in presets and the "never touch" words that are enforced locally.
//!
//! The AI reads the whole Rulebook, but a promise like "never touch folders named Family" is too
//! important to leave to a probability. Those names are pulled out here and enforced in code.

use anyhow::Result;
use std::path::Path;

/// Phrases that start a "keep this" instruction.
const KEEP_TRIGGERS: &[&str] = &[
    "never touch",
    "never delete",
    "never clean",
    "never remove",
    "don't touch",
    "dont touch",
    "do not touch",
    "don't delete",
    "do not delete",
    "hard keep",
];

/// Words that introduce a plain, unquoted list of names.
const NAME_MARKERS: &[&str] = &["named", "called", "containing"];

/// Filler words that are never folder names on their own.
const FILLER: &[&str] = &[
    "a", "active", "all", "and", "any", "anything", "are", "called", "containing", "do", "don't",
    "file", "files", "folder", "folders", "i", "important", "in", "inside", "it", "like", "my",
    "name", "named", "never", "of", "or", "path", "project", "projects", "the", "them", "these",
    "this", "those", "touch", "under", "video", "videos", "with",
];

/// Load a built-in preset by name (`youtube-creator`, `software-developer`, `gamer`).
pub fn load_rulebook_preset(name: &str) -> Option<&'static str> {
    match name.to_lowercase().as_str() {
        "youtube" | "youtube-creator" => {
            Some(include_str!("../../../rules/rulebooks/youtube-creator.md"))
        }
        "dev" | "developer" | "software-developer" => Some(include_str!(
            "../../../rules/rulebooks/software-developer.md"
        )),
        "gamer" | "gaming" => Some(include_str!("../../../rules/rulebooks/gamer.md")),
        _ => None,
    }
}

/// Resolve a preset name, a file path, or inline text into the Rulebook text.
pub fn resolve_rulebook(path_or_preset: &str) -> Result<String> {
    if let Some(preset) = load_rulebook_preset(path_or_preset) {
        return Ok(preset.to_string());
    }
    let p = Path::new(path_or_preset);
    if p.is_file() {
        return Ok(std::fs::read_to_string(p)?);
    }
    Ok(path_or_preset.to_string())
}

/// Collect the folder/file names the user said must never be touched.
///
/// Understands quoted and backticked names, short bullet lists under a "Never touch" heading, and
/// plain sentences such as `never touch folders named Family/Backup` or `Never touch Family.`
pub fn never_touch_words(rulebook: &str) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    let mut in_keep_section = false;

    for line in rulebook.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_lowercase();
        let is_heading = trimmed.starts_with('#');
        let has_trigger = KEEP_TRIGGERS.iter().any(|t| lower.contains(t));

        if is_heading {
            in_keep_section = has_trigger;
            continue;
        }
        if trimmed.is_empty() {
            continue;
        }

        if has_trigger {
            for sentence in split_sentences(trimmed) {
                if let Some(rest) = text_after_trigger(sentence) {
                    let quoted = quoted_names(rest);
                    if quoted.is_empty() {
                        push_all(&mut words, plain_names(rest));
                    } else {
                        push_all(&mut words, quoted);
                    }
                }
            }
            // "Never touch:" on its own line introduces the bullets that follow it.
            in_keep_section = in_keep_section || trimmed.ends_with(':');
        } else if in_keep_section && trimmed.ends_with(':') && !trimmed.starts_with(['-', '*']) {
            // A new plain-text label such as "Clean these:" ends the keep list.
            in_keep_section = false;
        } else if in_keep_section {
            let quoted = quoted_names(trimmed);
            if !quoted.is_empty() {
                push_all(&mut words, quoted);
            } else {
                let bullet = trimmed.trim_start_matches(['-', '*', ' ']).trim_end_matches('.');
                if bullet != trimmed && bullet.split_whitespace().count() <= 3 {
                    push_all(&mut words, vec![bullet.to_string()]);
                }
            }
        }
    }

    words
}

fn push_all(words: &mut Vec<String>, found: Vec<String>) {
    for raw in found {
        let word = raw.trim().trim_matches(['.', ',', ';', ':', '!']);
        // Keep the leading dot of names such as `.git`.
        let word = if raw.trim().starts_with('.') {
            format!(".{word}")
        } else {
            word.to_string()
        };
        if word.chars().count() < 3 || FILLER.contains(&word.to_lowercase().as_str()) {
            continue;
        }
        if !words.iter().any(|w| w.eq_ignore_ascii_case(&word)) {
            words.push(word);
        }
    }
}

/// Split on sentence ends without breaking names such as `.git` or `clip.mp4`.
fn split_sentences(line: &str) -> Vec<&str> {
    line.split_inclusive(". ").collect()
}

fn text_after_trigger(sentence: &str) -> Option<&str> {
    // ASCII lowercasing keeps byte offsets valid for the original text.
    let lower = sentence.to_ascii_lowercase();
    KEEP_TRIGGERS
        .iter()
        .filter_map(|t| lower.find(t).map(|i| i + t.len()))
        .min()
        .map(|start| &sentence[start..])
}

fn quoted_names(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current: Option<(char, String)> = None;
    for ch in text.chars() {
        match current.take() {
            Some((close, name)) if ch == close => out.push(name),
            Some((close, mut name)) => {
                name.push(ch);
                current = Some((close, name));
            }
            None => {
                let close = match ch {
                    '"' => Some('"'),
                    '`' => Some('`'),
                    '\u{201c}' => Some('\u{201d}'),
                    _ => None,
                };
                current = close.map(|c| (c, String::new()));
            }
        }
    }
    out
}

fn plain_names(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let after_marker = NAME_MARKERS
        .iter()
        .filter_map(|m| lower.find(m).map(|i| i + m.len()))
        .min();

    if let Some(start) = after_marker {
        return split_list(&text[start..]);
    }

    // No "named ..." marker: trust capitalised words, or very short phrases like "family".
    let list = split_list(text);
    // After a colon, the same goes for each item: ": wedding, family, tax papers".
    let short = |t: &str| t.split_whitespace().count() <= 2;
    let short_phrase = match text.trim_start().strip_prefix(':') {
        Some(listed) => listed.split([',', '/', '&', ';']).all(short),
        None => short(text),
    };
    list.into_iter()
        .filter(|name| {
            short_phrase
                || name.starts_with('.')
                || name.chars().next().is_some_and(char::is_uppercase)
        })
        .collect()
}

fn split_list(text: &str) -> Vec<String> {
    text.split([',', '/', '&', ';'])
        .flat_map(|part| {
            let mut names = Vec::new();
            let mut current: Vec<&str> = Vec::new();
            for word in part.split_whitespace() {
                // Keep a leading dot: `.git` is a different name than `git`.
                let bare = word
                    .trim_matches([':', '!', '(', ')', '\''])
                    .trim_end_matches(['.', ':', '!']);
                if FILLER.contains(&bare.to_lowercase().as_str()) || bare.is_empty() {
                    if !current.is_empty() {
                        names.push(current.join(" "));
                        current.clear();
                    }
                } else {
                    current.push(bare);
                }
            }
            if !current.is_empty() {
                names.push(current.join(" "));
            }
            names
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_lowercase_lists_are_enforced() {
        assert_eq!(
            never_touch_words("Never touch: wedding, family, tax papers"),
            ["wedding", "family", "tax papers"]
        );
        assert_eq!(never_touch_words("Never touch wedding, family."), ["wedding", "family"]);
        assert!(never_touch_words("Never touch things that look important to me").is_empty());
    }

    #[test]
    fn presets_expose_their_hard_keep_names() {
        let words = never_touch_words(load_rulebook_preset("youtube-creator").unwrap());
        for expected in ["Family", "Personal", "Backup", "Archive", "Taxes", "Photos", "Clients"] {
            assert!(words.iter().any(|w| w == expected), "{expected} in {words:?}");
        }
        // Names from the "What I want to clean" section must not leak in.
        assert!(!words.iter().any(|w| w.contains("thumbnail")), "{words:?}");
        assert!(!words.iter().any(|w| w == "Active"), "{words:?}");

        let dev = never_touch_words(load_rulebook_preset("software-developer").unwrap());
        assert!(dev.iter().any(|w| w == ".git"), "{dev:?}");
        assert!(!dev.iter().any(|w| w == "node_modules"), "{dev:?}");
    }

    #[test]
    fn plain_sentences_work_without_quotes() {
        let words = never_touch_words(
            "Many old YouTube videos are scattered here, I don't need them. \
             Never touch folders named Family/Backup or Wedding Photos. Clean Downloads too.",
        );
        assert_eq!(words, vec!["Family", "Backup", "Wedding Photos"]);
        assert_eq!(never_touch_words("Clean old stuff. Never touch Family."), vec!["Family"]);
        assert_eq!(never_touch_words("never touch family"), vec!["family"]);
        assert_eq!(never_touch_words("Never touch:\n- Kids\n- Tax 2024"), vec!["Kids", "Tax 2024"]);
        assert_eq!(never_touch_words("Never touch source code, .git, or Backups."), vec![".git", "Backups"]);
        assert!(never_touch_words("Clean everything older than 30 days").is_empty());
    }
}
