//! The files of a script: an `Entrypoint` and what it needs, selected with
//! `Include` / `Exclude` patterns ("Fluent Bit inspired").
//!
//! - `Include`: shell wildcards `*`, `?`, `[abc]`, `[a-z]`, `[!a]` within one
//!   folder, and `**` for any number of subfolders (`tools/lib/**`). As in a
//!   shell, hidden files are only matched when the pattern writes the dot.
//!   A pattern matching nothing is an error.
//! - `Exclude`: matched against the whole path, `*` crossing folders
//!   (`*.pyc` at any depth, `*/old.sh` for a name in any folder).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

/// A file sent with a script: its text, or base64 when it is not UTF-8.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ScriptFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    base64: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    executable: bool,
}

impl std::fmt::Debug for ScriptFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScriptFile")
            .field("bytes", &self.bytes().map(|bytes| bytes.len()))
            .field("executable", &self.executable)
            .finish()
    }
}

impl ScriptFile {
    pub fn new(content: Vec<u8>, executable: bool) -> Self {
        // NUL cannot be part of a shell command's text
        match String::from_utf8(content) {
            Ok(text) if !text.contains('\0') => Self {
                text: Some(text),
                base64: None,
                executable,
            },
            Ok(text) => Self {
                text: None,
                base64: Some(STANDARD.encode(text)),
                executable,
            },
            Err(not_text) => Self {
                text: None,
                base64: Some(STANDARD.encode(not_text.as_bytes())),
                executable,
            },
        }
    }

    pub fn text(&self) -> Option<&str> {
        self.text.as_deref()
    }

    pub fn is_executable(&self) -> bool {
        self.executable
    }

    pub fn bytes(&self) -> Result<Vec<u8>, String> {
        match (&self.text, &self.base64) {
            (Some(text), None) => Ok(text.clone().into_bytes()),
            (None, Some(encoded)) => STANDARD.decode(encoded).map_err(|e| e.to_string()),
            _ => Err("a file has either Text or Base64".to_string()),
        }
    }
}

/// A path below a script's files: relative, never leaving them, the same on
/// every OS.
pub(crate) fn check_path(path: &str) -> Result<(), String> {
    let inside = !path.is_empty()
        && !path.contains(['\\', ':', '\0', '\n', '\r'])
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."));
    if inside {
        Ok(())
    } else {
        Err(format!(
            "{path:?}: a relative path with / between folders, without . or .. or \\ or :"
        ))
    }
}

enum Token {
    Char(char),
    Any,
    Star,
    Set {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

fn tokens(pattern: &str) -> Vec<Token> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        match chars[at] {
            '*' => out.push(Token::Star),
            '?' => out.push(Token::Any),
            '[' => {
                let negated = matches!(chars.get(at + 1), Some('!' | '^'));
                let start = at + 1 + usize::from(negated);
                // a `]` right after the opening is a member of the set
                let end = (start + 1..chars.len()).find(|i| chars[*i] == ']');
                match end {
                    Some(end) => {
                        let mut ranges = Vec::new();
                        let mut i = start;
                        while i < end {
                            if i + 2 < end && chars[i + 1] == '-' {
                                ranges.push((chars[i], chars[i + 2]));
                                i += 3;
                            } else {
                                ranges.push((chars[i], chars[i]));
                                i += 1;
                            }
                        }
                        out.push(Token::Set { negated, ranges });
                        at = end;
                    }
                    None => out.push(Token::Char('[')),
                }
            }
            other => out.push(Token::Char(other)),
        }
        at += 1;
    }
    out
}

fn wildcard(pattern: &str, text: &str) -> bool {
    let pattern = tokens(pattern);
    let text: Vec<char> = text.chars().collect();
    let (mut p, mut t) = (0, 0);
    // the last `*`, and how far it was stretched
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        let one = match pattern.get(p) {
            Some(Token::Star) => {
                star = Some((p, t));
                p += 1;
                continue;
            }
            Some(Token::Any) => true,
            Some(Token::Char(c)) => *c == text[t],
            Some(Token::Set { negated, ranges }) => {
                ranges
                    .iter()
                    .any(|(from, to)| (*from..=*to).contains(&text[t]))
                    != *negated
            }
            None => false,
        };
        if one {
            p += 1;
            t += 1;
        } else if let Some((at, stretched)) = star {
            star = Some((at, stretched + 1));
            p = at + 1;
            t = stretched + 1;
        } else {
            return false;
        }
    }
    pattern[p..]
        .iter()
        .all(|token| matches!(token, Token::Star))
}

fn included(pattern: &str, path: &str) -> bool {
    let pattern: Vec<&str> = pattern.trim_start_matches("./").split('/').collect();
    let path: Vec<&str> = path.split('/').collect();
    let part = |pattern: &str, name: &str| {
        (!name.starts_with('.') || pattern.starts_with('.')) && wildcard(pattern, name)
    };
    // matches[t]: the pattern read so far matches the first t parts
    let mut matches = vec![false; path.len() + 1];
    matches[0] = true;
    for (index, piece) in pattern.iter().enumerate() {
        let mut next = vec![false; path.len() + 1];
        if *piece == "**" {
            let last = index + 1 == pattern.len();
            let mut open = false;
            for t in 0..=path.len() {
                // a final `**` needs at least the file's own name
                next[t] = open || (matches[t] && !last);
                open = (open || matches[t]) && t < path.len() && !path[t].starts_with('.');
            }
        } else {
            for t in 0..path.len() {
                next[t + 1] = matches[t] && part(piece, path[t]);
            }
        }
        matches = next;
    }
    matches[path.len()]
}

/// The files among `available` that a script with this entrypoint takes.
pub fn select<'a>(
    entrypoint: &str,
    include: &[String],
    exclude: &[String],
    available: impl IntoIterator<Item = &'a str>,
) -> Result<BTreeSet<String>, String> {
    let mut found = false;
    let mut matched = vec![false; include.len()];
    let mut selected = BTreeSet::new();
    for path in available {
        if path == entrypoint {
            found = true;
            selected.insert(path.to_string());
        }
        for (pattern, matched) in include.iter().zip(&mut matched) {
            if included(pattern, path) {
                *matched = true;
                if !exclude.iter().any(|pattern| wildcard(pattern, path)) {
                    selected.insert(path.to_string());
                }
            }
        }
    }
    if !found {
        return Err(format!("Entrypoint {entrypoint} not found"));
    }
    if let Some((pattern, _)) = include.iter().zip(matched).find(|(_, matched)| !matched) {
        return Err(format!("Include {pattern} matches no file"));
    }
    Ok(selected)
}

/// Every file below `base` (relative paths); links are reported apart, never
/// followed.
fn walk(
    base: &Path,
    below: &str,
    files: &mut Vec<String>,
    links: &mut BTreeSet<String>,
) -> Result<(), String> {
    let dir = base.join(below);
    let entries = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let path = if below.is_empty() {
            name
        } else {
            format!("{below}/{name}")
        };
        let kind = entry.file_type().map_err(|e| format!("{path}: {e}"))?;
        if kind.is_symlink() {
            links.insert(path.clone());
            files.push(path);
        } else if kind.is_dir() {
            walk(base, &path, files, links)?;
        } else if kind.is_file() {
            files.push(path);
        }
    }
    Ok(())
}

pub(crate) fn read_local(
    base: &Path,
    entrypoint: &str,
    include: &[String],
    exclude: &[String],
) -> Result<BTreeMap<String, ScriptFile>, String> {
    let mut available = Vec::new();
    let mut links = BTreeSet::new();
    if include.is_empty() {
        let meta = std::fs::symlink_metadata(base.join(entrypoint))
            .map_err(|e| format!("Entrypoint {entrypoint}: {e}"))?;
        if meta.is_symlink() {
            links.insert(entrypoint.to_string());
        }
        available.push(entrypoint.to_string());
    } else {
        walk(base, "", &mut available, &mut links)?;
    }
    let mut files = BTreeMap::new();
    for path in select(
        entrypoint,
        include,
        exclude,
        available.iter().map(String::as_str),
    )? {
        if links.contains(&path) {
            return Err(format!("{path} is a symbolic link: not followed"));
        }
        let full = base.join(&path);
        let content = std::fs::read(&full).map_err(|e| format!("{path}: {e}"))?;
        files.insert(path, ScriptFile::new(content, executable(&full)));
    }
    Ok(files)
}

#[cfg(unix)]
fn executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|meta| meta.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn executable(_path: &Path) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILES: [&str; 8] = [
        "tools/purge.sh",
        "tools/lib/common.sh",
        "tools/lib/common_test.sh",
        "tools/lib/db/query.py",
        "tools/lib/db/query.pyc",
        "tools/lib/.env",
        "tools/config/paths.txt",
        "README.md",
    ];

    fn selected(include: &[&str], exclude: &[&str]) -> Result<Vec<String>, String> {
        let owned = |list: &[&str]| list.iter().map(|p| p.to_string()).collect::<Vec<_>>();
        select("tools/purge.sh", &owned(include), &owned(exclude), FILES)
            .map(|files| files.into_iter().collect())
    }

    #[test]
    fn include_stays_in_a_folder_unless_double_star() {
        assert_eq!(selected(&[], &[]).unwrap(), ["tools/purge.sh"]);
        assert_eq!(
            selected(&["tools/lib/*"], &[]).unwrap(),
            [
                "tools/lib/common.sh",
                "tools/lib/common_test.sh",
                "tools/purge.sh"
            ]
        );
        assert_eq!(
            selected(&["tools/lib/**"], &[]).unwrap(),
            [
                "tools/lib/common.sh",
                "tools/lib/common_test.sh",
                "tools/lib/db/query.py",
                "tools/lib/db/query.pyc",
                "tools/purge.sh"
            ]
        );
        assert_eq!(
            selected(&["**/*.py", "**/[p-r]*.txt"], &[]).unwrap(),
            [
                "tools/config/paths.txt",
                "tools/lib/db/query.py",
                "tools/purge.sh"
            ]
        );
        assert!(
            selected(&["tools/lib/.env"], &[])
                .unwrap()
                .contains(&"tools/lib/.env".to_string())
        );
    }

    #[test]
    fn exclude_crosses_folders_and_never_drops_the_entrypoint() {
        assert_eq!(
            selected(&["tools/**"], &["*_test.sh", "*.pyc", "*/purge.sh"]).unwrap(),
            [
                "tools/config/paths.txt",
                "tools/lib/common.sh",
                "tools/lib/db/query.py",
                "tools/purge.sh"
            ]
        );
        assert!(
            selected(&["tools/**"], &["query.py"])
                .unwrap()
                .contains(&"tools/lib/db/query.py".to_string())
        );
    }

    #[test]
    fn nothing_matched_is_an_error() {
        assert!(selected(&["tool/**"], &[]).unwrap_err().contains("tool/**"));
        assert!(select("tools/gone.sh", &[], &[], FILES).is_err());
    }

    #[test]
    fn wildcards() {
        for (pattern, text, matches) in [
            ("*", "", true),
            ("a*b*c", "aXXbYbZc", true),
            ("a*b*c", "aXXbYbZ", false),
            ("?.sh", "a.sh", true),
            ("?.sh", ".sh", false),
            ("[!a-c]x", "dx", true),
            ("[!a-c]x", "bx", false),
            ("[]]", "]", true),
            ("[ab", "[ab", true),
        ] {
            assert_eq!(wildcard(pattern, text), matches, "{pattern} {text}");
        }
    }

    #[test]
    fn paths_stay_inside() {
        assert!(check_path("tools/purge.sh").is_ok());
        for path in ["", "/etc/x", "../x", "a/../x", "a//b", "./a", "a\\b", "C:x"] {
            assert!(check_path(path).is_err(), "{path}");
        }
    }

    #[test]
    fn binary_files_travel_as_base64() {
        let binary = ScriptFile::new(vec![0xff, 0, 1], true);
        assert_eq!(binary.text(), None);
        let again: ScriptFile =
            serde_json::from_str(&serde_json::to_string(&binary).unwrap()).unwrap();
        assert_eq!(again, binary);
        assert_eq!(again.bytes().unwrap(), [0xff, 0, 1]);
        assert!(again.is_executable());
        assert_eq!(ScriptFile::new(vec![b'a', 0], false).text(), None);
    }
}
