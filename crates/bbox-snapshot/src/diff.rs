// SPDX-License-Identifier: Apache-2.0
use similar::{ChangeTag, TextDiff};

use crate::types::DiffFile;

fn is_binary(bytes: Option<&[u8]>) -> bool {
    match bytes {
        Some(b) => b.contains(&0) || std::str::from_utf8(b).is_err(),
        None => false,
    }
}

/// Build a [`DiffFile`] from optional before/after byte buffers using unified diffs.
pub fn make_file_diff(
    path: &str,
    status: &str,
    before: Option<&[u8]>,
    after: Option<&[u8]>,
    before_sha256: Option<String>,
    after_sha256: Option<String>,
) -> DiffFile {
    if is_binary(before) || is_binary(after) {
        return DiffFile {
            path: path.to_string(),
            status: status.to_string(),
            before_sha256,
            after_sha256,
            binary: true,
            unified: format!("Binary files a/{path} and b/{path} differ\n"),
            additions: 0,
            deletions: 0,
        };
    }

    let old = before
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("");
    let new = after
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("");
    let diff = TextDiff::from_lines(old, new);

    let mut additions = 0usize;
    let mut deletions = 0usize;
    for change in diff.iter_all_changes() {
        match change.tag() {
            ChangeTag::Insert => additions += 1,
            ChangeTag::Delete => deletions += 1,
            ChangeTag::Equal => {}
        }
    }

    let header_a = format!("a/{path}");
    let header_b = format!("b/{path}");
    let unified = diff.unified_diff().header(&header_a, &header_b).to_string();

    DiffFile {
        path: path.to_string(),
        status: status.to_string(),
        before_sha256,
        after_sha256,
        binary: false,
        unified,
        additions,
        deletions,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modified_text_produces_unified_hunks_and_counts() {
        let d = make_file_diff(
            "src/lib.rs",
            "modified",
            Some(b"one\ntwo\nthree\n"),
            Some(b"one\nTWO\nthree\nfour\n"),
            Some("a".into()),
            Some("b".into()),
        );
        assert!(!d.binary);
        assert_eq!(d.additions, 2);
        assert_eq!(d.deletions, 1);
        assert!(d.unified.contains("--- a/src/lib.rs"));
        assert!(d.unified.contains("+++ b/src/lib.rs"));
        assert!(d.unified.contains("+four"));
        assert!(d.unified.contains("-two"));
    }

    #[test]
    fn created_file_diffs_from_empty() {
        let d = make_file_diff(
            "new.txt",
            "created",
            None,
            Some(b"hello\nworld\n"),
            None,
            Some("b".into()),
        );
        assert_eq!(d.additions, 2);
        assert_eq!(d.deletions, 0);
        assert_eq!(d.before_sha256, None);
    }

    #[test]
    fn binary_files_are_flagged() {
        let d = make_file_diff(
            "logo.bin",
            "modified",
            Some(&[0u8, 1, 2, 3]),
            Some(&[0u8, 9]),
            Some("a".into()),
            Some("b".into()),
        );
        assert!(d.binary);
        assert_eq!(d.unified, "Binary files a/logo.bin and b/logo.bin differ\n");
        assert_eq!(d.additions, 0);
    }
}
