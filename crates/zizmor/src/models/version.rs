//! Parsing and comparison of versions, as they appear in
//! GitHub Actions `uses:` and pre-commit `rev:` fields.
//!
//! This implements something similar but not identical to
//! [semantic versioning](https://semver.org/), as GitHub Actions
//! has no structured versioning scheme.

use std::ops::{Bound, RangeBounds};

use crate::{finding::location::Comment, utils::once::static_regex};

static_regex!(
    VERSION_COMMENT_PATTERN,
    r#"(?x)                             # verbose mode
    ^                                   # start of string
    \#                                  # start of comment
    \s*                                 # optional whitespace
    (?:                                 # start non-capturing group for version prefix
      (?:tag|version|ver)\s*[:=]\s*     # version prefix + `:` or `=`
    )?                                  # end optional non-capturing group
    (                                   # start capturing group for version
      \S+                               # one or more non-whitespace characters
    )                                   # end capturing group for version
    $                                   # end of string
    "#
);

// Ratchet pins actions with comments like `# ratchet:actions/checkout@v4.2.2`.
// See https://github.com/sethvargo/ratchet for details.
static_regex!(
    RATCHET_COMMENT_PATTERN,
    r#"(?x)                             # verbose mode
    ^                                   # start of string
    \#                                  # start of comment
    \s*                                 # optional whitespace
    ratchet:                            # ratchet prefix
    [^@]+                               # action name, anything up to @
    @                                   # separator
    (                                   # start capturing group for version
      \S+                               # one or more non-whitespace characters
    )                                   # end capturing group for version
    $                                   # end of string
    "#
);

// pre-commit pins hook repositories with comments like `# frozen: v1.2.3`.
// See `pre-commit autoupdate --freeze` for details.
static_regex!(
    FROZEN_COMMENT_PATTERN,
    r#"(?x)                             # verbose mode
    ^                                   # start of string
    \#                                  # start of comment
    \s*                                 # optional whitespace
    frozen:                             # frozen prefix
    \s*                                 # optional whitespace
    (                                   # start capturing group for version
      \S+                               # one or more non-whitespace characters
    )                                   # end capturing group for version
    $                                   # end of string
    "#
);

/// A "raw" version.
///
/// This represents an arbitrary string that we *think* is a version
/// (for context-sensitive reasons, e.g. being in a comment that looks
/// like a version), but that we haven't validated at all as actually being
/// semver-shaped.
pub(crate) struct RawVersion<'a> {
    raw: &'a str,
}

impl<'a> From<&'a str> for RawVersion<'a> {
    fn from(raw: &'a str) -> Self {
        RawVersion { raw }
    }
}

impl<'a> RawVersion<'a> {
    pub(crate) fn from_comment(comment: &Comment<'a>) -> Option<Self> {
        let comment = comment.as_raw();
        if let Some(captures) = RATCHET_COMMENT_PATTERN.captures(comment)
            && let Some(version_match) = captures.get(1)
        {
            Some(version_match.as_str().into())
        } else {
            Self::from_plain_comment(comment)
        }
    }

    fn from_plain_comment(comment: &'a str) -> Option<Self> {
        let version = VERSION_COMMENT_PATTERN.captures(comment)?.get(1)?.as_str();
        // Compact tool annotations also match the single-token fallback.
        if version.starts_with("ratchet:") || version.starts_with("frozen:") {
            return None;
        }
        Some(version.into())
    }

    /// Recognize `pre-commit autoupdate --freeze` and plain version comments.
    pub(crate) fn from_pre_commit_comment(comment: &Comment<'a>) -> Option<Self> {
        if let Some(captures) = FROZEN_COMMENT_PATTERN.captures(comment.as_raw())
            && let Some(version_match) = captures.get(1)
        {
            Some(version_match.as_str().into())
        } else {
            Self::from_plain_comment(comment.as_raw())
        }
    }

    pub(crate) fn as_raw(&self) -> &'a str {
        self.raw
    }

    pub(crate) fn as_version(&self) -> Option<Version<'a>> {
        // TODO: Handle "versions" like `name/v1.2.3`.
        // These are somewhat common in GitHub Actions.
        Version::parse(self.raw).ok()
    }
}

static_regex!(
    VERSION_PATTERN,
    r#"(?x)            # verbose mode
        ^                  # start of string
        v?                 # optional 'v' prefix
        (?<major>\d+)      # major version number
        (?:                # non-capturing group for grouping the separator
          \.               # literal dot separator
          (?<minor>\d+)    # minor version number
        )?                 # end of non-capturing group, optional
        (?:                # non-capturing group for grouping the separator
          \.               # literal dot separator
          (?<patch>\d+)    # patch version number
        )?                 # end of non-capturing group, optional
        $                  # end of string
    "#
);

/// An owned, comparable version number with major, minor, and patch components.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct VersionNumber(u64, u64, u64);

/// The lower and upper bounds of an interval over an ordered version type.
#[derive(Debug)]
pub(crate) struct VersionRange<V> {
    lower: Bound<V>,
    upper: Bound<V>,
}

impl<V> VersionRange<V> {
    /// Construct a version range from its lower and upper bounds.
    ///
    /// Note that the interval between the lower and upper bounds may be empty,
    /// i.e. no version may satisfy the range.
    pub(crate) fn new(lower: Bound<V>, upper: Bound<V>) -> Self {
        Self { lower, upper }
    }
}

impl<V> RangeBounds<V> for VersionRange<V> {
    fn start_bound(&self) -> Bound<&V> {
        self.lower.as_ref()
    }

    fn end_bound(&self) -> Bound<&V> {
        self.upper.as_ref()
    }
}

impl VersionRange<VersionNumber> {
    /// Parse GitHub advisory range syntax for numeric versions.
    ///
    /// Returns `None` for unsupported or invalid syntax.
    ///
    /// See: <https://docs.github.com/en/code-security/tutorials/fix-reported-vulnerabilities/write-security-advisories#specifying-affected-versions-on-github>
    pub(crate) fn parse_ghsa_range(range: &str) -> Option<Self> {
        match range.split_once(", ") {
            Some((lower, upper)) => {
                let Self {
                    lower,
                    upper: Bound::Unbounded,
                } = Self::parse_comparison(lower)?
                else {
                    return None;
                };

                let Self {
                    lower: Bound::Unbounded,
                    upper,
                } = Self::parse_comparison(upper)?
                else {
                    return None;
                };

                Some(Self::new(lower, upper))
            }

            None => Self::parse_comparison(range),
        }
    }

    fn parse_comparison(comparison: &str) -> Option<Self> {
        let (op, version) = comparison.split_once(' ')?;
        let version = Version::parse(version).ok()?.number();

        Some(match op {
            "=" => Self::new(Bound::Included(version), Bound::Included(version)),
            ">" => Self::new(Bound::Excluded(version), Bound::Unbounded),
            ">=" => Self::new(Bound::Included(version), Bound::Unbounded),
            "<" => Self::new(Bound::Unbounded, Bound::Excluded(version)),
            "<=" => Self::new(Bound::Unbounded, Bound::Included(version)),
            _ => return None,
        })
    }
}

#[derive(Eq)]
pub(crate) struct Version<'a> {
    /// The raw version, exactly as it appears in its source.
    #[allow(dead_code)]
    raw: &'a str,
    number: VersionNumber,
}

impl<'a> Version<'a> {
    /// Parse a version from a string.
    ///
    /// This accepts versions in the form `v1`, `v1.2`, `v1.2.3`, `1`, `1.2`,
    /// or `1.2.3`, where the `v` prefix is optional and the minor and patch
    /// numbers are also optional (defaulting to zero if not present).
    ///
    /// Returns an error on a parse failure, or if any component
    /// is too large to fit in a `u64`.
    pub(crate) fn parse(s: &'a str) -> anyhow::Result<Self> {
        let captures = VERSION_PATTERN
            .captures(s)
            .ok_or_else(|| anyhow::anyhow!("invalid version format: {s}"))?;

        // NOTE: Safe unwrap because the 'major' group is required.
        // Additionally, the only way the parse() can fail is if we're
        // given a valid major number that's too big to fit in a u64.
        let major = captures
            .name("major")
            .expect("impossible: missing required 'major' capture")
            .as_str()
            .parse()
            .or_else(|e| anyhow::bail!("invalid major version in {s}: {e}"))?;

        let minor = captures.name("minor").map_or(Ok(0), |m| {
            m.as_str()
                .parse()
                .or_else(|e| anyhow::bail!("invalid minor version in {s}: {e}"))
        })?;

        let patch = captures.name("patch").map_or(Ok(0), |m| {
            m.as_str()
                .parse()
                .or_else(|e| anyhow::bail!("invalid patch version in {s}: {e}"))
        })?;

        // TODO(ww): Bother rejecting `0.0.0`, leading zeros, etc?

        Ok(Self {
            raw: s,
            number: VersionNumber(major, minor, patch),
        })
    }

    pub(crate) fn from_comment(comment: &Comment<'a>) -> Option<Self> {
        RawVersion::from_comment(comment).and_then(|rc| rc.as_version())
    }

    /// Return the normalized version number for comparisons.
    pub(crate) fn number(&self) -> VersionNumber {
        self.number
    }
}

impl Ord for Version<'_> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.number.cmp(&other.number)
    }
}

impl PartialOrd for Version<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Version<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.number == other.number
    }
}

#[cfg(test)]
mod tests {
    use std::ops::RangeBounds as _;

    use crate::models::version::{RATCHET_COMMENT_PATTERN, VERSION_COMMENT_PATTERN};

    use super::{RawVersion, Version, VersionNumber, VersionRange};

    #[test]
    fn test_version_comment_pattern() {
        let test_cases = vec![
            ("# tag=v2.8.0", Some("v2.8.0")),
            ("# tag=v6-beta", Some("v6-beta")),
            ("# tag=v1.2.3-rc.1", Some("v1.2.3-rc.1")),
            ("# tag=v1.2.3rc.1", Some("v1.2.3rc.1")),
            ("# tag=v6-beta-2", Some("v6-beta-2")),
            ("# tag=release-2024-01", Some("release-2024-01")),
            ("# v2.8.0", Some("v2.8.0")),
            ("# v6-beta", Some("v6-beta")),
            ("# v1.2.3-rc.1", Some("v1.2.3-rc.1")),
            ("# v1.2.3rc1", Some("v1.2.3rc1")),
            ("# v6-beta-2", Some("v6-beta-2")),
            ("# v1.0.0-rc-1", Some("v1.0.0-rc-1")),
            ("# v2.0-preview-3", Some("v2.0-preview-3")),
            ("# tag=2.8.0", Some("2.8.0")),
            ("# version: 2.8.0", Some("2.8.0")),
            ("# version: v1.2.3-rc.1", Some("v1.2.3-rc.1")),
            ("# version: v1.2.3rc.1", Some("v1.2.3rc.1")),
            ("# version: v6-beta-2", Some("v6-beta-2")),
            ("# version: v1.0.0-rc-1", Some("v1.0.0-rc-1")),
            ("# ver=1.0.0", Some("1.0.0")),
            ("# visit the docs", None),
            ("# some other comment", None),
            ("# zizmor: ignore[ref-version-mismatch]", None),
        ];

        for (comment, expected) in test_cases {
            // Test the pattern matching directly
            match (VERSION_COMMENT_PATTERN.captures(comment), expected) {
                (None, None) => (),
                (None, Some(expected)) => {
                    assert!(
                        false,
                        "Got no match in '{comment}', but expected {expected}"
                    )
                }
                (Some(caps), None) => {
                    assert!(false, "Got unexpected match: {caps:?}")
                }
                (Some(_), Some(_)) => (),
            }
        }
    }

    #[test]
    fn test_ratchet_comment_pattern() {
        let test_cases = vec![
            ("# ratchet:actions/checkout@v4", Some("v4")),
            ("# ratchet:actions/checkout@v4.2.2", Some("v4.2.2")),
            ("# ratchet:actions/setup-node@v3.8.2", Some("v3.8.2")),
            ("# ratchet:owner/repo/path@v1.0.0", Some("v1.0.0")),
            ("# ratchet:actions/checkout@4.2.2", Some("4.2.2")),
            // These should NOT match the ratchet pattern
            ("# v4.2.2", None),
            ("# actions/checkout@v4.2.2", None),
            ("# some other comment", None),
        ];

        for (comment, expected) in test_cases {
            match (RATCHET_COMMENT_PATTERN.captures(comment), expected) {
                (None, None) => (),
                (None, Some(expected)) => {
                    panic!("Got no match in '{comment}', but expected {expected}")
                }
                (Some(caps), None) => {
                    panic!("Got unexpected match: {caps:?}")
                }
                (Some(_), Some(_)) => (),
            }
        }
    }

    #[test]
    fn test_version_comments_by_input() {
        use crate::finding::location::{Comment, ConcreteLocation, Point};

        for (raw, action, pre_commit) in [
            ("# frozen: v0.14.14", None, Some("v0.14.14")),
            ("# frozen: 6.0.0", None, Some("6.0.0")),
            ("#frozen:v1.2.3", None, Some("v1.2.3")),
            ("# ratchet:actions/checkout@v4", Some("v4"), None),
            ("# v1.2.3", Some("v1.2.3"), Some("v1.2.3")),
            ("# tag=release-1", Some("release-1"), Some("release-1")),
            ("# frozen:", None, None),
            ("# frozen: v1 extra", None, None),
        ] {
            let location = ConcreteLocation::new(
                Point { row: 0, column: 0 },
                Point {
                    row: 0,
                    column: raw.len(),
                },
                0..raw.len(),
            );
            let comment = Comment::new(raw, location);
            assert_eq!(
                RawVersion::from_comment(&comment).map(|v| v.as_raw()),
                action,
                "{raw}"
            );
            assert_eq!(
                RawVersion::from_pre_commit_comment(&comment).map(|v| v.as_raw()),
                pre_commit,
                "{raw}"
            );
        }
    }

    #[test]
    fn parse_valid_versions() {
        let cases = [
            ("v1", 1, 0, 0),
            ("v1.2", 1, 2, 0),
            ("v1.2.3", 1, 2, 3),
            ("1", 1, 0, 0),
            ("1.2", 1, 2, 0),
            ("1.2.3", 1, 2, 3),
            ("v0.0.1", 0, 0, 1),
            ("0.0.1", 0, 0, 1),
            ("v10.20.30", 10, 20, 30),
            ("10.20.30", 10, 20, 30),
            // Cases that we consider valid for now.
            ("0.0.0", 0, 0, 0),
            ("v0", 0, 0, 0),
            ("v0.0", 0, 0, 0),
            ("0", 0, 0, 0),
            ("0.0", 0, 0, 0),
            ("v000.0.1", 0, 0, 1),
            ("000.0.1", 0, 0, 1),
        ];

        for (input, exp_major, exp_minor, exp_patch) in cases {
            let version = Version::parse(input).unwrap();
            assert_eq!(
                version.number(),
                VersionNumber(exp_major, exp_minor, exp_patch)
            );
            assert_eq!(version.raw, input);
        }
    }

    #[test]
    fn parse_invalid_versions() {
        let cases = [
            "", "v", "v1.2.3.4", "nonsense", "v1.beta", ".1", ".v1", "v.1", "v1.", "v1.2.",
        ];

        for input in cases {
            assert!(Version::parse(input).is_err(),);
        }
    }

    #[test]
    fn parse_ghsa_range_contains_numeric_version() {
        let cases = [
            ("= 1", "v1.0.0", true),
            ("= 1", "v1.0.1", false),
            ("< 2", "v0", true),
            ("< 2", "v2", false),
            ("<= 2", "v2", true),
            ("> 2", "v2", false),
            (">= 2", "v2", true),
            (">= 4.0.0, < 4.1.3", "v4", true),
            (">= 4.0.0, < 4.1.3", "v4.1.3", false),
            (">= 2.0.0, <= 2.1.0", "v1.9.9", false),
            (">= 2.0.0, <= 2.1.0", "v2.1", true),
        ];

        for (range, version, expected) in cases {
            let bounds = VersionRange::parse_ghsa_range(range).expect("supported advisory range");
            let number = Version::parse(version)
                .expect("numeric test version")
                .number();
            assert_eq!(bounds.contains(&number), expected, "{version} in {range}");
        }
    }

    #[test]
    fn parse_ghsa_range_rejects_unsupported_syntax() {
        for range in [
            "",
            "2.x",
            "< 2.0.0-rc.1",
            ">= 1, >= 2",
            ">= 1, < 2, < 3",
            "= 1, < 2",
        ] {
            assert!(VersionRange::parse_ghsa_range(range).is_none(), "{range}");
        }
    }

    #[test]
    fn compare_versions() {
        let cases = [
            ("v1", "v1", std::cmp::Ordering::Equal),
            ("v1", "v1.0", std::cmp::Ordering::Equal),
            ("v1", "v1.0.0", std::cmp::Ordering::Equal),
            ("v1.0", "v1.0.0", std::cmp::Ordering::Equal),
            ("v1.2", "v1.2.0", std::cmp::Ordering::Equal),
            ("v1.2.3", "v1.2.3", std::cmp::Ordering::Equal),
            ("v1", "v2", std::cmp::Ordering::Less),
            ("v1.0", "v2.0", std::cmp::Ordering::Less),
            ("v1.0.0", "v2.0.0", std::cmp::Ordering::Less),
            ("v1.2", "v2.0", std::cmp::Ordering::Less),
            ("v1.2.3", "v2.0.0", std::cmp::Ordering::Less),
            ("v1.2", "v1.3", std::cmp::Ordering::Less),
            ("v1.2.3", "v1.3.0", std::cmp::Ordering::Less),
            ("v1.2.3", "v1.2.4", std::cmp::Ordering::Less),
            ("v2", "v1", std::cmp::Ordering::Greater),
            ("v2.0", "v1.0", std::cmp::Ordering::Greater),
            ("v2.0.0", "v1.0.0", std::cmp::Ordering::Greater),
            ("v2.0", "v1.2", std::cmp::Ordering::Greater),
            ("v2.0.0", "v1.2.3", std::cmp::Ordering::Greater),
            ("v1.3", "v1.2", std::cmp::Ordering::Greater),
            ("v1.3.0", "v1.2.3", std::cmp::Ordering::Greater),
            ("v1.2.4", "v1.2.3", std::cmp::Ordering::Greater),
        ];
        for (v1_str, v2_str, expected_ordering) in cases {
            let v1 = Version::parse(v1_str).unwrap();
            let v2 = Version::parse(v2_str).unwrap();
            assert_eq!(v1.cmp(&v2), expected_ordering,);
        }
    }
}
