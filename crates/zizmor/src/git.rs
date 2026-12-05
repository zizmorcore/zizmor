//! Git types and functionality.
//!
//! Unlike [`crate::github`], these APIs are not tied to
//! GitHub.

pub(crate) mod lineref;
pub(crate) mod pktline;

use std::collections::HashSet;

/// A Git OID, i.e. a 40-hexdigit SHA-1 or a 64-hexdigit SHA2-256 hash.
///
/// In the context of a repository reference, this will always be the OID
/// of a commit object or an annotated tag object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Oid(Box<str>);

impl Oid {
    pub(crate) fn as_ref(&self) -> OidRef<'_> {
        OidRef(&self.0)
    }
}

/// A validated Git OID borrowed from an existing string.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) struct OidRef<'a>(&'a str);

impl<'a> OidRef<'a> {
    /// Parse a full Git OID, returning `None` for anything besides 40 or 64 hex digits.
    pub(crate) fn parse(value: &'a str) -> Option<Self> {
        (matches!(value.len(), 40 | 64) && value.as_bytes().iter().all(u8::is_ascii_hexdigit))
            .then_some(Self(value))
    }

    pub(crate) fn as_str(self) -> &'a str {
        self.0
    }

    pub(crate) fn into_owned(self) -> Oid {
        Oid(self.0.into())
    }
}

impl std::fmt::Display for OidRef<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl<'de> serde::Deserialize<'de> for Oid {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct OidVisitor;

        impl serde::de::Visitor<'_> for OidVisitor {
            type Value = Oid;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a 40- or 64-digit hexadecimal Git object ID")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Oid, E> {
                OidRef::parse(value)
                    .map(OidRef::into_owned)
                    .ok_or_else(|| E::custom("invalid Git object ID"))
            }
        }

        deserializer.deserialize_str(OidVisitor)
    }
}

/// A Git revision, i.e. either a symbolic reference ("ref") or an object ID ("OID").
pub(crate) enum Rev<'a> {
    /// A Git reference, like a branch or tag name.
    Ref(&'a str),
    /// A Git object identifier.
    Oid(OidRef<'a>),
}

impl<'a> Rev<'a> {
    pub(crate) fn parse(value: &'a str) -> Self {
        match OidRef::parse(value) {
            Some(oid) => Self::Oid(oid),
            None => Self::Ref(value),
        }
    }
}

#[derive(Default)]
pub(crate) struct RemoteRefs {
    pub(crate) branches: Vec<RemoteRef>,
    pub(crate) tags: Vec<RemoteRef>,
}

impl RemoteRefs {
    pub(crate) fn parse(content: &[u8]) -> Result<Self, lineref::LineRefError> {
        let mut refs = Self::default();
        let mut annotated_tags = HashSet::new();

        for line_ref in lineref::LineRefIterator::new(content) {
            let line_ref = line_ref?;
            let (list, name) = if let Some(name) = line_ref.ref_name.strip_prefix("refs/heads/") {
                (&mut refs.branches, name)
            } else if let Some(name) = line_ref.ref_name.strip_prefix("refs/tags/") {
                if let Some(base) = name.strip_suffix("^{}") {
                    annotated_tags.insert(base);
                }
                (&mut refs.tags, name)
            } else {
                continue;
            };

            // For annotated tags, prefer the commit OID supplied by the peeled attribute.
            let oid = line_ref.peeled_oid.unwrap_or(line_ref.oid);
            list.push(RemoteRef {
                name: name.to_owned(),
                oid: oid.into_owned(),
            });
        }

        // A listing may include a separate `^{}` entry for an annotated tag.
        // The suffixed entry holds the peeled OID, so use it in place of the tag object.
        // See: https://www.kernel.org/pub/software/scm/git/docs/gitrevisions.html
        if !annotated_tags.is_empty() {
            refs.tags.retain_mut(|tag| {
                if let Some(base) = tag.name.strip_suffix("^{}") {
                    tag.name.truncate(base.len());
                    true
                } else {
                    !annotated_tags.contains(tag.name.as_str())
                }
            });
        }

        Ok(refs)
    }
}

/// A single branch or tag in a remote ref listing.
#[derive(Clone)]
pub(crate) struct RemoteRef {
    pub(crate) name: String,
    /// The underlying object ID.
    pub(crate) oid: Oid,
}
