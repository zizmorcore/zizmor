//! Git types and functionality.
//!
//! Unlike [`crate::github`], these APIs are not tied to
//! GitHub.

use std::borrow::Cow;

/// A Git OID, i.e. a 40-hexdigit SHA-1 or a 64-hexdigit SHA2-256 hash.
///
/// In the context of a repository reference, this will always be the OID
/// of a commit object or an annotated tag object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GitOid {
    Sha1(Box<str>),
    Sha256(Box<str>),
}

impl GitOid {
    /// Parse the given value into a [`GitOid`], or return `None` if the
    /// value does not look like a valid Git OID.
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value.len() {
            40 if value.chars().all(|c| char::is_ascii_hexdigit(&c)) => {
                Some(Self::Sha1(Box::<str>::from(value)))
            }
            64 if value.chars().all(|c| char::is_ascii_hexdigit(&c)) => {
                Some(Self::Sha256(Box::<str>::from(value)))
            }
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self::Sha1(oid) => oid,
            Self::Sha256(oid) => oid,
        }
    }
}

impl std::fmt::Display for GitOid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl<'de> serde::Deserialize<'de> for GitOid {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = <Cow<'_, str>>::deserialize(deserializer)?;

        Self::parse(raw.as_ref()).ok_or_else(|| serde::de::Error::custom("invalid Git object ID"))
    }
}

/// A Git revision, i.e. either a symbolic reference or an OID.
#[derive(Clone)]
pub(crate) enum Rev {
    Ref(Box<str>),
    Oid(GitOid),
}

impl Rev {
    pub(crate) fn parse(value: &str) -> Self {
        match GitOid::parse(value) {
            Some(oid) => Self::Oid(oid),
            None => Self::Ref(value.into()),
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        match self {
            Rev::Ref(r#ref) => r#ref.as_ref(),
            Rev::Oid(oid) => oid.as_str(),
        }
    }
}
