//! Common Git types.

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
