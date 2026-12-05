//! Git types and functionality.
//!
//! Unlike [`crate::github`], these APIs are not tied to
//! GitHub.

pub(crate) mod lineref;
pub(crate) mod pktline;
pub(crate) mod types;

use std::collections::HashSet;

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
    pub(crate) oid: types::Oid,
}
