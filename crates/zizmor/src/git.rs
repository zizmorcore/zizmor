//! Git types and functionality.
//!
//! Unlike [`crate::github`], these APIs are not tied to
//! GitHub.

pub(crate) mod lineref;
pub(crate) mod pktline;
pub(crate) mod types;

use std::{collections::HashSet, sync::Arc};

use http_cache_reqwest::MokaCache;
use reqwest::{StatusCode, header::InvalidHeaderValue};
use thiserror::Error;
use tracing::instrument;

use crate::{
    http::{BaseClient, Credential},
    utils::{ZIZMOR_AGENT, once::static_regex},
};

use self::types::OidRef;

/// Errors that can occur while using a Git client.
#[derive(Debug, Error)]
pub(crate) enum ClientError {
    #[error("invalid Git authorization header")]
    InvalidAuthorization(#[from] InvalidHeaderValue),

    #[error("HTTP request error while accessing a Git repository")]
    Request(#[from] reqwest::Error),

    #[error("HTTP request error while accessing a Git repository")]
    Middleware(#[from] reqwest_middleware::Error),

    #[error("error while processing Git pkt-lines")]
    PktLine(#[from] pktline::PktLineError),

    #[error("error while parsing Git references")]
    ParseRefs(#[from] lineref::LineRefError),

    /// Attempting to access the repo returned 404.
    #[error("can't access {repository}: missing or you have no access")]
    RepoMissingOrPrivate { repository: String },

    /// The entire capability advertisement is invalid,
    /// possibly because the remote responded to our v2 request
    /// with a v0/v1 refs listing response.
    #[error("invalid capability advertisement")]
    InvalidCapAdvertisement,

    /// A specific capability in the advertisement is invalid.
    #[error("invalid capability inside advertisement: {hint}")]
    InvalidCap { hint: &'static str },

    /// The capability advertisement contains an `object-format=...`
    /// capability, but not one we know.
    #[error("remote advertises unknown object format: {unknown}")]
    UnknownObjectFormatCap { unknown: String },

    /// Capability advertisement handling failed.
    ///
    /// `source` here can be a [`Self::InvalidCapAdvertisement`]
    /// or [`Self::InvalidCap`], among other things.
    #[error("couldn't retrieve capabilities for {repository}")]
    GetCaps {
        repository: String,
        #[source]
        source: Arc<Self>,
    },

    #[error("couldn't list refs for {repository}")]
    ListRemoteRefs {
        repository: String,
        #[source]
        source: Arc<Self>,
    },
}

/// A Git HTTP client with a ref cache scoped to a single origin and credentials.
#[derive(Clone)]
pub(crate) struct Client {
    http: BaseClient,
    base_url: String,
    /// A cache of `remote slug -> remote capabilities`.
    cap_cache: MokaCache<String, Arc<RemoteCaps>>,
    /// A cache of `remote slug -> remote references`.
    ref_cache: MokaCache<String, Arc<RemoteRefs>>,
}

impl Client {
    pub(crate) fn new(base_url: String, credential: Credential) -> Result<Self, ClientError> {
        Ok(Self {
            http: BaseClient::builder(&base_url)
                .authentication(credential)?
                .build()?,
            base_url,
            cap_cache: MokaCache::new(100),
            ref_cache: MokaCache::new(100),
        })
    }

    /// Fetch a remote repository's capabilities.
    ///
    /// This is a pre-requisite for [`Self::list_refs`], as we need to know a remote's
    /// [`ObjectFormat`] in order to send the right `ls-refs` command.
    async fn get_caps(&self, repository: &str) -> Result<Arc<RemoteCaps>, ClientError> {
        self.cap_cache
            .try_get_with_by_ref(repository, async {
                let url = format!(
                    "{}/{repository}.git/info/refs?service=git-upload-pack",
                    self.base_url
                );

                let response = self
                    .http
                    .get(url)
                    .header("Git-Protocol", "version=2")
                    .send()
                    .await?;

                let response = match response.error_for_status() {
                    Ok(response) => response,
                    Err(err) if err.status() == Some(StatusCode::NOT_FOUND) => {
                        // Versions of zizmor prior to 1.16.0 silently skipped
                        // private or missing repositories, causing false negatives.
                        return Err(ClientError::RepoMissingOrPrivate {
                            repository: repository.to_owned(),
                        });
                    }
                    Err(err) => return Err(err.into()),
                };

                let advertisement = response.bytes().await?;
                Ok(Arc::new(RemoteCaps::parse(&advertisement)?))
            })
            .await
            .map_err(|source| ClientError::GetCaps {
                repository: repository.to_owned(),
                source,
            })
    }

    /// List branches and tags for a repository path relative to this client's base URL.
    #[instrument(skip(self))]
    pub(crate) async fn list_refs(&self, repository: &str) -> Result<Arc<RemoteRefs>, ClientError> {
        let caps = self.get_caps(repository).await?;

        self.ref_cache
            .try_get_with_by_ref(repository, async {
                // NOTE(ww): This matches the shape of GitHub's repo paths,
                // but we'll probably need to eventually generalize it for other forges.
                let url = format!("{}/{repository}.git/git-upload-pack", self.base_url);

                // Use Git protocol v2's ls-refs command, as git ls-remote does.
                // Ask for peeled tags and limit the response to branches and tags.
                let mut req = vec![];
                pktline::Packet::data(b"command=ls-refs\n")?.encode(&mut req)?;

                // If this remote advertised that it's a SHA256 repo, we need
                // to explicitly ask for SHA256 objects.
                if matches!(caps.object_format, ObjectFormat::Sha256) {
                    pktline::Packet::data(b"object-format=sha256")?.encode(&mut req)?;
                }

                pktline::Packet::data(format!("agent={ZIZMOR_AGENT}\n").as_bytes())?
                    .encode(&mut req)?;
                pktline::Packet::Delim.encode(&mut req)?;
                pktline::Packet::data(b"peel\n")?.encode(&mut req)?;
                pktline::Packet::data(b"ref-prefix refs/heads/\n")?.encode(&mut req)?;
                pktline::Packet::data(b"ref-prefix refs/tags/\n")?.encode(&mut req)?;
                pktline::Packet::Flush.encode(&mut req)?;

                let response = self
                    .http
                    .post(url)
                    .header("Git-Protocol", "version=2")
                    .body(req)
                    .send()
                    .await?;

                let response = match response.error_for_status() {
                    Ok(response) => response,
                    Err(err) if err.status() == Some(StatusCode::NOT_FOUND) => {
                        // Versions of zizmor prior to 1.16.0 silently skipped
                        // private or missing repositories, causing false negatives.
                        return Err(ClientError::RepoMissingOrPrivate {
                            repository: repository.to_owned(),
                        });
                    }
                    Err(err) => return Err(err.into()),
                };
                let content = response.bytes().await?;
                Ok(Arc::new(RemoteRefs::parse(&content)?))
            })
            .await
            .map_err(|source| ClientError::ListRemoteRefs {
                repository: repository.to_owned(),
                source,
            })
    }

    /// Look up a branch or tag by name, preferring branches.
    ///
    /// This follows GitHub Actions' resolution order when names collide.
    #[instrument(skip(self))]
    pub(crate) async fn lookup_ref(
        &self,
        repository: &str,
        git_ref: &str,
    ) -> Result<Option<RemoteRef>, ClientError> {
        let refs = self.list_refs(repository).await?;

        tracing::debug!("Finding commit for reference {git_ref}");

        // Find a matching ref name, giving precedence to branches.
        Ok(refs
            .0
            .iter()
            .filter(|r#ref| r#ref.name == git_ref)
            .max_by_key(|r#ref| match r#ref.kind {
                RefKind::Branch => 1,
                RefKind::Tag => 0,
            })
            .cloned())
    }

    /// Find the longest tag at `oid`, preferring tags for `subpath`.
    #[instrument(skip(self))]
    pub(crate) async fn longest_tag_for_oid(
        &self,
        repository: &str,
        subpath: Option<&str>,
        oid: OidRef<'_>,
    ) -> Result<Option<String>, ClientError> {
        let refs = self.list_refs(repository).await?;

        Ok(best_tag_for_oid(refs.tags(), subpath, oid).map(|tag| tag.name.clone()))
    }

    pub(crate) async fn repo_exists(&self, repository: &str) -> Result<bool, ClientError> {
        match self.list_refs(repository).await {
            Ok(_) => Ok(true),
            Err(ClientError::ListRemoteRefs { source, .. })
                if matches!(source.as_ref(), ClientError::RepoMissingOrPrivate { .. }) =>
            {
                Ok(false)
            }
            Err(err) => Err(err),
        }
    }
}

static_regex!(
    CAP_PATTERN,
    r#"(?x)                    # verbose mode
       ^                       # start of string
       (?P<key>[A-Za-z0-9-_]+) # cap key
       (                       # start of optional cap value group
         =                     # literal '='
         (?P<value>.+)         # cap value (note: this is overapproximated)
       )?                      # end of optional cap value group
       $                       # end of string
    "#
);

/// Selected capabilities for a remote, from the "capability advertisement"
/// response in Git's v2 "smart" protocol.
///
/// See: <https://git-scm.com/docs/protocol-v2#_capability_advertisement>
struct RemoteCaps {
    object_format: ObjectFormat,
}

impl RemoteCaps {
    fn parse(advertisement: &[u8]) -> Result<Self, ClientError> {
        let mut object_format = None;

        let mut packets = pktline::PacketIterator::new(advertisement);

        // Every HTTP capability advertisement starts a service identifier
        // and a flush packet, followed by a "version 2" data packet.
        if let Some(Ok(pktline::Packet::Data(_))) = packets.next()
            && let Some(Ok(pktline::Packet::Flush)) = packets.next()
            && let Some(Ok(pktline::Packet::Data(version))) = packets.next()
            && version.as_ref().trim_ascii_end() == b"version 2"
        {
            // The remaining packets, until the flush, are capabilities.
            for pkt in packets {
                let pkt = pkt?;
                match pkt {
                    pktline::Packet::Data(data) => {
                        // capability = PKT-LINE(key[=value] LF)
                        // key = 1*(ALPHA | DIGIT | "-_")
                        // value = 1*(ALPHA | DIGIT | " -_.,?\/{}[]()<>!@#$%^&*+=:;")
                        let mut cap =
                            str::from_utf8(data.as_ref()).map_err(|_| ClientError::InvalidCap {
                                hint: "not valid UTF-8",
                            })?;

                        // We expect a LF, but protocol-common says we shouldn't
                        // complain if it's missing.
                        if cap.ends_with("\n") {
                            cap = &cap[..cap.len() - 1];
                        }

                        tracing::debug!("capability: {cap}");

                        let captures =
                            CAP_PATTERN
                                .captures(cap)
                                .ok_or_else(|| ClientError::InvalidCap {
                                    hint: "invalid capability (expected key[=value])",
                                })?;

                        let cap_key = captures.name("key").expect(
                            "internal error: mandatory capture missing from capability pattern",
                        );

                        match (cap_key.as_str(), captures.name("value").map(|m| m.as_str())) {
                            ("object-format", Some("sha1")) => {
                                object_format = Some(ObjectFormat::Sha1)
                            }
                            ("object-format", Some("sha256")) => {
                                object_format = Some(ObjectFormat::Sha256)
                            }
                            // Some mystery new object format?
                            ("object-format", Some(unknown)) => {
                                return Err(ClientError::UnknownObjectFormatCap {
                                    unknown: unknown.into(),
                                });
                            }
                            // `object-format` as a capability but no value,
                            // which is nonsense.
                            ("object-format", None) => {
                                return Err(ClientError::InvalidCap {
                                    hint: "advertisement contains 'object-format' without a value",
                                });
                            }
                            _ => continue,
                        }
                    }
                    pktline::Packet::Delim => {
                        return Err(ClientError::InvalidCap {
                            hint: "unexpected delim packet in capability list",
                        });
                    }
                    pktline::Packet::Flush => break,
                }
            }
        } else {
            // If any of the above failed, we're talking to a v0/v1
            // remote that probably sent us a ref listing instead.
            return Err(ClientError::InvalidCapAdvertisement);
        }

        Ok(Self {
            object_format: object_format.unwrap_or_default(),
        })
    }
}

/// The remote's Git object format.
#[derive(Default)]
enum ObjectFormat {
    #[default]
    Sha1,
    Sha256,
}

/// Zero or more remote references.
#[derive(Default)]
pub(crate) struct RemoteRefs(Vec<RemoteRef>);

impl RemoteRefs {
    pub(crate) fn parse(content: &[u8]) -> Result<Self, lineref::LineRefError> {
        let mut refs = Self::default();
        let mut annotated_tags = HashSet::new();

        for line_ref in lineref::LineRefIterator::new(content) {
            let line_ref = line_ref?;

            let (name, kind) = if let Some(name) = line_ref.ref_name.strip_prefix("refs/heads/") {
                (name, RefKind::Branch)
            } else if let Some(name) = line_ref.ref_name.strip_prefix("refs/tags/") {
                if let Some(base) = name.strip_suffix("^{}") {
                    annotated_tags.insert(base);
                }

                (name, RefKind::Tag)
            } else {
                continue;
            };

            // For annotated tags, prefer the commit OID supplied by the peeled attribute.
            let oid = line_ref.peeled_oid.unwrap_or(line_ref.oid);
            refs.0.push(RemoteRef {
                kind,
                name: name.to_owned(),
                oid: oid.into_owned(),
            });
        }

        // A listing may include a separate `^{}` entry for an annotated tag.
        // The suffixed entry holds the peeled OID, so use it in place of the tag object.
        // See: https://www.kernel.org/pub/software/scm/git/docs/gitrevisions.html
        if !annotated_tags.is_empty() {
            refs.0.retain_mut(|r#ref| match r#ref.kind {
                RefKind::Branch => true,
                RefKind::Tag => {
                    if let Some(base) = r#ref.name.strip_suffix("^{}") {
                        r#ref.name.truncate(base.len());
                        true
                    } else {
                        !annotated_tags.contains(r#ref.name.as_str())
                    }
                }
            });
        }

        Ok(refs)
    }

    pub(crate) fn branches(&self) -> impl Iterator<Item = &RemoteRef> {
        self.0
            .iter()
            .filter(|r#ref| matches!(r#ref.kind, RefKind::Branch))
    }

    pub(crate) fn tags(&self) -> impl Iterator<Item = &RemoteRef> {
        self.0
            .iter()
            .filter(|r#ref| matches!(r#ref.kind, RefKind::Tag))
    }
}

/// The kind of a reference (branch or tag).
#[derive(Copy, Clone)]
pub(crate) enum RefKind {
    /// A branch reference.
    Branch,
    /// A tag reference.
    Tag,
}

impl std::fmt::Display for RefKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RefKind::Branch => write!(f, "branch"),
            RefKind::Tag => write!(f, "tag"),
        }
    }
}

/// A single branch or tag in a remote ref listing.
#[derive(Clone)]
pub(crate) struct RemoteRef {
    /// The reference's kind.
    pub(crate) kind: RefKind,
    /// The reference's name.
    pub(crate) name: String,
    /// The underlying object ID.
    pub(crate) oid: types::Oid,
}

impl RemoteRef {
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn oid(&self) -> OidRef<'_> {
        self.oid.as_ref()
    }
}

/// Pick the tag that best describes the commit for the given subpath.
///
/// Independently versioned subdirectories can have tags pointing to the same
/// commit. Prefer tags with the full subpath or its last directory as a prefix.
/// For the repository root, prefer tags without a directory prefix.
///
/// Within each group, prefer longer tags such as `v1.2.3` over `v1`. Short
/// version tags often move as new releases come out.
fn best_tag_for_oid<'a>(
    tags: impl Iterator<Item = &'a RemoteRef>,
    subpath: Option<&str>,
    oid: OidRef<'_>,
) -> Option<&'a RemoteRef> {
    // Heuristic: `owner/repo/stash/save` might be released as either `save/vX.Y.Z`
    // or `stash/save/vX.Y.Z`.
    let preferred_prefixes = subpath.map(|subpath| {
        let leaf = subpath.rsplit_once('/').map_or(subpath, |(_, leaf)| leaf);
        [subpath, leaf]
    });

    tags.filter(|tag| tag.oid.as_ref() == oid)
        .max_by_key(|tag| {
            let is_preferred = match preferred_prefixes.as_ref() {
                Some(prefixes) => prefixes.iter().any(|prefix| {
                    tag.name
                        .strip_prefix(prefix)
                        .is_some_and(|suffix| suffix.starts_with('/'))
                }),
                // Prefer unprefixed tags for the repository root.
                None => !tag.name.contains('/'),
            };

            // Prefer a tag for this subpath, then use length to choose its most
            // specific version (`v1.2.3` rather than `v1`).
            (is_preferred, tag.name.len())
        })
}

#[cfg(test)]
mod tests {
    use super::{OidRef, RefKind, RemoteRef, best_tag_for_oid};

    #[test]
    fn test_best_tag_for_commit() {
        fn tags(names: &[(&str, OidRef<'_>)]) -> Vec<RemoteRef> {
            names
                .iter()
                .map(|(name, oid)| RemoteRef {
                    kind: RefKind::Tag,
                    name: (*name).into(),
                    oid: oid.into_owned(),
                })
                .collect()
        }

        let foo_oid = OidRef::parse("f1d2d2f924e986ac86fdf7b36c94bcdf32beec15").unwrap();
        let bar_oid = OidRef::parse("e242ed3bffccdf271b7fbaf34ed72d089537b42f").unwrap();
        let baz_oid = OidRef::parse("6eadeac2dade6347e87c0d24fd455feffa7069f0").unwrap();

        // A monorepo of actions, where every action is tagged under its own prefix
        // and all of them happen to share a commit.
        let monorepo = [
            ("allowlist-check/v1", foo_oid),
            ("allowlist-check/v1.0.0", foo_oid),
            ("restore/v1", foo_oid),
            ("restore/v1.0.0", foo_oid),
            ("save/v1", foo_oid),
            ("save/v1.0.0", foo_oid),
        ];

        for (subpath, expected) in [
            // The action's own tag wins over a longer-named sibling's.
            (Some("stash/save"), "save/v1.0.0"),
            (Some("save"), "save/v1.0.0"),
            (Some("stash/restore"), "restore/v1.0.0"),
            (Some("restore"), "restore/v1.0.0"),
            (Some("allowlist-check"), "allowlist-check/v1.0.0"),
        ] {
            assert_eq!(
                best_tag_for_oid(tags(&monorepo).iter(), subpath, foo_oid)
                    .unwrap()
                    .name,
                expected
            );
        }

        // Nothing names this action, so a sibling is better than no suggestion at all.
        assert_eq!(
            best_tag_for_oid(tags(&monorepo).iter(), Some("pelican"), foo_oid)
                .unwrap()
                .name,
            "allowlist-check/v1.0.0"
        );

        // Ordinary repositories are unaffected: longest tag at the commit still wins.
        let plain = [("v1", foo_oid), ("v1.2.3", foo_oid), ("v2.0.0", bar_oid)];
        assert_eq!(
            best_tag_for_oid(tags(&plain).iter(), None, foo_oid)
                .unwrap()
                .name,
            "v1.2.3"
        );
        assert_eq!(
            best_tag_for_oid(tags(&plain).iter(), Some("sub"), foo_oid)
                .unwrap()
                .name,
            "v1.2.3"
        );

        // A root action prefers an unprefixed tag over a subdirectory action's.
        let mixed = [("v1.0.0", foo_oid), ("some-action/v1.0.0", foo_oid)];
        assert_eq!(
            best_tag_for_oid(tags(&mixed).iter(), None, foo_oid)
                .unwrap()
                .name,
            "v1.0.0"
        );

        // Tags on other commits are never considered.
        assert!(best_tag_for_oid(tags(&plain).iter(), None, baz_oid).is_none());
    }
}
