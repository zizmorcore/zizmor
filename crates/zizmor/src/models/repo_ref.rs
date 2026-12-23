//! Generic handling of "repository references," i.e. a reference to some Git
//! repository, potentially qualified in various ways.

use github_actions_models::common::RepositoryUses;
use pre_commit_models::config::{RemoteRepo, Scp};
use url::Url;

use crate::{
    git::types::{OidRef, Rev},
    models::uses::RepositoryUsesPattern,
    utils::once::warn_once,
};

/// A GitHub `owner/repo` slug.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Slug<'doc> {
    /// The repo owner.
    owner: &'doc str,
    /// The repo name.
    repo: &'doc str,
    /// The full `owner/repo` slug.
    slug: &'doc str,
}

impl<'doc> Slug<'doc> {
    pub(crate) fn parse(slug: &'doc str) -> Option<Self> {
        let mut parts = slug.split('/');

        if let Some(owner) = parts.next()
            && let Some(repo) = parts.next()
            && let None = parts.next()
        {
            Some(Self::new(owner, repo, slug))
        } else {
            None
        }
    }

    /// Construct a new [`Slug`] from parts.
    ///
    /// Assumes that each part is well-formed.
    fn new(owner: &'doc str, repo: &'doc str, slug: &'doc str) -> Self {
        Self { owner, repo, slug }
    }

    pub(crate) fn owner(&self) -> &'doc str {
        self.owner
    }

    pub(crate) fn repo(&self) -> &'doc str {
        self.repo
    }

    pub(crate) fn slug(&self) -> &'doc str {
        self.slug
    }
}

impl<'doc> From<&'doc RepositoryUses> for Slug<'doc> {
    fn from(uses: &'doc RepositoryUses) -> Self {
        Self::new(uses.owner(), uses.repo(), uses.slug())
    }
}

impl std::fmt::Display for Slug<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.slug())
    }
}

/// The kind of input a repository reference comes from.
#[derive(Clone, Copy)]
pub(crate) enum RefSource {
    GitHubActions,
    PreCommit,
}

impl RefSource {
    /// The YAML field containing the reference.
    pub(crate) fn field(self) -> &'static str {
        match self {
            Self::GitHubActions => "uses",
            Self::PreCommit => "rev",
        }
    }

    pub(crate) fn version_comment(self, tag: &str) -> String {
        match self {
            Self::GitHubActions => format!("# {tag}"),
            // Match pre-commit autoupdate --freeze.
            Self::PreCommit => format!("# frozen: {tag}"),
        }
    }
}

#[derive(Debug)]
pub(crate) enum RepoRef<'doc> {
    /// A repository reference from a `uses:` clause.
    Uses(&'doc RepositoryUses),
    /// A repository reference from a Git URL.
    ///
    /// Note that this can be a `file://` URL.
    Url {
        _url: &'doc Url,

        /// The GitHub `owner/repo` within the URL, if present.
        slug: Option<Slug<'doc>>,

        /// A Git tag or other reference for the repository.
        git_ref: &'doc str,
    },
    /// A repository reference from a Git-style SCP target.
    Scp {
        _scp: &'doc Scp,

        /// The GitHub `owner/repo` within the SCP target, if present.
        slug: Option<Slug<'doc>>,

        /// A Git tag or other reference for the repository.
        git_ref: &'doc str,
    },
}

impl<'doc> RepoRef<'doc> {
    pub(crate) fn from_url(url: &'doc Url, git_ref: &'doc str) -> Self {
        // Opportunistically pull the slug out of the URL, if we know its shape.
        let slug = if url.host_str() == Some("github.com") {
            // We expect `https://github.com/owner/repo`, but
            // the user can naturally feed us nonsense.
            //
            // Bug #2358: a Git URL can have a `.git` suffix,
            // e.g. `https://github.com/pre-commit/pre-commit-hooks.git`.
            // We need to strip that from the path (which also removes
            // it from the repo component of the slug).
            //
            // See: <https://github.com/zizmorcore/zizmor/issues/2358>
            let path = url.path().strip_suffix(".git").unwrap_or(url.path());
            let mut parts = path.split('/');

            // We expect an empty component first, since `path()`
            // returns a leading `/` for the URL shape we expect.
            if let Some("") = parts.next()
                && let Some(owner) = parts.next()
                && !owner.is_empty()
                && let Some(repo) = parts.next()
                && !repo.is_empty()
                && let None = parts.next()
            {
                Some(Slug::new(owner, repo, &path[1..]))
            } else {
                // Either too many or too few components.
                warn_once!("invalid looking GitHub repository URL: {url}");
                None
            }
        } else {
            None
        };

        Self::Url {
            _url: url,
            slug,
            git_ref,
        }
    }

    /// Turn an SCP-style target into a [`RepoRef`].
    pub(crate) fn from_scp(scp: &'doc Scp, git_ref: &'doc str) -> Self {
        // Like with URLs, we can opportunistically pull out a slug
        // if we know the target's shape.
        let slug = if scp.host() == "github.com" {
            // GitHub expects SCP targets as `git@github.com:owner/repo[.git]`.
            let path = scp.path().strip_suffix(".git").unwrap_or(scp.path());
            let mut parts = path.split('/');

            // Note: unlike URLs, we don't expect a leading `/`.
            if let Some(owner) = parts.next()
                && !owner.is_empty()
                && let Some(repo) = parts.next()
                && !repo.is_empty()
                && let None = parts.next()
            {
                Some(Slug::new(owner, repo, path))
            } else {
                // Either too many or too few components.
                warn_once!("invalid looking GitHub SCP target: {scp}");
                None
            }
        } else {
            None
        };

        Self::Scp {
            _scp: scp,
            slug,
            git_ref,
        }
    }

    /// Returns the [`Slug`] for this [`RepoRef`], if it has one.
    pub(crate) fn slug(&self) -> Option<Slug<'doc>> {
        match self {
            RepoRef::Uses(uses) => Some(Slug::from(*uses)),
            RepoRef::Url { slug, .. } => slug.as_ref().copied(),
            RepoRef::Scp { slug, .. } => slug.as_ref().copied(),
        }
    }

    /// Returns the subpath to the action within this repository, if it has one.
    ///
    /// Only a `uses:` clause can carry a subpath, as in
    /// `owner/repo/subpath@ref`. A Git URL reference has no notion of one,
    /// since the URL names the repository and nothing within it.
    pub(crate) fn subpath(&self) -> Option<&'doc str> {
        match self {
            RepoRef::Uses(uses) => uses.subpath(),
            RepoRef::Url { .. } | RepoRef::Scp { .. } => None,
        }
    }

    /// The original `uses:` value or the revision supplied alongside a URL or SCP target.
    pub(crate) fn raw(&self) -> &'doc str {
        match self {
            Self::Uses(uses) => uses.raw(),
            Self::Url { git_ref, .. } | Self::Scp { git_ref, .. } => git_ref,
        }
    }

    fn git_ref(&self) -> &'doc str {
        match self {
            RepoRef::Uses(uses) => uses.git_ref(),
            RepoRef::Url { git_ref, .. } | RepoRef::Scp { git_ref, .. } => git_ref,
        }
    }

    /// Return this repository reference's Git revision.
    ///
    /// This might be a Git "ref" i.e. a pointer like a branch or tag
    /// name, or it might be an OID i.e. a hash for a commit or an
    /// annotated tag.
    pub(crate) fn rev(&self) -> Rev<'doc> {
        Rev::parse(self.git_ref())
    }

    /// Returns whether this repository reference's
    /// rev is an exact Git OID, i.e. a 40- or 64-hexdigit object ID.
    ///
    /// This is sometimes called a "commit" reference, but matches all Git
    /// object IDs including object IDs for annotated tags.
    pub(crate) fn rev_is_oid(&self) -> bool {
        self.oid().is_some()
    }

    /// Returns this repository reference's [`OidRef`] if it has one.
    pub(crate) fn oid(&self) -> Option<OidRef<'doc>> {
        OidRef::parse(self.git_ref())
    }

    /// Return this repository reference's symbolic Git ref if it has one.
    pub(crate) fn r#ref(&self) -> Option<&'doc str> {
        match self.rev() {
            Rev::Ref(r#ref) => Some(r#ref),
            Rev::Oid(_) => None,
        }
    }

    /// Returns whether this repository reference matches the given pattern.
    ///
    /// This uses [`RepositoryUsesPattern`] under the hood, and follows the
    /// same matching rules.
    pub(crate) fn matches(&self, template: &str) -> bool {
        let Ok(pat) = template.parse::<RepositoryUsesPattern>() else {
            return false;
        };

        pat.matches(self)
    }
}

impl<'doc> From<&'doc RepositoryUses> for RepoRef<'doc> {
    fn from(uses: &'doc RepositoryUses) -> Self {
        Self::Uses(uses)
    }
}

impl<'doc> From<&'doc RemoteRepo> for RepoRef<'doc> {
    fn from(repo: &'doc RemoteRepo) -> Self {
        match &repo.repo {
            pre_commit_models::config::RemoteRepoTarget::Url(url) => Self::from_url(url, &repo.rev),
            pre_commit_models::config::RemoteRepoTarget::Scp(scp) => Self::from_scp(scp, &repo.rev),
            pre_commit_models::config::RemoteRepoTarget::Path(path) => {
                Self::from_url(&path.url, &repo.rev)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use pre_commit_models::config::Scp;
    use url::Url;

    use crate::models::repo_ref::{RepoRef, Slug};

    #[test]
    fn test_slug_display() {
        let slug = Slug::new("foo", "bar", "foo/bar");
        assert_eq!(slug.to_string(), "foo/bar");
    }

    #[test]
    fn test_reporef_from_url() {
        // Non-GitHub URL: no additional information.
        let url = Url::parse("https://example.com/nonsense").unwrap();
        insta::assert_debug_snapshot!(RepoRef::from_url(&url, "v1"), @r#"
        Url {
            _url: Url {
                scheme: "https",
                cannot_be_a_base: false,
                username: "",
                password: None,
                host: Some(
                    Domain(
                        "example.com",
                    ),
                ),
                port: None,
                path: "/nonsense",
                query: None,
                fragment: None,
            },
            slug: None,
            git_ref: "v1",
        }
        "#);

        // GitHub URL: owner/repo and slug get filled in.
        let url = Url::parse("https://github.com/foo/bar").unwrap();
        insta::assert_debug_snapshot!(RepoRef::from_url(&url, "v1"), @r#"
        Url {
            _url: Url {
                scheme: "https",
                cannot_be_a_base: false,
                username: "",
                password: None,
                host: Some(
                    Domain(
                        "github.com",
                    ),
                ),
                port: None,
                path: "/foo/bar",
                query: None,
                fragment: None,
            },
            slug: Some(
                Slug {
                    owner: "foo",
                    repo: "bar",
                    slug: "foo/bar",
                },
            ),
            git_ref: "v1",
        }
        "#);

        // GitHub URL with `.git` suffix also works correctly with slug detection.
        let url = Url::parse("https://github.com/pre-commit/pre-commit-hooks.git").unwrap();
        insta::assert_debug_snapshot!(RepoRef::from_url(&url, "v1"), @r#"
        Url {
            _url: Url {
                scheme: "https",
                cannot_be_a_base: false,
                username: "",
                password: None,
                host: Some(
                    Domain(
                        "github.com",
                    ),
                ),
                port: None,
                path: "/pre-commit/pre-commit-hooks.git",
                query: None,
                fragment: None,
            },
            slug: Some(
                Slug {
                    owner: "pre-commit",
                    repo: "pre-commit-hooks",
                    slug: "pre-commit/pre-commit-hooks",
                },
            ),
            git_ref: "v1",
        }
        "#);

        // GitHub URL but nonsense: no extras get filled in.
        let url = Url::parse("https://github.com/foo/").unwrap();
        insta::assert_debug_snapshot!(RepoRef::from_url(&url, "v1"), @r#"
        Url {
            _url: Url {
                scheme: "https",
                cannot_be_a_base: false,
                username: "",
                password: None,
                host: Some(
                    Domain(
                        "github.com",
                    ),
                ),
                port: None,
                path: "/foo/",
                query: None,
                fragment: None,
            },
            slug: None,
            git_ref: "v1",
        }
        "#);
    }

    #[test]
    fn test_reporef_from_scp() {
        let scp = Scp::parse("git@github.com:pre-commit/mirrors-prettier.git").unwrap();
        insta::assert_debug_snapshot!(&RepoRef::from_scp(&scp, "v1"), @r#"
        Scp {
            _scp: Scp {
                owner: "git@github.com:pre-commit/mirrors-prettier.git",
                dependent: ScpInner {
                    user: Some(
                        "git",
                    ),
                    host: "github.com",
                    path: "pre-commit/mirrors-prettier.git",
                },
            },
            slug: Some(
                Slug {
                    owner: "pre-commit",
                    repo: "mirrors-prettier",
                    slug: "pre-commit/mirrors-prettier",
                },
            ),
            git_ref: "v1",
        }
        "#);
    }
}
