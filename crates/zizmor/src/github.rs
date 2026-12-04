//! GitHub API client and related types.
//!
//! The [`Client`] type uses a mixture of GitHub's REST API and
//! direct Git access, depending on the operation being performed.

use std::{
    collections::{HashMap, HashSet},
    fmt::Display,
    io,
    ops::RangeBounds as _,
    str::FromStr,
    sync::Arc,
};

use async_compression::tokio::bufread::GzipDecoder;
use camino::Utf8Path;
use futures::{StreamExt as _, TryStreamExt as _, stream};
use http_cache_reqwest::{
    Cache, CacheManager, CacheMode, CacheOptions, HttpCache, HttpCacheOptions, MokaCache,
    MokaManager,
};
use itertools::Itertools as _;
use reqwest::{
    Response, StatusCode, Url,
    header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue, InvalidHeaderValue, LINK},
    retry,
};
use reqwest_middleware::{ClientBuilder, ClientWithMiddleware};
use serde::{Deserialize, de::DeserializeOwned};
use tar_codec::{Archive as _, Member, MemberPayload as _, TarArchive};
use thiserror::Error;
use tokio::sync::OnceCell;
use tokio_util::io::StreamReader;
use tracing::instrument;

use crate::{
    CollectionOptions,
    git::GitOid,
    models::{
        repo_ref::Slug,
        version::{Version, VersionNumber, VersionRange},
    },
    registry::input::{
        CollectionContext, CollectionError, InputGroup, InputKey, InputKind, InputSlug,
    },
    utils::{ZIZMOR_AGENT, once::static_regex},
};

mod lineref;
mod pktline;

// TODO(ww): Make this configurable?
const MAX_CONCURRENT_BLOB_FETCHES: usize = 8;

static_regex!(NEXT_PAGE_LINK, r#"<([^>]+)>\s*;\s*rel="next""#);

const FETCH_WORKFLOWS_QUERY: &str = r#"
    query FetchWorkflows($owner: String!, $repo: String!, $expression: String!) {
      repository(owner: $owner, name: $repo) {
        object(expression: $expression) {
          ... on Tree {
            entries {
              path
              mode
              oid
              object {
                __typename
                ... on Blob {
                  text
                  isTruncated
                }
              }
            }
          }
        }
      }
    }
"#;

#[derive(Deserialize)]
struct WorkflowEntry {
    path: String,
    mode: u32,
    oid: String,
    object: Option<EntryObject>,
}

#[derive(Deserialize)]
#[serde(tag = "__typename")]
enum EntryObject {
    Blob {
        text: Option<String>,
        #[serde(rename = "isTruncated")]
        is_truncated: bool,
    },
    #[serde(other)]
    Other,
}

/// Represents different types of GitHub hosts.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum GitHubHost {
    Enterprise(String),
    Standard(String),
}

impl GitHubHost {
    pub(crate) fn new(hostname: &str) -> anyhow::Result<Self, String> {
        let normalized = hostname.to_lowercase();

        // NOTE: ideally we'd do a full domain validity check here.
        // For now, this just checks the most likely kind of user
        // confusion (supplying a URL instead of a bare domain name).
        if normalized.starts_with("https://") || normalized.starts_with("http://") {
            return Err("must be a domain name, not a URL".into());
        }

        if normalized.eq_ignore_ascii_case("github.com") || normalized.ends_with(".ghe.com") {
            Ok(Self::Standard(hostname.into()))
        } else {
            Ok(Self::Enterprise(hostname.into()))
        }
    }

    fn to_api_host(&self) -> String {
        match self {
            Self::Enterprise(host) => host.clone(),
            Self::Standard(host) => format!("api.{host}"),
        }
    }

    fn to_api_url(&self) -> String {
        match self {
            Self::Enterprise(_) => format!("https://{host}/api/v3", host = self.to_api_host()),
            Self::Standard(_) => format!("https://{host}", host = self.to_api_host()),
        }
    }

    fn to_graphql_url(&self) -> String {
        match self {
            Self::Enterprise(host) => format!("https://{host}/api/graphql"),
            Self::Standard(_) => format!("https://{}/graphql", self.to_api_host()),
        }
    }
}

impl Default for GitHubHost {
    fn default() -> Self {
        Self::Standard("github.com".into())
    }
}

impl Display for GitHubHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Enterprise(host) => write!(f, "{host}"),
            Self::Standard(host) => write!(f, "{host}"),
        }
    }
}

impl FromStr for GitHubHost {
    type Err = String;

    fn from_str(s: &str) -> anyhow::Result<Self, Self::Err> {
        Self::new(s)
    }
}

/// A sanitized GitHub access token.
#[derive(Clone)]
pub(crate) struct GitHubToken(String);

impl GitHubToken {
    pub(crate) fn new(token: &str) -> anyhow::Result<Self, String> {
        let token = token.trim();
        if token.is_empty() {
            return Err("GitHub token cannot be empty".into());
        }
        Ok(Self(token.to_owned()))
    }

    fn to_header_value(&self) -> Result<HeaderValue, InvalidHeaderValue> {
        let mut hv = HeaderValue::from_str(&format!("Bearer {}", self.0))?;
        hv.set_sensitive(true);

        Ok(hv)
    }
}

impl std::fmt::Debug for GitHubToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("GitHubToken").field(&"***").finish()
    }
}

/// Errors that can occur while using the GitHub API client.
#[derive(Debug, Error)]
pub(crate) enum ClientError {
    /// An error originating from the underlying HTTP client.
    #[error("request error while accessing GitHub API")]
    Request(#[from] reqwest::Error),
    /// An error originating from the HTTP client (and its middleware).
    #[error("request error while accessing GitHub API")]
    Middleware(#[from] reqwest_middleware::Error),
    /// We couldn't turn the user's token into a valid header value.
    #[error("invalid token header")]
    InvalidTokenHeader(#[from] InvalidHeaderValue),
    /// An error originating from encoding or decoding Git pkt-lines.
    #[error("error while processing Git pkt-lines")]
    PktLint(#[from] pktline::PktLineError),
    /// An error originating from listing refs through direct
    /// Git access.
    #[error("error while listing Git references")]
    ListRefs(#[from] lineref::LineRefError),
    /// We couldn't list branches because of an underlying error.
    #[error("couldn't list branches for {owner}/{repo}")]
    ListBranches {
        #[source]
        source: Box<Self>,
        owner: String,
        repo: String,
    },
    /// We couldn't list tags because of an underlying error.
    #[error("couldn't list tags for {owner}/{repo}")]
    ListTags {
        #[source]
        source: Box<Self>,
        owner: String,
        repo: String,
    },
    /// An accessed repository is missing or private.
    #[error("can't access {owner}/{repo}: missing or you have no access")]
    RepoMissingOrPrivate { owner: String, repo: String },
    /// The fast path for fetching workflows failed.
    #[error("couldn't fetch workflows from {slug}")]
    FetchWorkflows {
        slug: String,
        #[source]
        source: Box<Self>,
    },
    /// A GraphQL query failed.
    #[error("couldn't complete GraphQL query: {0}")]
    GraphQL(String),
    /// GitHub sent an advisory pagination link without a usable cursor.
    #[error("invalid GitHub advisory pagination link")]
    InvalidAdvisoryPagination,
    /// Any of the errors above, wrapped from concurrent contexts.
    #[error(transparent)]
    Inner(#[from] Arc<Self>),
}

#[derive(Clone, Copy, Debug)]
enum CacheResult {
    Miss,
    Hit,
}

struct CacheLoggingMiddleware;

#[async_trait::async_trait]
impl reqwest_middleware::Middleware for CacheLoggingMiddleware {
    async fn handle(
        &self,
        req: reqwest::Request,
        extensions: &mut http::Extensions,
        next: reqwest_middleware::Next<'_>,
    ) -> reqwest_middleware::Result<Response> {
        tracing::debug!("Request URL: {}", req.url());

        let res = next.run(req, extensions).await?;

        let cache_result = extensions
            .get::<CacheResult>()
            .expect("internal error: expected CacheResult");
        tracing::debug!("cache was {:?}", cache_result);

        Ok(res)
    }
}

struct ChainedCache<T: CacheManager>(Cache<T>);

#[async_trait::async_trait]
impl<T: CacheManager> reqwest_middleware::Middleware for ChainedCache<T> {
    async fn handle(
        &self,
        req: reqwest::Request,
        extensions: &mut http::Extensions,
        next: reqwest_middleware::Next<'_>,
    ) -> reqwest_middleware::Result<Response> {
        let res = self.0.handle(req, extensions, next).await;

        if let Ok(ref resp) = res
            && let Some(cache) = resp.headers().get("x-cache")
        {
            let cache_result = match cache
                .to_str()
                .expect("invalid x-cache header (not a string)")
            {
                "HIT" => CacheResult::Hit,
                _ => CacheResult::Miss,
            };
            extensions.get_or_insert(cache_result);
        }

        res
    }
}

#[derive(Clone)]
struct RemoteHead {
    name: String,
    oid: GitOid,
}

/// A branch ("head") or tag reference.
pub(crate) enum Ref {
    Branch(Branch),
    Tag(Tag),
}

impl Ref {
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::Branch(_) => "branch",
            Self::Tag(_) => "tag",
        }
    }

    pub(crate) fn name(&self) -> &str {
        match self {
            Self::Branch(branch) => &branch.name,
            Self::Tag(tag) => &tag.name,
        }
    }

    pub(crate) fn commit(&self) -> &GitOid {
        match self {
            Self::Branch(branch) => &branch.commit.sha,
            Self::Tag(tag) => &tag.commit.sha,
        }
    }
}

#[derive(Clone)]
pub(crate) struct Client {
    api_base: String,
    host: GitHubHost,
    token: GitHubToken,
    base_client: ClientWithMiddleware,
    api_client: ClientWithMiddleware,
    ref_cache: MokaCache<String, Vec<RemoteHead>>,
    gha_advisories: Arc<OnceCell<HashMap<String, Vec<Arc<Advisory>>>>>,
}

impl Client {
    pub(crate) fn new(host: &GitHubHost, token: &GitHubToken) -> Result<Self, ClientError> {
        // Base HTTP client for non-API requests, e.g. direct Git access.
        // This client currently has no middleware.
        let base_client = reqwest::Client::builder()
            .user_agent(ZIZMOR_AGENT)
            .build()
            // TODO: Add retries here too?
            .expect("couldn't build base HTTP client");

        // GitHub REST API client.
        let mut api_client_headers = HeaderMap::new();
        api_client_headers.insert(AUTHORIZATION, token.to_header_value()?);
        api_client_headers.insert("X-GitHub-Api-Version", "2022-11-28".parse()?);
        api_client_headers.insert(ACCEPT, "application/vnd.github+json".parse()?);

        let api_client = Self::default_middleware(
            reqwest::Client::builder()
                .user_agent(ZIZMOR_AGENT)
                .default_headers(api_client_headers)
                .retry(
                    retry::for_host(host.to_api_host())
                        .max_retries_per_request(3)
                        // NOTE(ww): No budget at the moment,
                        // since we cap at 3 retries anyway.
                        .no_budget()
                        .classify_fn(|req_rep| match req_rep.status() {
                            // NOTE(ww): At the moment we send only GETs,
                            // so we don't need to think about retry semantics
                            // on non-idempotent methods.

                            // NOTE(ww): In the context of the retry classifier,
                            // "success" means "don't retry".
                            Some(status) => {
                                if status.is_server_error()
                                    || matches!(
                                        status,
                                        StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS
                                    )
                                {
                                    req_rep.retryable()
                                } else {
                                    req_rep.success()
                                }
                            }
                            None => req_rep.success(),
                        }),
                )
                .build()
                .expect("couldn't build GitHub client"),
        );

        Ok(Self {
            api_base: host.to_api_url(),
            host: host.clone(),
            token: token.clone(),
            base_client: base_client.into(),
            api_client,
            ref_cache: MokaCache::new(100),
            gha_advisories: Arc::default(),
        })
    }

    fn default_middleware(client: reqwest::Client) -> ClientWithMiddleware {
        let http_cache_options = HttpCacheOptions {
            cache_options: Some(CacheOptions {
                // GitHub API requests made with an API token seem to
                // always have `Cache-Control: private`, so we need to
                // explicitly tell http-cache that our cache is not shared
                // in order for things to cache correctly.
                shared: false,
                ..Default::default()
            }),
            ..Default::default()
        };

        ClientBuilder::new(client)
            .with(CacheLoggingMiddleware)
            .with(ChainedCache(Cache(HttpCache {
                mode: CacheMode::ForceCache,
                manager: MokaManager::new(MokaCache::new(1000)),
                options: http_cache_options,
            })))
            .build()
    }

    /// Issue a GraphQL query to GitHub's GraphQL API, deserializing into the
    /// given type.
    async fn graphql<T>(&self, query: serde_json::Value) -> Result<T, ClientError>
    where
        T: DeserializeOwned,
    {
        #[derive(Deserialize)]
        struct GraphQLResponse<T> {
            data: Option<T>,
            #[serde(default)]
            errors: Vec<GraphQLError>,
        }

        #[derive(Deserialize)]
        struct GraphQLError {
            message: String,
        }

        let resp = self
            .api_client
            .post(self.host.to_graphql_url())
            .json(&query)
            .send()
            .await?
            .error_for_status()?
            .json::<GraphQLResponse<T>>()
            .await?;

        if !resp.errors.is_empty() {
            let messages = resp
                .errors
                .into_iter()
                .map(|error| error.message)
                .join("\n");
            return Err(ClientError::GraphQL(messages));
        }

        resp.data
            .ok_or_else(|| ClientError::GraphQL("response contained no data".into()))
    }

    async fn list_refs(&self, slug: &Slug<'_>) -> Result<Vec<RemoteHead>, ClientError> {
        let url = format!(
            "https://{host}/{slug}.git/git-upload-pack",
            host = self.host
        );

        let entry = self
            .ref_cache
            .entry(url.clone())
            .or_try_insert_with(async {
                // Build our `ls-refs` request.
                // This effectively mimics what `git ls-remote` does under the hood.
                // We additionally use the ref-prefix arguments to (hopefully) limit
                // the server's response to only branches and tags.
                let mut req = vec![];
                pktline::Packet::data("command=ls-refs\n".as_bytes())?.encode(&mut req)?;
                pktline::Packet::data(format!("agent={}\n", ZIZMOR_AGENT).as_bytes())?
                    .encode(&mut req)?;
                pktline::Packet::Delim.encode(&mut req)?;
                pktline::Packet::data("peel\n".as_bytes())?.encode(&mut req)?;
                pktline::Packet::data("ref-prefix refs/heads/\n".as_bytes())?.encode(&mut req)?;
                pktline::Packet::data("ref-prefix refs/tags/\n".as_bytes())?.encode(&mut req)?;
                pktline::Packet::Flush.encode(&mut req)?;

                let resp = self
                    .base_client
                    .post(&url)
                    .header("Git-Protocol", "version=2")
                    .body(req)
                    .basic_auth("x-access-token", Some(&self.token.0))
                    .send()
                    .await?;

                let resp = match resp.error_for_status() {
                    Ok(resp) => Ok(resp),
                    // NOTE: Versions of zizmor prior to 1.16.0 would silently
                    // skip private or missing repositories, as branch/tag lookups
                    // were done as a binary present/absent check. This caused
                    // false negatives.
                    Err(e) if e.status() == Some(StatusCode::NOT_FOUND) => {
                        Err(ClientError::RepoMissingOrPrivate {
                            owner: slug.owner().to_string(),
                            repo: slug.repo().to_string(),
                        })
                    }
                    Err(e) => Err(e.into()),
                }?;

                let mut remote_refs = vec![];
                let content = resp.bytes().await?;

                for line_ref in lineref::LineRefIterator::new(content.as_ref()) {
                    let line_ref = line_ref?;

                    // We prefer the peeled object ID if present, since that
                    // gives us the commit ID for annotated tags.
                    remote_refs.push(RemoteHead {
                        name: line_ref.ref_name.to_string(),
                        oid: line_ref.peeled_obj_id.unwrap_or(line_ref.obj_id),
                    });
                }

                Ok::<Vec<_>, ClientError>(remote_refs)
            })
            .await;

        match entry {
            Ok(heads) => Ok(heads.into_value()),
            Err(e) => Err(e.into()),
        }
    }

    async fn list_branches_internal(&self, slug: &Slug<'_>) -> Result<Vec<Branch>, ClientError> {
        self.list_refs(slug)
            .await
            .map(|v| {
                v.into_iter()
                    .filter_map(|r| {
                        r.name.strip_prefix("refs/heads/").map(|name| Branch {
                            name: name.to_string(),
                            commit: Commit { sha: r.oid },
                        })
                    })
                    .collect()
            })
            .map_err(|e| ClientError::ListBranches {
                source: e.into(),
                owner: slug.owner().to_string(),
                repo: slug.repo().to_string(),
            })
    }

    #[instrument(skip(self))]
    pub(crate) async fn list_branches(&self, slug: &Slug<'_>) -> Result<Vec<Branch>, ClientError> {
        self.list_branches_internal(slug).await
    }

    async fn list_tags_internal(&self, slug: &Slug<'_>) -> Result<Vec<Tag>, ClientError> {
        self.list_refs(slug)
            .await
            .map(|v| {
                let mut tags: Vec<_> = v
                    .into_iter()
                    .filter_map(|r| {
                        r.name.strip_prefix("refs/tags/").map(|name| Tag {
                            name: name.to_string(),
                            commit: Commit { sha: r.oid },
                        })
                    })
                    .collect();

                // Tags may point to a commit or an annotation.
                // If we have an annotation, a tag suffixed with `^{}` holds the commit.
                // See: https://www.kernel.org/pub/software/scm/git/docs/gitrevisions.html
                let annotated_tags: HashSet<_> = tags
                    .iter()
                    .filter_map(|tag| tag.name.strip_suffix("^{}").map(|n| n.to_string()))
                    .collect();
                tags.retain_mut(|tag| {
                    if let Some(stripped_name) = tag.name.strip_suffix("^{}") {
                        tag.name = stripped_name.to_string();
                        true
                    } else {
                        !annotated_tags.contains(&tag.name)
                    }
                });

                tags
            })
            .map_err(|e| ClientError::ListTags {
                source: e.into(),
                owner: slug.owner().to_string(),
                repo: slug.repo().to_string(),
            })
    }

    #[instrument(skip(self))]
    pub(crate) async fn list_tags(&self, slug: &Slug<'_>) -> Result<Vec<Tag>, ClientError> {
        self.list_tags_internal(slug).await
    }

    #[instrument(skip(self))]
    pub(crate) async fn has_branch(
        &self,
        slug: &Slug<'_>,
        branch: &str,
    ) -> Result<bool, ClientError> {
        Ok(self
            .list_branches_internal(slug)
            .await?
            .iter()
            .any(|branch_ref| branch_ref.name == branch))
    }

    #[instrument(skip(self))]
    pub(crate) async fn has_tag(&self, slug: &Slug<'_>, tag: &str) -> Result<bool, ClientError> {
        Ok(self
            .list_tags_internal(slug)
            .await?
            .iter()
            .any(|tag_ref| tag_ref.name == tag))
    }

    /// Look up a Git reference, returning it if it exists.
    ///
    /// This returns a [`Ref`], which contains (1) the _kind_ of reference,
    /// and (2) the inner referent, i.e. the commit that the reference points to.
    ///
    /// Note that this API uses GitHub's own precedence rule for tags versus branches;
    /// branches are always given precedence over tags with the same name.
    #[instrument(skip(self))]
    pub(crate) async fn lookup_ref(
        &self,
        slug: &Slug<'_>,
        git_ref: &str,
    ) -> Result<Option<Ref>, ClientError> {
        let branches = self.list_branches_internal(slug).await?;
        let tags = self.list_tags_internal(slug).await?;

        tracing::debug!("Finding commit for reference {git_ref}");

        // GitHub Actions resolves branches before tags.
        for branch in branches {
            if branch.name == git_ref {
                return Ok(Some(Ref::Branch(branch)));
            }
        }

        for tag in tags {
            if tag.name == git_ref {
                return Ok(Some(Ref::Tag(tag)));
            }
        }

        Ok(None)
    }

    /// Map a tag OID to its underlying commit OID.
    ///
    /// This API "unpeels" annotated tags (of which there may be more than one)
    /// until the final tag referent is a commit object rather than a tag object.
    #[instrument(skip(self))]
    pub(crate) async fn tag_oid_to_commit_oid(
        &self,
        slug: &Slug<'_>,
        maybe_tag_oid: &GitOid,
    ) -> Result<Option<GitOid>, ClientError> {
        #[derive(Deserialize)]
        struct TagLookup {
            /// The object the tag refers to.
            object: TagReferent,
            /// The tag's name.
            tag: String,
        }

        #[derive(Deserialize)]
        struct TagReferent {
            sha: GitOid,
            r#type: ReferentType,
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "lowercase")]
        enum ReferentType {
            /// The tag points to a commit.
            Commit,
            /// The tag points to another tag.
            Tag,
        }

        let mut next_tag_oid = maybe_tag_oid.clone();
        loop {
            let url = format!(
                "{api_base}/repos/{slug}/git/tags/{tag_oid}",
                api_base = self.api_base,
                tag_oid = next_tag_oid
            );

            match self.api_client.get(url).send().await?.error_for_status() {
                Ok(resp) => {
                    let lookup: TagLookup = resp.json().await?;

                    match lookup.object.r#type {
                        // Our tag is pointing directly at a commit.
                        ReferentType::Commit => return Ok(Some(lookup.object.sha)),
                        // Our tag is pointing at another tag; continue.
                        ReferentType::Tag => {
                            tracing::trace!(
                                "{next_tag_oid} points to {next} ({next_tag})",
                                next = lookup.object.sha,
                                next_tag = lookup.tag
                            );
                            next_tag_oid = lookup.object.sha;
                        }
                    }
                }
                // Tag lookup failed; this either means that the OID doesn't exist at all
                // *or* the user gave us a commit OID, which this endpoint doesn't accept.
                Err(e) if e.status() == Some(StatusCode::NOT_FOUND) => return Ok(None),
                Err(e) => return Err(e.into()),
            }
        }
    }

    #[instrument(skip(self))]
    pub(crate) async fn longest_tag_for_oid(
        &self,
        slug: &Slug<'_>,
        subpath: Option<&str>,
        oid: &GitOid,
    ) -> Result<Option<Tag>, ClientError> {
        // This was once slow, but is now fast (enough) since we use
        // a raw Git `ls-refs` under the hood.
        let tags = self.list_tags(slug).await?;

        Ok(best_tag_for_oid(tags, subpath, oid))
    }

    #[instrument(skip(self))]
    pub(crate) async fn branch_commits(
        &self,
        slug: &Slug<'_>,
        commit: &str,
    ) -> Result<BranchCommits, ClientError> {
        // NOTE(ww): This API is undocumented.
        // See: https://github.com/orgs/community/discussions/78161
        let url = format!(
            "https://{host}/{slug}/branch_commits/{commit}",
            host = self.host
        );

        // We ask GitHub for JSON, because it sends HTML by default for this endpoint.
        self.base_client
            .get(&url)
            .header(ACCEPT, "application/json")
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
            .map_err(Into::into)
    }

    #[instrument(skip(self))]
    pub(crate) async fn repo_exists(&self, slug: &Slug<'_>) -> Result<bool, ClientError> {
        match self.list_refs(slug).await {
            Ok(_) => Ok(true),
            Err(ClientError::Inner(inner))
                if matches!(inner.as_ref(), ClientError::RepoMissingOrPrivate { .. }) =>
            {
                Ok(false)
            }
            Err(ClientError::RepoMissingOrPrivate { .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    #[instrument(skip(self))]
    pub(crate) async fn compare_commits(
        &self,
        slug: &Slug<'_>,
        base: &str,
        head: &str,
    ) -> Result<Option<ComparisonStatus>, ClientError> {
        let url = format!(
            "{api_base}/repos/{slug}/compare/{base}...{head}",
            api_base = self.api_base
        );

        let resp = self.api_client.get(url).send().await?;

        match resp.error_for_status() {
            Ok(resp) => {
                let comparison: Comparison = resp.json().await?;
                Ok(Some(comparison.status))
            }
            Err(e) if e.status() == Some(StatusCode::NOT_FOUND) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// List advisories affecting the given version of a GitHub Actions package.
    #[instrument(skip(self))]
    pub(crate) async fn gha_advisories(
        &self,
        slug: &Slug<'_>,
        version: &str,
    ) -> Result<Vec<Arc<Advisory>>, ClientError> {
        // Fetch and cache reviewed GitHub Actions advisories by repository name.
        let by_package = self
            .gha_advisories
            .get_or_try_init(async || {
                let mut by_package = HashMap::<_, Vec<_>>::new();
                for advisory in self.list_gha_advisories(None).await? {
                    let advisory = Arc::new(advisory);
                    let package_names = advisory
                        .vulnerabilities
                        .iter()
                        .filter(|vuln| vuln.package.ecosystem == "actions")
                        .map(|vuln| vuln.package.name.to_ascii_lowercase())
                        .unique();
                    for name in package_names {
                        by_package.entry(name).or_default().push(advisory.clone());
                    }
                }
                Ok::<_, ClientError>(by_package)
            })
            .await?;

        let Some(advisories) = by_package.get(&slug.slug().to_ascii_lowercase()) else {
            return Ok(vec![]);
        };

        let local_matches = Version::parse(version).ok().and_then(|version| {
            let number = version.number();
            let mut matches = vec![];
            for advisory in advisories {
                if advisory.affects(slug, &number)? {
                    matches.push(advisory.clone());
                }
            }
            Some(matches)
        });
        if let Some(matches) = local_matches {
            return Ok(matches);
        }

        // Use GitHub's matcher for tags or ranges we can't interpret locally.
        Ok(self
            .list_gha_advisories(Some(&format!("{slug}@{version}")))
            .await?
            .into_iter()
            .map(Arc::new)
            .collect())
    }

    #[instrument(skip(self))]
    async fn list_gha_advisories(
        &self,
        affects: Option<&str>,
    ) -> Result<Vec<Advisory>, ClientError> {
        let url = format!("{api_base}/advisories", api_base = self.api_base);
        let mut query = vec![("ecosystem", "actions"), ("per_page", "100")];
        if let Some(affects) = affects {
            query.push(("affects", affects));
        }

        // The global advisories endpoint ignores `page` and advances using `after`.
        let mut advisories = vec![];
        let mut after: Option<String> = None;
        loop {
            let mut request = self.api_client.get(&url).query(&query);
            if let Some(after) = &after {
                request = request.query(&[("after", after)]);
            }
            let response = request.send().await?.error_for_status()?;
            let next_link = response
                .headers()
                .get_all(LINK)
                .iter()
                .filter_map(|header| header.to_str().ok())
                .find_map(|header| NEXT_PAGE_LINK.captures(header));
            after = next_link
                .map(|link| {
                    // Reuse the same endpoint and filters, taking only the cursor
                    // from the link so credentials stay on the configured host.
                    Url::parse(&link[1])
                        .ok()
                        .and_then(|url| {
                            url.query_pairs()
                                .find(|(key, cursor)| key == "after" && !cursor.is_empty())
                                .map(|(_, cursor)| cursor.into_owned())
                        })
                        .ok_or(ClientError::InvalidAdvisoryPagination)
                })
                .transpose()?;
            advisories.extend(response.json::<Vec<Advisory>>().await?);
            if after.is_none() {
                return Ok(advisories);
            }
        }
    }

    /// Like [`Self::fetch_single_file`], but for fetching a file by its OID.
    #[instrument(skip(self, slug))]
    async fn fetch_blob(&self, slug: &InputSlug, blob_oid: &str) -> Result<String, ClientError> {
        tracing::debug!("fetching {blob_oid} from {slug}");

        let url = format!(
            "{api_base}/repos/{owner}/{repo}/git/blobs/{blob_oid}",
            api_base = self.api_base,
            owner = slug.owner,
            repo = slug.repo,
        );

        let resp = self
            .api_client
            .get(&url)
            .header(ACCEPT, "application/vnd.github.raw+json")
            .send()
            .await?
            .error_for_status()?;

        Ok(resp.text().await?)
    }

    /// Fetch a single file from the given remote repository slug.
    ///
    /// Returns the file contents as a `String` if the file exists,
    /// or `None` if the request produces a 404.
    #[instrument(skip(self, slug, file))]
    pub(crate) async fn fetch_single_file(
        &self,
        slug: &InputSlug,
        file: &str,
    ) -> Result<Option<String>, ClientError> {
        tracing::debug!("fetching {file} from {slug}");

        let url = format!(
            "{api_base}/repos/{owner}/{repo}/contents/{file}",
            api_base = self.api_base,
            owner = slug.owner,
            repo = slug.repo,
            file = file
        );

        let resp = self
            .api_client
            .get(&url)
            .header(ACCEPT, "application/vnd.github.raw+json")
            .query(&[("ref", slug.git_ref())])
            .send()
            .await?;

        match resp.error_for_status() {
            Ok(resp) => {
                let contents = resp.text().await?;

                Ok(Some(contents))
            }
            Err(e) if e.status() == Some(StatusCode::NOT_FOUND) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Fetch the entries under `.github/workflows` and their inline blob contents.
    async fn fetch_workflow_entries(
        &self,
        slug: &InputSlug,
    ) -> Result<Vec<WorkflowEntry>, CollectionError> {
        #[derive(Deserialize)]
        struct Data {
            repository: Option<Repository>,
        }

        #[derive(Deserialize)]
        struct Repository {
            object: Option<Tree>,
        }

        #[derive(Deserialize)]
        struct Tree {
            entries: Option<Vec<WorkflowEntry>>,
        }

        let query = serde_json::json!({
            "query": FETCH_WORKFLOWS_QUERY,
            "variables": {
                "owner": slug.owner,
                "repo": slug.repo,
                "expression": format!("{}:.github/workflows", slug.git_ref()),
            }
        });

        let data: Data = self
            .graphql(query)
            .await
            .map_err(|err| ClientError::FetchWorkflows {
                slug: slug.to_string(),
                source: err.into(),
            })?;

        data.repository
            .and_then(|repo| repo.object)
            .and_then(|tree| tree.entries)
            .ok_or_else(|| CollectionError::RemoteWithoutWorkflows(slug.to_string()))
    }

    /// Collect workflows from a remote repository without downloading its archive.
    #[instrument(skip(self, strict, group))]
    pub(crate) async fn fetch_workflows(
        &self,
        slug: &InputSlug,
        strict: bool,
        group: &mut InputGroup,
    ) -> Result<(), CollectionError> {
        tracing::debug!("fetching workflows for {slug}");

        let mut truncated: HashMap<String, Vec<String>> = HashMap::new();
        for entry in self.fetch_workflow_entries(slug).await? {
            let context = CollectionContext::RepositoryRoot {
                path: Utf8Path::new(&entry.path),
            };

            if !matches!(entry.mode, 0o100644 | 0o100755)
                || InputKind::from_path(context) != Some(InputKind::Workflow)
            {
                continue;
            }

            let Some(EntryObject::Blob { text, is_truncated }) = entry.object else {
                continue;
            };

            let Some(contents) = text else {
                // We might have a file that looks like a workflow, but that
                // GitHub reports no text contents for (since it's actually a binary).
                let err = CollectionError::BinaryWorkflow(InputKey::remote(slug, entry.path));
                if strict {
                    return Err(err);
                }
                tracing::warn!("{err}");
                continue;
            };

            if is_truncated {
                truncated.entry(entry.oid).or_default().push(entry.path);
            } else {
                let key = InputKey::remote(slug, entry.path);
                group.register(InputKind::Workflow, contents, key, strict)?;
            }
        }

        if truncated.is_empty() {
            return Ok(());
        }

        tracing::debug!("fetching {} truncated blobs from {slug}", truncated.len());
        let mut blobs = stream::iter(truncated)
            .map(|(oid, paths)| async move { (paths, self.fetch_blob(slug, &oid).await) })
            .buffer_unordered(MAX_CONCURRENT_BLOB_FETCHES);

        while let Some((paths, contents)) = blobs.next().await {
            let bodies = std::iter::repeat_n(contents?, paths.len());
            for (path, body) in paths.into_iter().zip(bodies) {
                let key = InputKey::remote(slug, path);
                group.register(InputKind::Workflow, body, key, strict)?;
            }
        }

        Ok(())
    }

    /// Fetch all auditable inputs from the given remote repository slug.
    ///
    /// This is much slower than `fetch_workflows`, since it involves
    /// retrieving the entire repository archive and decompressing it.
    #[instrument(skip(self, options, group))]
    pub(crate) async fn fetch_audit_inputs(
        &self,
        slug: &InputSlug,
        options: &CollectionOptions,
        group: &mut InputGroup,
    ) -> Result<(), CollectionError> {
        let url = format!(
            "{api_base}/repos/{owner}/{repo}/tarball/{git_ref}",
            api_base = self.api_base,
            owner = slug.owner,
            repo = slug.repo,
            git_ref = slug.git_ref(),
        );
        tracing::debug!("fetching repo: {url}");

        let resp = self
            .api_client
            .get(&url)
            // The cache middleware buffers the full response when caching is enabled.
            .with_extension(CacheMode::NoStore)
            .send()
            .await
            .map_err(ClientError::from)?
            .error_for_status()
            .map_err(ClientError::from)?;

        if resp.status() == StatusCode::MULTIPLE_CHOICES {
            // Bug #2202: GitHub's tarball endpoint will return 300
            // if the ref is ambiguous, i.e. matches both a tag and
            // a branch name. We *could* arbitrarily pick one or the
            // other, but rejecting seems safer.
            return Err(CollectionError::AmbiguousRemoteRef { slug: slug.clone() });
        }

        const CHUNK_SIZE: usize = 64 * 1024;

        let reader = StreamReader::new(resp.bytes_stream().map_err(io::Error::other));
        let mut members = TarArchive::new(GzipDecoder::new(reader)).members();
        let mut chunk = Vec::new();
        while let Some(member) = members.next().await? {
            let Member::File {
                metadata,
                size,
                mut payload,
                ..
            } = member
            else {
                continue;
            };

            // GitHub's tarballs contain entries that are prefixed with
            // `{owner}-{repo}-{ref}`, where `{ref}` has been concretized
            // into a short hash. We strip this out to ensure that our
            // paths look like normal paths.
            let mut components = Utf8Path::new(&metadata.path).components();
            components.next();
            let file_path = components.as_path();

            let Some(kind) = InputKind::from_path(CollectionContext::repository_root(file_path))
                .filter(|kind| options.mode_set.collects(*kind))
            else {
                continue;
            };

            let key = InputKey::remote(slug, file_path.to_string());
            // Limit the initial allocation based on the archive's declared size.
            let mut contents = Vec::with_capacity(size.min(CHUNK_SIZE as u64) as usize);
            while payload.next_chunk(&mut chunk, CHUNK_SIZE).await? {
                contents.extend_from_slice(&chunk);
            }
            let contents = String::from_utf8(contents)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            group.register(kind, contents, key, options.strict)?;
        }

        Ok(())
    }
}

/// A single branch, as returned by GitHub's branches endpoints.
///
/// This model is intentionally incomplete.
///
/// See <https://docs.github.com/en/rest/branches/branches?apiVersion=2022-11-28>.
#[derive(Clone)]
pub(crate) struct Branch {
    pub(crate) name: String,
    pub(crate) commit: Commit,
}

/// A single tag, as returned by GitHub's tags endpoints.
///
/// This model is intentionally incomplete.
#[derive(Clone)]
pub(crate) struct Tag {
    pub(crate) name: String,
    pub(crate) commit: Commit,
}

/// Pick the tag that best describes `commit` for the action at `subpath`.
///
/// This involves two heuristics:
///
/// 1. The tag that most closely matches the "intent" of the action reference.
///    This is complicated because GitHub allows a single repository to host multiple
///    actions, and some repositories choose to version their actions fully independently
///    while *also* allowing them to overlap (in the sense that a single commit may
///    be pointed to by several tags, e.g. `foo/v1` and `bar/v1` might both point to
///    `abcd...`).
///
///    We handle this with a *very* naive prefix match: we look for a tag that
///    matches `{subpath}/...` or `{leaf}/...`, where `{leaf}` is the last
///    directory in the subpath.
///
/// 2. The longest tag. Many repositories (inadvisedly) attempt to imitate SemVer
///    by publishing several tags, which then get moved around to imitate version bumps.
///    For example, `v4` and `v4.0.0` might both point to `abcd...`, but `v4` will eventually
///    be moved whereas `v4.0.0` will (hopefully) remain fixed. This kind of mutable reference
///    is bad, but people do it, and we don't want to resolve to a likely mutable reference
///    if we can avoid it
///
///    We handle this by selecting the longest tag for a commit.
///
/// Put together, we prefer the longest tag that has a matching prefix,
/// followed by a tag that has a matching prefix, followed by any longest tag.
fn best_tag_for_oid(tags: Vec<Tag>, subpath: Option<&str>, oid: &GitOid) -> Option<Tag> {
    // Heuristic: `owner/repo/stash/save` might be released as either `save/vX.Y.Z`
    // or `stash/save/vX.Y.Z`.
    let preferred_prefixes = subpath.map(|subpath| {
        let leaf = subpath.rsplit_once('/').map_or(subpath, |(_, leaf)| leaf);
        [subpath, leaf]
    });

    tags.into_iter()
        .filter(|tag| tag.commit.sha == *oid)
        .max_by_key(|tag| {
            let is_preferred = match preferred_prefixes.as_ref() {
                Some(prefixes) => prefixes.iter().any(|prefix| {
                    tag.name
                        .strip_prefix(prefix)
                        .is_some_and(|suffix| suffix.starts_with('/'))
                }),
                // An action at the repository root is described by an unprefixed tag.
                None => !tag.name.contains('/'),
            };

            // Prefer a tag for this action, then use length to choose its most
            // specific version (`v1.2.3` rather than `v1`).
            (is_preferred, tag.name.len())
        })
}

/// A single commit, as returned by GitHub's commits endpoints.
///
/// This model is intentionally incomplete.
#[derive(Clone)]
pub(crate) struct Commit {
    /// The commit's object ID.
    pub(crate) sha: GitOid,
}

/// The response structure from GitHub's undocumented `branch_commits` API.
///
/// This model is intentionally incomplete.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub(crate) struct BranchCommits {
    branches: Vec<serde_json::Value>,
    tags: Vec<String>,
}

impl BranchCommits {
    pub(crate) fn is_empty(&self) -> bool {
        self.branches.is_empty() && self.tags.is_empty()
    }
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ComparisonStatus {
    Ahead,
    Behind,
    Diverged,
    Identical,
}

/// The result of comparing two commits via GitHub's API.
///
/// See <https://docs.github.com/en/rest/commits/commits?apiVersion=2022-11-28>
#[derive(Deserialize)]
pub(crate) struct Comparison {
    pub(crate) status: ComparisonStatus,
}

/// Represents a GHSA advisory.
#[derive(Debug, Deserialize)]
pub(crate) struct Advisory {
    pub(crate) ghsa_id: String,
    pub(crate) severity: String,
    pub(crate) vulnerabilities: Vec<Vulnerability>,
}

impl Advisory {
    /// Whether this advisory affects the action version, if its ranges are understood.
    fn affects(&self, slug: &Slug<'_>, version: &VersionNumber) -> Option<bool> {
        let mut affected = false;
        for vulnerability in &self.vulnerabilities {
            if vulnerability.package.matches_action(slug) {
                affected |= vulnerability.vulnerable_version_range.contains(version)?;
            }
        }
        Some(affected)
    }
}

/// Represents a vulnerability within a GHSA advisory.
#[derive(Debug, Deserialize)]
pub(crate) struct Vulnerability {
    pub(crate) package: VulnerablePackage,
    pub(crate) first_patched_version: Option<String>,
    #[serde(default)]
    vulnerable_version_range: AdvisoryVersionRange,
}

/// A GitHub advisory range, with missing and unsupported ranges left for GitHub to evaluate.
#[derive(Debug, Default, Deserialize)]
#[serde(from = "Option<String>")]
struct AdvisoryVersionRange(Option<VersionRange<VersionNumber>>);

impl From<Option<String>> for AdvisoryVersionRange {
    fn from(raw_range: Option<String>) -> Self {
        Self(
            raw_range
                .as_deref()
                .and_then(VersionRange::parse_ghsa_range),
        )
    }
}

impl AdvisoryVersionRange {
    fn contains(&self, version: &VersionNumber) -> Option<bool> {
        self.0.as_ref().map(|range| range.contains(version))
    }
}

/// Represents a vulnerable package within a GHSA advisory.
#[derive(Debug, Deserialize)]
pub(crate) struct VulnerablePackage {
    name: String,
    ecosystem: String,
}

impl VulnerablePackage {
    /// Whether this package refers to the given GitHub Actions repository.
    pub(crate) fn matches_action(&self, slug: &Slug<'_>) -> bool {
        self.ecosystem == "actions" && self.name.eq_ignore_ascii_case(slug.slug())
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        git::GitOid,
        github::{Client, Commit, GitHubHost, GitHubToken, Tag, best_tag_for_oid},
        models::repo_ref::Slug,
    };

    #[test]
    fn test_best_tag_for_commit() {
        fn tags(names: &[(&str, &GitOid)]) -> Vec<Tag> {
            names
                .iter()
                .map(|(name, oid)| Tag {
                    name: (*name).into(),
                    commit: Commit {
                        sha: (*oid).clone(),
                    },
                })
                .collect()
        }

        let foo_oid = GitOid::parse("f1d2d2f924e986ac86fdf7b36c94bcdf32beec15").unwrap();
        let bar_oid = GitOid::parse("e242ed3bffccdf271b7fbaf34ed72d089537b42f").unwrap();
        let baz_oid = GitOid::parse("6eadeac2dade6347e87c0d24fd455feffa7069f0").unwrap();

        // A monorepo of actions, where every action is tagged under its own prefix
        // and all of them happen to share a commit.
        let monorepo = [
            ("allowlist-check/v1", &foo_oid),
            ("allowlist-check/v1.0.0", &foo_oid),
            ("restore/v1", &foo_oid),
            ("restore/v1.0.0", &foo_oid),
            ("save/v1", &foo_oid),
            ("save/v1.0.0", &foo_oid),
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
                best_tag_for_oid(tags(&monorepo), subpath, &foo_oid)
                    .unwrap()
                    .name,
                expected
            );
        }

        // Nothing names this action, so a sibling is better than no suggestion at all.
        assert_eq!(
            best_tag_for_oid(tags(&monorepo), Some("pelican"), &foo_oid)
                .unwrap()
                .name,
            "allowlist-check/v1.0.0"
        );

        // Ordinary repositories are unaffected: longest tag at the commit still wins.
        let plain = [("v1", &foo_oid), ("v1.2.3", &foo_oid), ("v2.0.0", &bar_oid)];
        assert_eq!(
            best_tag_for_oid(tags(&plain), None, &foo_oid).unwrap().name,
            "v1.2.3"
        );
        assert_eq!(
            best_tag_for_oid(tags(&plain), Some("sub"), &foo_oid)
                .unwrap()
                .name,
            "v1.2.3"
        );

        // A root action prefers an unprefixed tag over a subdirectory action's.
        let mixed = [("v1.0.0", &foo_oid), ("some-action/v1.0.0", &foo_oid)];
        assert_eq!(
            best_tag_for_oid(tags(&mixed), None, &foo_oid).unwrap().name,
            "v1.0.0"
        );

        // Tags on other commits are never considered.
        assert!(best_tag_for_oid(tags(&plain), None, &baz_oid).is_none());
    }

    #[test]
    fn test_github_host() {
        for (host, rest_url, graphql_url) in [
            (
                "github.com",
                "https://api.github.com",
                "https://api.github.com/graphql",
            ),
            (
                "something.ghe.com",
                "https://api.something.ghe.com",
                "https://api.something.ghe.com/graphql",
            ),
            (
                "selfhosted.example.com",
                "https://selfhosted.example.com/api/v3",
                "https://selfhosted.example.com/api/graphql",
            ),
        ] {
            let host = GitHubHost::new(host).unwrap();
            assert_eq!(host.to_api_url(), rest_url);
            assert_eq!(host.to_graphql_url(), graphql_url);
        }
    }

    #[test]
    fn test_github_token() {
        for (token, expected) in [
            ("gha_testtest\n", "gha_testtest"),
            ("  gha_testtest  ", "gha_testtest"),
            ("gho_testtest", "gho_testtest"),
            ("gho_test\ntest", "gho_test\ntest"),
        ] {
            assert_eq!(GitHubToken::new(token).unwrap().0, expected);
        }

        // Ensure our Debug impl redacts.
        insta::assert_compact_debug_snapshot!(
            GitHubToken::new("hackme").unwrap(),
            @r#"GitHubToken("***")"#
        );

        // Ensure the header value also redacts.
        insta::assert_compact_debug_snapshot!(
            GitHubToken::new("hackme").unwrap().to_header_value().unwrap(),
            @"Sensitive"
        );
    }

    #[test]
    fn test_github_token_err() {
        for token in ["", " ", "\r", "\n", "\t", "     "] {
            assert!(GitHubToken::new(token).is_err());
        }
    }

    #[cfg_attr(not(feature = "gh-token-tests"), ignore)]
    #[tokio::test]
    async fn test_tag_oid_to_commit_oid() {
        let client = Client::new(
            &GitHubHost::default(),
            &GitHubToken::new(&std::env::var("GH_TOKEN").unwrap()).unwrap(),
        )
        .unwrap();

        let slug = Slug::parse("woodruffw-experiments/zizmor-recursive-tags").unwrap();

        // No hop: 3fdd4fca8fc76b254cefefca92381c41b28d1f0d is already a
        // commit OID, so we get `Ok(None)`.
        assert_eq!(
            client
                .tag_oid_to_commit_oid(
                    &slug,
                    &GitOid::Sha1("3fdd4fca8fc76b254cefefca92381c41b28d1f0d".into())
                )
                .await
                .unwrap(),
            None
        );

        // One hop: 06f9d47abf340b709b412900a7b3ce33557d32b5 (v1.0.0) points directly
        // at commit 3fdd4fca8fc76b254cefefca92381c41b28d1f0d.
        assert_eq!(
            client
                .tag_oid_to_commit_oid(
                    &slug,
                    &GitOid::Sha1("06f9d47abf340b709b412900a7b3ce33557d32b5".into())
                )
                .await
                .unwrap(),
            Some(GitOid::Sha1(
                "3fdd4fca8fc76b254cefefca92381c41b28d1f0d".into()
            ))
        );

        // Two hops: bcb36f3d551340e11b88c376e74e8ae77fc6cf0b (v1.0) points at
        // 06f9d47abf340b709b412900a7b3ce33557d32b5 (v1.0.0), which points at
        // 3fdd4fca8fc76b254cefefca92381.
        assert_eq!(
            client
                .tag_oid_to_commit_oid(
                    &slug,
                    &GitOid::Sha1("bcb36f3d551340e11b88c376e74e8ae77fc6cf0b".into())
                )
                .await
                .unwrap(),
            Some(GitOid::Sha1(
                "3fdd4fca8fc76b254cefefca92381c41b28d1f0d".into()
            ))
        );

        // Three hops: 1accca34bff60347d96faaf713d328ca1250d37b (v1) points at
        // bcb36f3d551340e11b88c376e74e8ae77fc6cf0b (v1.0), which points at
        // 06f9d47abf340b709b412900a7b3ce33557d32b5 (v1.0.0), which points at
        // 3fdd4fca8fc76b254cefefca92381c41b.
        assert_eq!(
            client
                .tag_oid_to_commit_oid(
                    &slug,
                    &GitOid::Sha1("1accca34bff60347d96faaf713d328ca1250d37b".into())
                )
                .await
                .unwrap(),
            Some(GitOid::Sha1(
                "3fdd4fca8fc76b254cefefca92381c41b28d1f0d".into()
            ))
        );
    }
}
