//! GitHub API client and related types.

use std::{collections::HashMap, fmt::Display, io, ops::RangeBounds as _, str::FromStr, sync::Arc};

use async_compression::tokio::bufread::GzipDecoder;
use camino::Utf8Path;
use futures::{StreamExt as _, TryStreamExt as _, stream};
use http_cache_reqwest::{CacheMode, CacheOptions};
use itertools::Itertools as _;
use reqwest::{
    StatusCode, Url,
    header::{ACCEPT, HeaderMap, InvalidHeaderValue, LINK},
};
use serde::{Deserialize, de::DeserializeOwned};
use tar_codec::{Archive as _, Member, MemberPayload as _, TarArchive};
use thiserror::Error;
use tokio::sync::OnceCell;
use tokio_util::io::StreamReader;
use tracing::instrument;

use crate::{
    CollectionOptions,
    git::types::{Oid, OidRef},
    http::{Authentication, BaseClient, CacheMiddleware},
    models::{
        repo_ref::Slug,
        version::{Version, VersionNumber, VersionRange},
    },
    registry::input::{
        CollectionContext, CollectionError, InputGroup, InputKey, InputKind, InputSlug,
    },
    utils::once::static_regex,
};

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

    pub(crate) fn as_str(&self) -> &str {
        &self.0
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
}

#[derive(Clone)]
pub(crate) struct Client {
    api_base: String,
    host: GitHubHost,
    /// An unauthenticated client for GitHub's web endpoints.
    web_client: BaseClient,
    api_client: BaseClient,
    gha_advisories: Arc<OnceCell<HashMap<String, Vec<Arc<Advisory>>>>>,
}

impl Client {
    pub(crate) fn new(host: &GitHubHost, token: &GitHubToken) -> Result<Self, ClientError> {
        let mut api_client_headers = HeaderMap::new();
        api_client_headers.insert("X-GitHub-Api-Version", "2022-11-28".parse()?);
        api_client_headers.insert(ACCEPT, "application/vnd.github+json".parse()?);

        let api_client = BaseClient::builder(host.to_api_host())
            .default_headers(api_client_headers)
            .authentication(Authentication::Bearer(token.as_str().to_owned()))?
            .with_middleware(CacheMiddleware::new(
                CacheMode::ForceCache,
                1000,
                CacheOptions {
                    // Authenticated GitHub API responses use Cache-Control: private.
                    shared: false,
                    ..Default::default()
                },
            ))
            .build()?;

        Ok(Self {
            api_base: host.to_api_url(),
            host: host.clone(),
            web_client: BaseClient::builder(host.to_string()).build()?,
            api_client,
            gha_advisories: Arc::default(),
        })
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

    /// Map a tag OID to its underlying commit OID.
    ///
    /// This API "unpeels" annotated tags (of which there may be more than one)
    /// until the final tag referent is a commit object rather than a tag object.
    #[instrument(skip(self))]
    pub(crate) async fn tag_oid_to_commit_oid(
        &self,
        slug: &Slug<'_>,
        maybe_tag_oid: OidRef<'_>,
    ) -> Result<Option<Oid>, ClientError> {
        #[derive(Deserialize)]
        struct TagLookup {
            /// The object the tag refers to.
            object: TagReferent,
            /// The tag's name.
            tag: String,
        }

        #[derive(Deserialize)]
        struct TagReferent {
            sha: Oid,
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

        let mut next_tag_oid = None;
        loop {
            let tag_oid = next_tag_oid.as_ref().map_or(maybe_tag_oid, Oid::as_ref);
            let url = format!(
                "{api_base}/repos/{slug}/git/tags/{tag_oid}",
                api_base = self.api_base,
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
                                "{tag_oid} points to {next} ({next_tag})",
                                next = lookup.object.sha.as_ref(),
                                next_tag = lookup.tag
                            );
                            next_tag_oid = Some(lookup.object.sha);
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
        self.web_client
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
    use reqwest::header::AUTHORIZATION;

    use crate::{
        git::types::OidRef,
        github::{Client, GitHubHost, GitHubToken},
        models::repo_ref::Slug,
    };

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

        let token = GitHubToken::new("hackme").unwrap();

        // Ensure our Debug impl redacts.
        insta::assert_compact_debug_snapshot!(
            &token,
            @r#"GitHubToken("***")"#
        );

        let client = Client::new(&GitHubHost::default(), &token).unwrap();
        let request = client.api_client.get(&client.api_base).build().unwrap();

        // Ensure the header value also redacts.
        insta::assert_compact_debug_snapshot!(
            &request.headers()[AUTHORIZATION],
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
    async fn test_tag_oid_to_commit_oid_sha1() {
        let client = Client::new(
            &GitHubHost::default(),
            &GitHubToken::new(&std::env::var("GH_TOKEN").unwrap()).unwrap(),
        )
        .unwrap();

        let slug = Slug::parse("woodruffw-experiments/zizmor-recursive-tags").unwrap();

        let commit = OidRef::parse("3fdd4fca8fc76b254cefefca92381c41b28d1f0d").unwrap();
        for (input, expected) in [
            // No hop: the commit itself is not a tag.
            (commit.as_str(), None),
            // One hop: v1.0.0 points directly at the commit.
            ("06f9d47abf340b709b412900a7b3ce33557d32b5", Some(commit)),
            // Two hops: v1.0 points at v1.0.0.
            ("bcb36f3d551340e11b88c376e74e8ae77fc6cf0b", Some(commit)),
            // Three hops: v1 points at v1.0.
            ("1accca34bff60347d96faaf713d328ca1250d37b", Some(commit)),
        ] {
            let oid = OidRef::parse(input).unwrap();
            let result = client.tag_oid_to_commit_oid(&slug, oid).await.unwrap();
            assert_eq!(result.as_ref().map(|oid| oid.as_ref()), expected);
        }
    }

    #[cfg_attr(not(feature = "gh-token-tests"), ignore)]
    #[tokio::test]
    async fn test_tag_oid_to_commit_oid_sha256() {
        let client = Client::new(
            &GitHubHost::default(),
            &GitHubToken::new(&std::env::var("GH_TOKEN").unwrap()).unwrap(),
        )
        .unwrap();

        let slug = Slug::parse("woodruffw-experiments/zizmor-recursive-tags-sha256").unwrap();

        let commit =
            OidRef::parse("42da48a51cdd9cbbc54653009000b53d12fbf0ec79402868aab1f051c2cbe23a")
                .unwrap();
        for (input, expected) in [
            // No hop: the commit itself is not a tag.
            (commit.as_str(), None),
            // One hop: v1.0.0 points directly at the commit.
            (
                "72f9d21f92de1525bea432dacb8070f30163f410f4a2340cbe920ab6513d99fb",
                Some(commit),
            ),
            // Two hops: v1.0 points at v1.0.0.
            (
                "8fe9f0a346c3d1f26e91b40d2612772eae7ea7a909504eba281334e07d526b70",
                Some(commit),
            ),
            // Three hops: v1 points at v1.0.
            (
                "0cab9ac3f70fa431b3490313002558520a9f1ae12dfb30ba6a59cb226f50c27b",
                Some(commit),
            ),
        ] {
            let oid = OidRef::parse(input).unwrap();
            let result = client.tag_oid_to_commit_oid(&slug, oid).await.unwrap();
            assert_eq!(result.as_ref().map(|oid| oid.as_ref()), expected);
        }
    }
}
