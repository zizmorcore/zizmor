//! Shared HTTP policy and middleware.

use std::sync::Arc;

use bytes::Bytes;
use http::Extensions;
use moka::future::Cache as MokaCache;
use reqwest::{
    IntoUrl, Method, Request, Response, ResponseBuilderExt as _, StatusCode, Url,
    header::{HeaderMap, HeaderValue, InvalidHeaderValue},
    retry,
};
use reqwest_middleware::{
    ClientWithMiddleware, Middleware, Next, RequestBuilder, RequestInitialiser,
};

use crate::utils::ZIZMOR_AGENT;

pub(crate) enum Credential {
    Basic { username: String, password: String },
    Bearer(String),
}

impl RequestInitialiser for Credential {
    fn init(&self, request: RequestBuilder) -> RequestBuilder {
        match self {
            Self::Basic { username, password } => request.basic_auth(username, Some(password)),
            Self::Bearer(token) => request.bearer_auth(token),
        }
    }
}

#[derive(Clone)]
pub(crate) struct BaseClient(ClientWithMiddleware);

impl BaseClient {
    pub(crate) fn builder(base_url: &str) -> BaseClientBuilder {
        // reqwest matches retry scopes against the hostname without the port.
        let retry_host = Url::parse(base_url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .unwrap_or_else(|| base_url.to_owned());

        BaseClientBuilder {
            retry_host,
            default_headers: HeaderMap::new(),
            authentication: None,
            middleware: Vec::new(),
        }
    }

    pub(crate) fn get(&self, url: impl IntoUrl) -> RequestBuilder {
        self.0.get(url)
    }

    pub(crate) fn post(&self, url: impl IntoUrl) -> RequestBuilder {
        self.0.post(url)
    }
}

pub(crate) struct BaseClientBuilder {
    retry_host: String,
    default_headers: HeaderMap,
    authentication: Option<Credential>,
    middleware: Vec<Arc<dyn Middleware>>,
}

impl BaseClientBuilder {
    pub(crate) fn default_headers(mut self, headers: HeaderMap) -> Self {
        self.default_headers = headers;
        self
    }

    /// Configure credentials for a client dedicated to one origin.
    pub(crate) fn authentication(
        mut self,
        authentication: Credential,
    ) -> Result<Self, InvalidHeaderValue> {
        if let Credential::Bearer(token) = &authentication {
            // Validate the token during configuration.
            HeaderValue::from_str(token)?;
        }
        self.authentication = Some(authentication);
        Ok(self)
    }

    pub(crate) fn with_middleware(mut self, middleware: impl Middleware) -> Self {
        self.middleware.push(Arc::new(middleware));
        self
    }

    /// Construct a new [`BaseClient`].
    pub(crate) fn build(self) -> Result<BaseClient, reqwest::Error> {
        let retry_policy = retry::for_host(self.retry_host)
            .max_retries_per_request(3)
            // The cap applies to each request independently.
            .no_budget()
            .classify_fn(|attempt| match (attempt.method(), attempt.status()) {
                // Only GET and HEAD are eligible for automatic replay.
                (&Method::GET | &Method::HEAD, Some(status))
                    if status.is_server_error()
                        || status == StatusCode::REQUEST_TIMEOUT
                        || status == StatusCode::TOO_MANY_REQUESTS =>
                {
                    attempt.retryable()
                }
                // In the context of the retry classifier, "success" means "don't retry".
                _ => attempt.success(),
            });

        let client = reqwest::Client::builder()
            .user_agent(ZIZMOR_AGENT)
            .default_headers(self.default_headers)
            .retry(retry_policy)
            .build()?;

        let mut builder = reqwest_middleware::ClientBuilder::new(client);

        if let Some(authentication) = self.authentication {
            builder = builder.with_init(authentication);
        }

        for middleware in self.middleware {
            builder = builder.with_arc(middleware);
        }

        Ok(BaseClient(builder.build()))
    }
}

/// A request extension that tells [`CacheMiddleware`] to skip cache lookups
/// and return the response without buffering or caching it.
#[derive(Clone, Copy)]
pub(crate) struct NoStore;

/// An in-memory response cache for a single client and credential.
///
/// We reuse responses by method and URL until eviction, ignoring HTTP cache
/// directives and freshness.
pub(crate) struct CacheMiddleware {
    responses: MokaCache<(Method, Url), http::Response<Bytes>>,
}

impl CacheMiddleware {
    pub(crate) fn new(capacity: u64) -> Self {
        Self {
            responses: MokaCache::new(capacity),
        }
    }
}

#[async_trait::async_trait]
impl Middleware for CacheMiddleware {
    async fn handle(
        &self,
        request: Request,
        extensions: &mut Extensions,
        next: Next<'_>,
    ) -> reqwest_middleware::Result<Response> {
        tracing::debug!("Request URL: {}", request.url());

        let method = request.method().clone();
        let url = request.url().clone();
        if !matches!(method, Method::GET | Method::HEAD) || extensions.get::<NoStore>().is_some() {
            let response = next.run(request, extensions).await?;
            // A successful unsafe request can change the resource at this URL.
            if !method.is_safe()
                && (response.status().is_success() || response.status().is_redirection())
            {
                self.responses.invalidate(&(Method::GET, url.clone())).await;
                self.responses.invalidate(&(Method::HEAD, url)).await;
            }
            return Ok(response);
        }

        let key = (method, url);
        if let Some(cached) = self.responses.get(&key).await {
            tracing::debug!("cache was Hit");
            return Ok(cached.into());
        }

        tracing::debug!("cache was Miss");
        let mut response = next.run(request, extensions).await?;
        // Cache negative lookups (404) to avoid repeated requests for missing
        // files, but let subsequent requests retry after rate limits (429).
        if !matches!(
            response.status().as_u16(),
            200 | 203 | 204 | 206 | 300 | 301 | 404 | 405 | 410 | 414 | 501
        ) {
            return Ok(response);
        }

        // Preserve the final URL after redirects and share the body across hits.
        let headers = std::mem::take(response.headers_mut());
        let mut cached = http::Response::builder()
            .url(response.url().clone())
            .status(response.status())
            .version(response.version())
            .body(response.bytes().await?)
            .map_err(reqwest_middleware::Error::middleware)?;
        *cached.headers_mut() = headers;
        self.responses.insert(key, cached.clone()).await;
        Ok(cached.into())
    }
}
