//! Shared HTTP policy and middleware.

use std::sync::Arc;

use http::Extensions;
use http_cache_reqwest::{
    Cache, CacheMode, CacheOptions, HttpCache, HttpCacheOptions, MokaCache, MokaManager,
};
use reqwest::{
    IntoUrl, Method, Request, Response, StatusCode, Url,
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
    pub(crate) fn builder(host: impl Into<String>) -> BaseClientBuilder {
        let host = host.into();
        // reqwest matches retry scopes against the hostname without the port.
        let retry_host = Url::parse(&format!("https://{host}"))
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .unwrap_or(host);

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
        let client = reqwest::Client::builder()
            .user_agent(ZIZMOR_AGENT)
            .default_headers(self.default_headers)
            .retry(retry_policy(self.retry_host))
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

fn retry_policy(host: String) -> retry::Builder {
    retry::for_host(host)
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
        })
}

pub(crate) struct CacheMiddleware(Cache<MokaManager>);

impl CacheMiddleware {
    pub(crate) fn new(mode: CacheMode, capacity: u64, options: CacheOptions) -> Self {
        Self(Cache(HttpCache {
            mode,
            manager: MokaManager::new(MokaCache::new(capacity)),
            options: HttpCacheOptions {
                cache_options: Some(options),
                ..Default::default()
            },
        }))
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
        let response = self.0.handle(request, extensions, next).await?;
        if let Some(status) = response.headers().get("x-cache") {
            let result = if status == "HIT" { "Hit" } else { "Miss" };
            tracing::debug!("cache was {result}");
        }
        Ok(response)
    }
}
