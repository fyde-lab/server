use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use async_trait::async_trait;
use reqwest::StatusCode;
use serde::Deserialize;
use tokio::sync::Mutex;
use uuid::Uuid;

use super::{
    Result, StoreClient, StoreError, StoreParameter, StoreParameterChoice, StoreParameterType,
    StoreScript,
};

/// How long a listing is reused before asking the store again: every
/// client's `ListPublicScripts`/`ListUserScripts` reads it, while scripts
/// only change when an admin approves one.
const LIST_CACHE_TTL: Duration = Duration::from_secs(30);

/// How long one request to the store may take.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The largest response read: a listing of a few hundred scripts' metadata,
/// or one script's source (at most 1 MiB) or icon (at most 1 MiB).
const MAX_RESPONSE_SIZE: usize = 16 * 1024 * 1024;

/// A [`StoreClient`] over the store's JSON API (`/api/v1/...`).
pub struct HttpStoreClient {
    base_url: reqwest::Url,
    client: reqwest::Client,
    cached_list: Mutex<Option<(Instant, Arc<Vec<StoreScript>>)>>,
}

impl HttpStoreClient {
    /// `base_url` is the store's root, e.g. `https://store.fyde.app`.
    pub fn new(base_url: &str) -> std::result::Result<Self, String> {
        let mut base_url = reqwest::Url::parse(base_url)
            .map_err(|err| format!("invalid store URL {base_url:?}: {err}"))?;
        if !matches!(base_url.scheme(), "http" | "https") {
            return Err(format!(
                "invalid store URL scheme {:?}: expected http or https",
                base_url.scheme()
            ));
        }
        // Joined paths then land under it rather than replacing its last
        // segment.
        if !base_url.path().ends_with('/') {
            base_url.set_path(&format!("{}/", base_url.path()));
        }
        // `ring` is the one rustls provider of the process (see deny.toml):
        // installed here, for `reqwest`, unless something did already.
        #[allow(deprecated, reason = "ring stays the provider: aws-lc-rs is kept out")]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|err| format!("failed to build the store's HTTP client: {err}"))?;
        Ok(Self {
            base_url,
            client,
            cached_list: Mutex::new(None),
        })
    }

    fn url(&self, path: &str) -> Result<reqwest::Url> {
        self.base_url
            .join(path)
            .map_err(|err| StoreError(format!("failed to build the URL of {path}: {err}")))
    }

    /// GETs `path`, returning its body, or `None` for a 404.
    async fn get(&self, path: &str) -> Result<Option<Vec<u8>>> {
        let mut response = self
            .client
            .get(self.url(path)?)
            .send()
            .await
            .map_err(|err| StoreError(format!("GET {path} failed: {}", err.without_url())))?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::NOT_FOUND => return Ok(None),
            status => return Err(StoreError(format!("GET {path} answered {status}"))),
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|err| StoreError(format!("GET {path} failed: {}", err.without_url())))?
        {
            if body.len() + chunk.len() > MAX_RESPONSE_SIZE {
                return Err(StoreError(format!(
                    "GET {path} answered more than {MAX_RESPONSE_SIZE} bytes"
                )));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Some(body))
    }
}

#[derive(Deserialize)]
struct ApiList {
    scripts: Vec<ApiScript>,
}

#[derive(Deserialize)]
struct ApiScript {
    id: Uuid,
    name: String,
    version: u64,
    last_updated: i64,
    #[serde(default)]
    description: String,
    #[serde(default)]
    short_description: String,
    #[serde(default)]
    allowed_domains: Vec<String>,
    #[serde(rename = "type")]
    script_type: String,
    #[serde(default)]
    parameters: HashMap<String, ApiParameter>,
    #[serde(default)]
    icon_id: Option<Uuid>,
    #[serde(default)]
    uses_browser: bool,
    #[serde(default)]
    source: Option<String>,
}

#[derive(Deserialize)]
struct ApiParameter {
    label: String,
    #[serde(default)]
    placeholder: String,
    #[serde(rename = "type")]
    parameter_type: ApiParameterType,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    secret: bool,
    #[serde(default)]
    choices: Vec<ApiChoice>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ApiParameterType {
    String,
    Number,
    Boolean,
}

#[derive(Deserialize)]
struct ApiChoice {
    value: String,
    label: String,
}

impl From<ApiScript> for StoreScript {
    fn from(script: ApiScript) -> Self {
        Self {
            id: script.id,
            name: script.name,
            version: script.version,
            last_updated: UNIX_EPOCH
                + Duration::from_secs(u64::try_from(script.last_updated).unwrap_or(0)),
            description: script.description,
            short_description: script.short_description,
            allowed_domains: script.allowed_domains,
            script_type: script.script_type,
            parameters: script
                .parameters
                .into_iter()
                .map(|(key, parameter)| {
                    (
                        key,
                        StoreParameter {
                            label: parameter.label,
                            placeholder: parameter.placeholder,
                            parameter_type: match parameter.parameter_type {
                                ApiParameterType::String => StoreParameterType::String,
                                ApiParameterType::Number => StoreParameterType::Number,
                                ApiParameterType::Boolean => StoreParameterType::Boolean,
                            },
                            required: parameter.required,
                            secret: parameter.secret,
                            choices: parameter
                                .choices
                                .into_iter()
                                .map(|choice| StoreParameterChoice {
                                    value: choice.value,
                                    label: choice.label,
                                })
                                .collect(),
                        },
                    )
                })
                .collect(),
            icon_id: script.icon_id,
            uses_browser: script.uses_browser,
            source: script.source,
        }
    }
}

fn decode<T: serde::de::DeserializeOwned>(path: &str, body: &[u8]) -> Result<T> {
    serde_json::from_slice(body)
        .map_err(|err| StoreError(format!("GET {path} answered unreadable JSON: {err}")))
}

#[async_trait]
impl StoreClient for HttpStoreClient {
    async fn list_scripts(&self) -> Result<Vec<StoreScript>> {
        // Held across the request, so concurrent listings past the TTL make
        // one request between them.
        let mut cached = self.cached_list.lock().await;
        if let Some((at, scripts)) = cached.as_ref()
            && at.elapsed() < LIST_CACHE_TTL
        {
            return Ok(scripts.as_ref().clone());
        }
        let path = "api/v1/scripts";
        let body = self
            .get(path)
            .await?
            .ok_or_else(|| StoreError(format!("GET {path} answered 404")))?;
        let list: ApiList = decode(path, &body)?;
        let scripts: Arc<Vec<StoreScript>> =
            Arc::new(list.scripts.into_iter().map(StoreScript::from).collect());
        *cached = Some((Instant::now(), scripts.clone()));
        Ok(scripts.as_ref().clone())
    }

    async fn fetch_script(&self, id: Uuid) -> Result<Option<StoreScript>> {
        let path = format!("api/v1/scripts/{id}");
        match self.get(&path).await? {
            Some(body) => Ok(Some(decode::<ApiScript>(&path, &body)?.into())),
            None => Ok(None),
        }
    }

    async fn fetch_icon(&self, id: Uuid) -> Result<Option<Vec<u8>>> {
        self.get(&format!("api/v1/icons/{id}")).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::extract::Path;
    use axum::http::StatusCode as AxumStatus;
    use axum::routing::get;

    use super::*;

    const SCRIPT_ID: &str = "00000000-0000-7000-8000-0000000000b1";

    fn script_json(with_source: bool) -> String {
        let source = if with_source {
            r#", "source": "return 1""#
        } else {
            ""
        };
        format!(
            r#"{{"id": "{SCRIPT_ID}", "name": "Alan", "version": 4, "last_updated": 1765000000,
                "description": "d", "short_description": "s", "allowed_domains": ["alan.com"],
                "type": "scraper", "uses_browser": true,
                "icon_id": "00000000-0000-7000-8000-0000000000a1",
                "parameters": {{"otp": {{"label": "Code", "placeholder": "", "type": "string",
                  "required": true, "secret": false,
                  "choices": [{{"value": "sms", "label": "SMS"}}]}}}}{source}}}"#
        )
    }

    /// A fake store on a local port, counting the listings it serves.
    async fn fake_store() -> (String, Arc<AtomicUsize>) {
        let listings = Arc::new(AtomicUsize::new(0));
        let counter = listings.clone();
        let app = Router::new()
            .route(
                "/prefix/api/v1/scripts",
                get(move || {
                    counter.fetch_add(1, Ordering::SeqCst);
                    async { format!(r#"{{"scripts": [{}]}}"#, script_json(false)) }
                }),
            )
            .route(
                "/prefix/api/v1/scripts/{id}",
                get(|Path(id): Path<String>| async move {
                    if id == SCRIPT_ID {
                        Ok(script_json(true))
                    } else {
                        Err(AxumStatus::NOT_FOUND)
                    }
                }),
            )
            .route(
                "/prefix/api/v1/icons/{id}",
                get(|| async { (AxumStatus::INTERNAL_SERVER_ERROR, "boom") }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{addr}/prefix"), listings)
    }

    #[tokio::test]
    async fn lists_scripts_and_caches_the_listing() {
        let (url, listings) = fake_store().await;
        let client = HttpStoreClient::new(&url).unwrap();

        let scripts = client.list_scripts().await.unwrap();
        client.list_scripts().await.unwrap();

        assert_eq!(listings.load(Ordering::SeqCst), 1);
        assert_eq!(scripts.len(), 1);
        let script = &scripts[0];
        assert_eq!(script.id.to_string(), SCRIPT_ID);
        assert_eq!(script.version, 4);
        assert_eq!(
            script.last_updated,
            UNIX_EPOCH + Duration::from_secs(1_765_000_000)
        );
        assert_eq!(script.script_type, "scraper");
        assert_eq!(script.source, None);
        let otp = &script.parameters["otp"];
        assert_eq!(otp.parameter_type, StoreParameterType::String);
        assert!(otp.required);
        assert_eq!(otp.choices[0].value, "sms");
    }

    #[tokio::test]
    async fn fetches_a_script_with_its_source_or_none() {
        let (url, _) = fake_store().await;
        let client = HttpStoreClient::new(&url).unwrap();

        let script = client
            .fetch_script(SCRIPT_ID.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(script.source.as_deref(), Some("return 1"));
        assert_eq!(client.fetch_script(Uuid::now_v7()).await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_store_failure_is_an_error() {
        let (url, _) = fake_store().await;
        let client = HttpStoreClient::new(&url).unwrap();

        assert!(client.fetch_icon(Uuid::now_v7()).await.is_err());
    }

    #[test]
    fn refuses_a_bad_url() {
        assert!(HttpStoreClient::new("ftp://store").is_err());
        assert!(HttpStoreClient::new("not a url").is_err());
    }
}
