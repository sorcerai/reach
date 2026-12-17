//! Host-side FPSS v1 transport. Only tool calls carry an ephemeral workload handle.
//! Verification of signatures, authority, target enrollment and witness ACKs belongs
//! to the broker. Never retry an ambiguous write.
use reqwest::{Client, Method, StatusCode, Url, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{env, fmt, fs, time::Duration};
use uuid::Uuid;

pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BrokerError {
    #[error("invalid FPSS broker configuration")]
    Configuration,
    #[error("invalid FPSS request")]
    InvalidRequest,
    #[error("FPSS broker transport failure")]
    Transport,
    #[error("FPSS broker redirect refused")]
    RedirectRefused,
    #[error("FPSS broker HTTP status {0}")]
    Http(u16),
    #[error("FPSS broker response too large")]
    ResponseTooLarge,
    #[error("invalid FPSS broker response")]
    InvalidResponse,
}

type Result<T> = std::result::Result<T, BrokerError>;

pub struct SessionHandle(header::HeaderValue);

impl SessionHandle {
    pub fn new(handle: &str) -> Result<Self> {
        if handle.is_empty() || !handle.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(BrokerError::InvalidRequest);
        }
        let mut value = header::HeaderValue::from_str(&format!("Bearer {handle}"))
            .map_err(|_| BrokerError::InvalidRequest)?;
        value.set_sensitive(true);
        Ok(Self(value))
    }
}

impl fmt::Debug for SessionHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionHandle([REDACTED])")
    }
}

#[derive(Serialize)]
pub struct RunRegistration<'a, E, W> {
    pub run_envelope: &'a E,
    pub expected_work_manifest: &'a W,
    pub containment_evidence_ref: &'a str,
    pub transport_binding: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationReason {
    Reset,
    Destroy,
    Replacement,
    StartupFailed,
    Cancelled,
    Expired,
    AuthorityWithdrawn,
}

#[derive(Serialize)]
pub struct Revocation<'a> {
    pub reason: RevocationReason,
    pub instance_id: &'a str,
    pub requested_at: &'a str,
}

// Closed pilot schemas. New registered operations need their own argument schema;
// never forward an arbitrary map of guest-provided fields to a provider.
#[derive(Serialize, Deserialize)]
pub enum Operation {
    #[serde(rename = "synthetic.read")]
    Read,
    #[serde(rename = "synthetic.update")]
    Update,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Arguments {
    pub record_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCall {
    pub operation: Operation,
    pub target: String,
    pub arguments: Arguments,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_rev: Option<String>,
}

fn identifier(s: &str) -> bool {
    (1..=256).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

impl ToolCall {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let call: Self = serde_json::from_slice(bytes).map_err(|_| BrokerError::InvalidRequest)?;
        call.validate()?;
        Ok(call)
    }

    pub fn validate(&self) -> Result<()> {
        if identifier(&self.target)
            && identifier(&self.arguments.record_id)
            && self.approval_id.as_deref().is_none_or(identifier)
            && self.base_rev.as_deref().is_none_or(identifier)
            && match (&self.operation, self.arguments.value.as_deref()) {
                (Operation::Read, None) => true,
                (Operation::Update, Some(value)) => identifier(value),
                _ => false,
            }
        {
            return Ok(());
        }
        Err(BrokerError::InvalidRequest)
    }
}

fn contains_handle(value: &Value, handle: &str) -> bool {
    match value {
        Value::String(text) => text.contains(handle),
        Value::Array(items) => items.iter().any(|item| contains_handle(item, handle)),
        Value::Object(map) => map
            .iter()
            .any(|(key, v)| key.contains(handle) || contains_handle(v, handle)),
        _ => false,
    }
}

/// Only these response fields may leave the host transport.
#[derive(Deserialize, Serialize)]
struct ToolReply {
    request_id: String,
    run_id: String,
    decision: String,
    result: serde_json::Map<String, Value>,
    receipt_hash: String,
    witnessed: bool,
}

fn tool_reply(
    body: Value,
    handle: &SessionHandle,
    request_id: &str,
    run_id: &str,
) -> Result<Value> {
    let token = handle
        .0
        .to_str()
        .map_err(|_| BrokerError::InvalidRequest)?
        .strip_prefix("Bearer ")
        .ok_or(BrokerError::InvalidRequest)?;
    if contains_handle(&body, token) {
        return Err(BrokerError::InvalidResponse);
    }
    let reply: ToolReply =
        serde_json::from_value(body).map_err(|_| BrokerError::InvalidResponse)?;
    let valid_digest = reply
        .receipt_hash
        .strip_prefix("sha256:")
        .is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        });
    if reply.request_id != request_id
        || reply.run_id != run_id
        || reply.decision != "allowed"
        || !reply.witnessed
        || !valid_digest
    {
        return Err(BrokerError::InvalidResponse);
    }
    Ok(json!(reply))
}

fn secret_field(key: &str) -> bool {
    let key: String = key.chars().filter(char::is_ascii_alphanumeric).collect();
    let key = key.to_ascii_lowercase();
    // These are public correlation and authority fields in signed FPSS data.
    if matches!(
        key.as_str(),
        "authorityepoch" | "manifestauthority" | "authorizationid"
    ) {
        return false;
    }
    [
        "token",
        "secret",
        "passw",
        "cookie",
        "apikey",
        "privatekey",
        "accesskey",
        "auth",
        "bearer",
        "jwt",
        "credential",
        "session",
        "totp",
    ]
    .iter()
    .any(|part| key.contains(part))
}

fn minimize(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.retain(|key, _| !secret_field(key));
            map.values_mut().for_each(minimize);
        }
        Value::Array(items) => items.iter_mut().for_each(minimize),
        _ => {}
    }
}

pub fn sanitize_response(bytes: &[u8]) -> Result<Value> {
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(BrokerError::ResponseTooLarge);
    }
    let mut body = serde_json::from_slice(bytes).map_err(|_| BrokerError::InvalidResponse)?;
    minimize(&mut body);
    Ok(body)
}

// A request ID identifies an attempt. The UUIDv8 key identifies the logical
// operation across retries, including client restarts and refreshed timestamps.
fn idempotency_key(run_id: &str, path: &str, body: Option<&Value>) -> Uuid {
    let scope = match body {
        Some(call) if path == "/v1/tool-calls" => call,
        Some(revocation) if path.ends_with("/revoke") => &revocation["reason"],
        _ => &Value::Null,
    };
    let bytes = crate::evidence::canonical_json_bytes(&json!(["fpss-v1", run_id, path, scope]));
    let digest = Sha256::digest(bytes);
    let mut key = [0; 16];
    key.copy_from_slice(&digest[..16]);
    uuid::Builder::from_custom_bytes(key).into_uuid()
}

/// Production clients require an enrolled HTTPS origin.
#[cfg_attr(
    not(feature = "test-loopback"),
    doc = r#"
```compile_fail
use reach_secrets::broker::Tier1BrokerClient;
let _ = Tier1BrokerClient::for_loopback_test("127.0.0.1:1234".parse().unwrap(), "run-1");
```
"#
)]
pub struct Tier1BrokerClient {
    client: Client,
    origin: Url,
    run_id: String,
}

impl fmt::Debug for Tier1BrokerClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tier1BrokerClient").finish_non_exhaustive()
    }
}

impl Tier1BrokerClient {
    /// Load only host-owned settings. The session handle is never read from env.
    pub fn from_env(run_id: &str) -> Result<Self> {
        let read = |name| {
            fs::read(env::var_os(name).ok_or(BrokerError::Configuration)?)
                .map_err(|_| BrokerError::Configuration)
        };
        let url = env::var("REACH_FPSS_BROKER_URL").map_err(|_| BrokerError::Configuration)?;
        let origin = Url::parse(&url).map_err(|_| BrokerError::Configuration)?;
        if origin.scheme() != "https"
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
            || !origin.username().is_empty()
            || origin.password().is_some()
        {
            return Err(BrokerError::Configuration);
        }
        let ca = reqwest::Certificate::from_pem(&read("REACH_FPSS_CA_FILE")?)
            .map_err(|_| BrokerError::Configuration)?;
        let mut pem = read("REACH_FPSS_CERT_FILE")?;
        pem.push(b'\n');
        pem.extend(read("REACH_FPSS_KEY_FILE")?);
        let identity = reqwest::Identity::from_pem(&pem).map_err(|_| BrokerError::Configuration)?;
        let builder = Client::builder()
            .https_only(true)
            .tls_built_in_root_certs(false)
            .add_root_certificate(ca)
            .identity(identity);
        Self::build(builder, origin, run_id)
    }

    /// Test transport for synthetic loopback fixtures only. Never selected by from_env.
    #[cfg(any(test, feature = "test-loopback"))]
    pub fn for_loopback_test(addr: std::net::SocketAddr, run_id: &str) -> Result<Self> {
        if !addr.ip().is_loopback() {
            return Err(BrokerError::Configuration);
        }
        let origin =
            Url::parse(&format!("http://{addr}")).map_err(|_| BrokerError::Configuration)?;
        Self::build(Client::builder(), origin, run_id)
    }

    fn build(builder: reqwest::ClientBuilder, origin: Url, run_id: &str) -> Result<Self> {
        if !identifier(run_id) {
            return Err(BrokerError::InvalidRequest);
        }
        let client = builder
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| BrokerError::Configuration)?;
        Ok(Self {
            client,
            origin,
            run_id: run_id.into(),
        })
    }

    pub async fn register<E: Serialize, W: Serialize>(
        &self,
        registration: &RunRegistration<'_, E, W>,
    ) -> Result<Value> {
        let body = serde_json::to_value(registration).map_err(|_| BrokerError::InvalidRequest)?;
        if body["run_envelope"]["claims"]["run_id"] != self.run_id
            || !body["run_envelope"]["sig"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
            || body["expected_work_manifest"].is_null()
            || registration.containment_evidence_ref.is_empty()
            || registration.transport_binding.is_empty()
        {
            return Err(BrokerError::InvalidRequest);
        }
        self.send(
            Method::POST,
            "/v1/runs",
            StatusCode::CREATED,
            Some(body),
            None,
        )
        .await
    }

    pub async fn activate(&self) -> Result<Value> {
        self.send(
            Method::POST,
            &format!("/v1/runs/{}/activate", self.run_id),
            StatusCode::NO_CONTENT,
            Some(json!({})),
            None,
        )
        .await
    }

    pub async fn revoke(&self, revocation: &Revocation<'_>) -> Result<Value> {
        self.send(
            Method::POST,
            &format!("/v1/runs/{}/revoke", self.run_id),
            StatusCode::NO_CONTENT,
            Some(json!(revocation)),
            None,
        )
        .await
    }

    pub async fn status(&self) -> Result<Value> {
        self.send(
            Method::GET,
            &format!("/v1/runs/{}/status", self.run_id),
            StatusCode::OK,
            None,
            None,
        )
        .await
    }

    pub async fn tool_call(&self, handle: &SessionHandle, call: &ToolCall) -> Result<Value> {
        call.validate()?;
        self.send(
            Method::POST,
            "/v1/tool-calls",
            StatusCode::OK,
            Some(json!(call)),
            Some(handle),
        )
        .await
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        expected: StatusCode,
        body: Option<Value>,
        handle: Option<&SessionHandle>,
    ) -> Result<Value> {
        let mut url = self.origin.clone();
        url.set_path(path);
        let request_id = Uuid::new_v4().to_string();
        let key = idempotency_key(&self.run_id, path, body.as_ref());
        let mut request = self
            .client
            .request(method, url)
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/json")
            .header("X-FPSS-Version", "1")
            .header("X-Request-ID", &request_id)
            .header("Idempotency-Key", key.to_string())
            .header("X-Reach-Run-ID", &self.run_id);
        if let Some(handle) = handle {
            request = request.header(header::AUTHORIZATION, handle.0.clone());
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let mut response = request.send().await.map_err(|_| BrokerError::Transport)?;
        let status = response.status();
        if status.is_redirection() {
            return Err(BrokerError::RedirectRefused);
        }
        if !status.is_success() {
            return Err(BrokerError::Http(status.as_u16()));
        }
        if status != expected {
            return Err(BrokerError::InvalidResponse);
        }
        if response
            .content_length()
            .is_some_and(|len| len > MAX_RESPONSE_BYTES as u64)
        {
            return Err(BrokerError::ResponseTooLarge);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| BrokerError::Transport)? {
            if chunk.len() > MAX_RESPONSE_BYTES - bytes.len() {
                return Err(BrokerError::ResponseTooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }
        if status == StatusCode::NO_CONTENT {
            return Ok(Value::Null);
        }
        let body = sanitize_response(&bytes)?;
        if let Some(handle) = handle {
            return tool_reply(body, handle, &request_id, &self.run_id);
        }
        if !body.is_object() || body.get("run_id").is_some_and(|id| id != &self.run_id) {
            return Err(BrokerError::InvalidResponse);
        }
        Ok(body)
    }
}

#[cfg(test)]
mod tests;
