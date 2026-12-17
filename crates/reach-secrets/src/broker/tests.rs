use super::*;
use axum::{
    Json, Router,
    body::Bytes,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::Redirect,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use uuid::Uuid;

fn update() -> Value {
    json!({
        "operation":"synthetic.update", "target":"stage0-fixture",
        "arguments":{"record_id":"fixture-001","value":"approved-synthetic-value"},
        "approval_id":"approval-uuid", "base_rev":"revision-17"
    })
}

#[test]
fn closed_tool_schemas() {
    let parse = |v: &Value| ToolCall::parse(&serde_json::to_vec(v).unwrap());
    assert!(parse(&update()).is_ok());
    let read = json!({"operation":"synthetic.read", "target":"stage0-fixture",
        "arguments":{"record_id":"fixture-001"}});
    assert!(parse(&read).is_ok());
    for field in [
        "upstream_url",
        "url",
        "Authorization",
        "headers",
        "credential_id",
        "injection_strategy",
        "injectionStrategy",
        "cookie",
        "api_key",
    ] {
        for nested in [false, true] {
            let mut input = update();
            let obj = if nested {
                &mut input["arguments"]
            } else {
                &mut input
            };
            obj[field] = json!("fixture-marker");
            assert!(matches!(parse(&input), Err(BrokerError::InvalidRequest)));
        }
    }
    for pointer in [
        "/target",
        "/operation",
        "/arguments/value",
        "/arguments/record_id",
        "/approval_id",
        "/base_rev",
    ] {
        for invalid in [
            "https://fixture.invalid",
            "Authorization: Bearer fixture",
            "../other",
        ] {
            let mut input = update();
            *input.pointer_mut(pointer).unwrap() = json!(invalid);
            assert!(matches!(parse(&input), Err(BrokerError::InvalidRequest)));
        }
    }
}

#[test]
fn secret_fields_removed_recursively_and_raw_size_capped() {
    let mut fields = json!({"status": "ok"});
    for key in [
        "authorization",
        "access_token",
        "refresh_token",
        "id_token",
        "password",
        "secret",
        "totp_secret",
        "cookie",
        "set-cookie",
        "api_key",
        "private_key",
        "Set-Cookie",
        "ACCESS-TOKEN",
        "sessionHandle",
        "apiKey",
        "api_token",
        "secret_key",
        "bearer",
        "jwt",
        "session_id",
        "passwd",
        "credential",
        "x-Access-Key-Id",
        "proxy_AUTH_header",
        "somePrivateKeyBytes",
        "myCookieJar",
        "TotpSeed",
        "Auth",
        "oauth_code",
        "nestedJWTdata",
    ] {
        fields[key] = json!({"nested":"marker"});
    }
    let bytes = serde_json::to_vec(&json!({"result":[fields]})).unwrap();
    assert_eq!(
        sanitize_response(&bytes).unwrap(),
        json!({"result":[{"status":"ok"}]})
    );
    let mut bytes = b"{}".to_vec();
    bytes.resize(MAX_RESPONSE_BYTES, b' ');
    assert!(sanitize_response(&bytes).is_ok());
    bytes.push(b' ');
    assert_eq!(
        sanitize_response(&bytes),
        Err(BrokerError::ResponseTooLarge)
    );
}

async fn mock(router: Router) -> Tier1BrokerClient {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    Tier1BrokerClient::for_loopback_test(addr, "run-1").unwrap()
}

#[tokio::test]
async fn refuses_redirects_including_302() {
    for status in [
        StatusCode::FOUND,
        StatusCode::NOT_MODIFIED,
        StatusCode::TEMPORARY_REDIRECT,
    ] {
        let client = mock(
            Router::new()
                .fallback(move || async move { (status, Redirect::temporary("/redirected")) }),
        )
        .await;
        assert_eq!(client.status().await, Err(BrokerError::RedirectRefused));
    }
}

#[tokio::test]
async fn handle_and_errors_are_redacted() {
    let marker = Uuid::new_v4().to_string();
    let handle = SessionHandle::new(&marker).unwrap();
    assert_eq!(format!("{handle:?}"), "SessionHandle([REDACTED])");
    let echo = marker.clone();
    let client =
        mock(Router::new().fallback(move || async move { (StatusCode::FORBIDDEN, echo) })).await;
    let call = ToolCall::parse(&serde_json::to_vec(&update()).unwrap()).unwrap();
    let error = client.tool_call(&handle, &call).await.unwrap_err();
    assert_eq!(error, BrokerError::Http(403));
    assert!(!format!("{client:?} {error} {error:?}").contains(&marker));
}

#[tokio::test]
async fn response_limit_applies_to_chunked_bodies() {
    let client = mock(Router::new().fallback(|| async {
        axum::body::Body::from_stream(tokio_stream::iter([
            Ok::<_, std::io::Error>(vec![b' '; MAX_RESPONSE_BYTES]),
            Ok(vec![b' ']),
        ]))
    }))
    .await;
    assert_eq!(client.status().await, Err(BrokerError::ResponseTooLarge));
}

#[tokio::test]
async fn all_endpoints_use_bound_headers_and_only_tools_receive_handle() {
    let marker = Uuid::new_v4().to_string();
    let handle = SessionHandle::new(&marker).unwrap();
    let handler = move |method: Method, uri: Uri, headers: HeaderMap, bytes: Bytes| async move {
        assert_eq!(headers["x-fpss-version"], "1");
        assert_eq!(headers["x-reach-run-id"], "run-1");
        for header in ["accept", "content-type"] {
            assert_eq!(headers[header], "application/json");
        }
        for key in ["x-request-id", "idempotency-key"] {
            assert!(Uuid::parse_str(headers[key].to_str().unwrap()).is_ok());
        }
        let request_id = headers["x-request-id"].to_str().unwrap();
        let body: Value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        if uri.path() == "/v1/tool-calls" {
            assert_eq!(method, Method::POST);
            assert!(headers["authorization"] == format!("Bearer {marker}"));
            assert_eq!(body, update());
            return (
                StatusCode::OK,
                Json(json!({
                    "request_id":request_id, "run_id":"run-1", "decision":"allowed", "witnessed":true,
                    "receipt_hash":format!("sha256:{}", "a".repeat(64)),
                    "result":{"status":"updated", "password":"marker"}, "diagnostics":"marker"
                })),
            );
        }
        assert!(!headers.contains_key("authorization"));
        let status = match (method, uri.path()) {
            (Method::POST, "/v1/runs") => {
                assert_eq!(body["containment_evidence_ref"], "evidence");
                assert_eq!(body["transport_binding"], "binding");
                assert_eq!(body["expected_work_manifest"]["sig"], "signed");
                StatusCode::CREATED
            }
            (Method::POST, "/v1/runs/run-1/activate") => StatusCode::NO_CONTENT,
            (Method::POST, "/v1/runs/run-1/revoke") => {
                assert_eq!(body["reason"], "authority_withdrawn");
                StatusCode::NO_CONTENT
            }
            (Method::GET, "/v1/runs/run-1/status") => StatusCode::OK,
            _ => panic!("unexpected endpoint"),
        };
        (
            status,
            Json(json!({"run_id":"run-1", "session_handle":"marker"})),
        )
    };
    let client = mock(Router::new().fallback(handler)).await;
    let response = client
        .register(&RunRegistration {
            run_envelope: &json!({"claims":{"run_id":"run-1"},"sig":"signed"}),
            expected_work_manifest: &json!({"sig":"signed"}),
            containment_evidence_ref: "evidence",
            transport_binding: "binding",
        })
        .await
        .unwrap();
    assert_eq!(response, json!({"run_id":"run-1"}));
    client.activate().await.unwrap();
    let call = ToolCall::parse(&serde_json::to_vec(&update()).unwrap()).unwrap();
    let response = client.tool_call(&handle, &call).await.unwrap();
    assert_eq!(response["result"], json!({"status":"updated"}));
    assert!(response.get("diagnostics").is_none());
    client.status().await.unwrap();
    client
        .revoke(&Revocation {
            reason: RevocationReason::AuthorityWithdrawn,
            instance_id: "fixture",
            requested_at: "2026-01-01T00:00:00Z",
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn rejects_unbound_unwitnessed_or_handle_echoing_success() {
    let marker = Uuid::new_v4().to_string();
    let handle = SessionHandle::new(&marker).unwrap();
    let call = ToolCall::parse(&serde_json::to_vec(&update()).unwrap()).unwrap();
    for (field, value) in [
        ("request_id", json!("unrelated")),
        ("run_id", json!("unrelated")),
        ("witnessed", json!(false)),
        ("decision", json!("denied")),
        ("receipt_hash", json!("invalid")),
        ("result", json!({"message": marker})),
    ] {
        let client = mock(
            Router::new().fallback(move |headers: HeaderMap| async move {
                let mut body = json!({
                    "request_id": headers["x-request-id"].to_str().unwrap(),
                    "run_id":"run-1", "decision":"allowed", "witnessed":true,
                    "receipt_hash":format!("sha256:{}", "a".repeat(64)),
                    "result":{"status":"updated"}
                });
                body[field] = value;
                Json(body)
            }),
        )
        .await;
        assert!(matches!(
            client.tool_call(&handle, &call).await,
            Err(BrokerError::InvalidResponse)
        ));
    }
}

#[tokio::test]
async fn lifecycle_refuses_wrong_success_codes() {
    for code in [
        StatusCode::OK,
        StatusCode::CREATED,
        StatusCode::ACCEPTED,
        StatusCode::NO_CONTENT,
    ] {
        let client =
            mock(Router::new().fallback(move || async move { (code, Json(json!({}))) })).await;
        if code != StatusCode::NO_CONTENT {
            assert_eq!(client.activate().await, Err(BrokerError::InvalidResponse));
            let revocation = Revocation {
                reason: RevocationReason::Reset,
                instance_id: "one",
                requested_at: "now",
            };
            assert_eq!(
                client.revoke(&revocation).await,
                Err(BrokerError::InvalidResponse)
            );
        }
        if code != StatusCode::OK {
            assert_eq!(client.status().await, Err(BrokerError::InvalidResponse));
        }
    }
}

#[tokio::test]
async fn retries_reuse_operation_keys_but_have_fresh_request_ids() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let client = mock(
        Router::new().fallback(move |headers: HeaderMap| async move {
            tx.send((
                headers["idempotency-key"].clone(),
                headers["x-request-id"].clone(),
            ))
            .unwrap();
            StatusCode::SERVICE_UNAVAILABLE
        }),
    )
    .await;
    let handle = SessionHandle::new("fixture").unwrap();
    let mut call = ToolCall::parse(&serde_json::to_vec(&update()).unwrap()).unwrap();
    let registration = RunRegistration {
        run_envelope: &json!({"claims":{"run_id":"run-1"},"sig":"signed"}),
        expected_work_manifest: &json!({}),
        containment_evidence_ref: "evidence",
        transport_binding: "binding",
    };
    let mut keys = std::collections::HashSet::new();
    let mut attempts = std::collections::HashSet::new();
    let mut first = Vec::new();
    for timestamp in ["one", "two"] {
        let revocation = Revocation {
            reason: RevocationReason::Reset,
            instance_id: "one",
            requested_at: timestamp,
        };
        for (i, result) in [
            client.register(&registration).await,
            client.activate().await,
            client.revoke(&revocation).await,
            client.status().await,
            client.tool_call(&handle, &call).await,
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(result, Err(BrokerError::Http(503)));
            let (key, attempt) = rx.try_recv().unwrap();
            assert!(attempts.insert(attempt));
            if timestamp == "one" {
                assert!(keys.insert(key.clone()));
                first.push(key);
            } else {
                assert_eq!(key, first[i]);
            }
        }
    }
    call.arguments.value = Some("changed".into());
    client.tool_call(&handle, &call).await.unwrap_err();
    assert!(keys.insert(rx.try_recv().unwrap().0));
    call.approval_id = Some("fresh".into());
    client.tool_call(&handle, &call).await.unwrap_err();
    assert!(keys.insert(rx.try_recv().unwrap().0));
    assert_ne!(
        idempotency_key("run-1", "/v1/runs", None),
        idempotency_key("run-2", "/v1/runs", None)
    );
    let path = "/v1/runs/run-1/revoke";
    assert_ne!(
        idempotency_key("run-1", path, Some(&json!({"reason":"reset"}))),
        idempotency_key("run-1", path, Some(&json!({"reason":"destroy"})))
    );
}
