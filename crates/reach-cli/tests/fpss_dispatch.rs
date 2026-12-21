//! Run real CLI transports in separate processes. No global env mutation, Docker
//! daemon, vault, browser profiles or host credentials are needed.
use reach_cli::tools::TIER1_DENIED;
use serde_json::{Value, json};
use std::{net::SocketAddr, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    process::Command,
    time::timeout,
};

fn reach() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_reach"));
    cmd.env_clear()
        .env("HOME", "/nonexistent")
        .env("REACH_EXECUTION_PROFILE", "fpss-tier1")
        .kill_on_drop(true);
    cmd
}

#[tokio::test]
async fn denies_before_vault_cookie_profile_or_docker_access() {
    for args in [
        vec!["vault", "inject", "marker.invalid", "--no-verify-url"],
        vec!["vault", "fill", "marker.invalid"],
        vec!["vault", "get", "marker.invalid", "--reveal"],
        vec!["vault", "totp", "marker.invalid"],
        vec!["jar", "import", "marker.json"],
        vec!["browse", "--jars", "marker.invalid", "--ephemeral"],
        vec!["browse", "--profile", "marker"],
        vec!["browse"],
        vec!["exec", "marker", "--", "true"],
    ] {
        let output = reach().args(&args).output().await.unwrap();
        assert!(!output.status.success(), "{args:?}");
        assert!(output.stdout.is_empty());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains(TIER1_DENIED), "{args:?} {error}");
        assert!(!error.contains("marker"));
    }
    for command in ["list", "status"] {
        let output = reach().args(["vault", command]).output().await.unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"FPSS Tier 1 vault disabled\n");
        assert!(output.stderr.is_empty());
    }
}

#[tokio::test]
async fn default_and_explicit_legacy_vault_are_compatible() {
    for explicit in [true, false] {
        let mut cmd = reach();
        if explicit {
            cmd.env("REACH_EXECUTION_PROFILE", "legacy");
        } else {
            cmd.env_remove("REACH_EXECUTION_PROFILE");
        }
        let output = cmd.args(["vault", "list"]).output().await.unwrap();
        assert!(output.status.success());
        assert!(
            String::from_utf8(output.stdout)
                .unwrap()
                .contains("No credentials stored")
        );
    }
}

async fn post(addr: SocketAddr, path: &str, body: &Value) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let body = body.to_string();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).await.unwrap();
    let (header, body) = reply.split_once("\r\n\r\n").unwrap();
    let status = header.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, serde_json::from_str(body).unwrap())
}

#[tokio::test]
async fn http_and_stdio_share_the_same_restrictions() {
    timeout(Duration::from_secs(10), exercise_transports())
        .await
        .unwrap();
}

async fn exercise_transports() {
    let mut server = reach()
        .args(["serve", "--port", "0"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(server.stdout.take().unwrap()).lines();
    let addr: SocketAddr = loop {
        let line = lines.next_line().await.unwrap().unwrap();
        if let Some(address) = line.strip_prefix("reach MCP server listening on ") {
            break address.parse().unwrap();
        }
    };
    assert!(addr.ip().is_loopback());
    let mut bridge = reach()
        .args(["connect", "fixture"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = bridge.stdin.take().unwrap();
    let mut stdout = BufReader::new(bridge.stdout.take().unwrap()).lines();
    let mut requests = vec![json!({"jsonrpc":"2.0", "method":"tools/list", "id":0})];
    for (name, arguments) in [
        ("vault_inject", json!({"domain":"marker.invalid"})),
        ("vault_fill", json!({"profile":"legacy"})),
        (
            "browse",
            json!({"jars":["marker.invalid"], "ephemeral":true}),
        ),
        ("page_text", json!({"use_profile":"marker"})),
        ("auth_handoff", json!({"profile":"marker"})),
        (
            "exec",
            json!({"command":"marker", "REACH_EXECUTION_PROFILE":"legacy"}),
        ),
        ("type", json!({"text":"marker"})),
        ("unregistered", json!({"screen":99999999})),
    ] {
        let params = json!({"name":name, "arguments":arguments});
        for (path, body) in [
            ("/tools".to_owned(), &params),
            (format!("/tools/{name}"), &arguments),
        ] {
            let (status, reply) = post(addr, &path, body).await;
            assert_eq!(status, 403);
            assert_eq!(reply, json!({"error":TIER1_DENIED}));
        }
        requests.push(
            json!({"jsonrpc":"2.0","method":"tools/call","params":params,"id":requests.len()}),
        );
    }
    for request in requests {
        stdin
            .write_all(format!("{request}\n").as_bytes())
            .await
            .unwrap();
        let stdio: Value =
            serde_json::from_str(&stdout.next_line().await.unwrap().unwrap()).unwrap();
        let (status, http) = post(addr, "/mcp", &request).await;
        assert_eq!(status, 200);
        assert_eq!(http, stdio);
        assert_eq!(http["id"], request["id"]);
        if request["method"] == "tools/list" {
            assert_eq!(http["result"], json!({"tools":[]}));
        } else {
            assert_eq!(http["error"], json!({"code":-32003,"message":TIER1_DENIED}));
            assert!(!http.to_string().contains("marker"));
        }
    }
    let malformed = json!({"jsonrpc":"2.0", "method":{"marker":"marker"}, "id":42});
    stdin
        .write_all(format!("{malformed}\n").as_bytes())
        .await
        .unwrap();
    let stdio: Value = serde_json::from_str(&stdout.next_line().await.unwrap().unwrap()).unwrap();
    let (_, http) = post(addr, "/mcp", &malformed).await;
    assert_eq!(http, stdio);
    assert_eq!(http["error"]["code"], -32700);
    assert!(!http.to_string().contains("marker"));
    drop(stdin);
    assert!(bridge.wait().await.unwrap().success());
    server.kill().await.unwrap();
}

#[tokio::test]
async fn dispatcher_rechecks_host_profile_before_argument_processing() {
    use reach_cli::{
        docker::DockerClient,
        mcp::tool_definitions,
        tools::{ToolContext, dispatch},
    };
    if std::env::var_os("REACH_DISPATCH_PROBE").is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "dispatcher_rechecks_host_profile_before_argument_processing",
            ])
            .env_clear()
            .env("REACH_DISPATCH_PROBE", "1")
            .env("REACH_EXECUTION_PROFILE", "fpss-tier1")
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        return;
    }

    assert!(tool_definitions().is_empty());
    let docker = DockerClient::new(Some("tcp://127.0.0.1:1")).unwrap();
    let ctx = ToolContext {
        docker: &docker,
        public_host: "127.0.0.1".into(),
        agent: None,
        profile_broker: None,
        cookie_jars: None,
        owner: None,
    };
    let args = json!({"screen":u32::MAX, "jars":["marker"], "use_profile":"marker",
        "REACH_EXECUTION_PROFILE":"legacy"});
    for name in [
        "browse",
        "page_text",
        "vault_fill",
        "vault_inject",
        "exec",
        "unknown",
    ] {
        let result = dispatch(&ctx, name, &args, "fixture").await;
        assert!(result.is_error);
        assert_eq!(json!(result)["content"][0]["text"], TIER1_DENIED);
    }
}
