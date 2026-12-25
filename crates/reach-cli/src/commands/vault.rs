use clap::{Args, Subcommand};
use colored::Colorize;
use reach_cli::agent_card::validate_origin;
use reach_cli::config::ReachConfig;
use reach_cli::docker::DockerClient;
use reach_cli::tools::{ToolContext, dispatch};
use reach_cli::vault::{self, normalize_domain};

#[derive(Args, Debug, Clone)]
pub struct VaultArgs {
    #[command(subcommand)]
    pub command: VaultCommand,
}

#[derive(Subcommand, Debug, Clone)]
pub enum VaultCommand {
    /// Store credentials for a domain in the vault
    Set(SetArgs),
    /// Retrieve stored credentials for a domain
    Get(GetArgs),
    /// List all domains stored in the vault
    #[command(alias = "status")]
    List,
    /// Delete credentials for a domain from the vault
    Delete(DeleteArgs),
    /// Generate current 6-digit TOTP code for a domain
    Totp(TotpArgs),
    /// Synthetically type domain credentials (user, pass, totp) into a sandbox
    #[command(alias = "fill")]
    Inject(InjectArgs),
}

#[derive(Args, Clone)]
pub struct SetArgs {
    /// Domain to store credentials for (e.g. github.com or https://github.com/login)
    pub domain: String,

    /// Username or email
    #[arg(long, short = 'u')]
    pub user: String,

    /// Password
    #[arg(long, short = 'p')]
    pub pass: String,

    /// Optional Base32 TOTP secret
    #[arg(long, short = 't')]
    pub totp: Option<String>,
}

impl std::fmt::Debug for SetArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SetArgs([REDACTED])")
    }
}

#[derive(Args, Debug, Clone)]
pub struct GetArgs {
    /// Domain to retrieve
    pub domain: String,

    /// Reveal plaintext password and TOTP secret (masked by default)
    #[arg(long)]
    pub reveal: bool,
}

#[derive(Args, Debug, Clone)]
pub struct DeleteArgs {
    /// Domain to delete
    pub domain: String,
}

#[derive(Args, Debug, Clone)]
pub struct TotpArgs {
    /// Domain to generate TOTP for
    pub domain: String,
}

#[derive(Args, Debug, Clone)]
pub struct InjectArgs {
    /// Domain whose credentials should be typed
    pub domain: String,

    /// Target screen index (default: 0)
    #[arg(long, default_value = "0")]
    pub screen: u32,

    /// Sandbox container name or ID (auto-detected if omitted)
    #[arg(long)]
    pub target: Option<String>,

    /// Skip checking the active page URL before injecting credentials
    #[arg(long)]
    pub no_verify_url: bool,
}

pub async fn run(args: VaultArgs) -> anyhow::Result<()> {
    if !reach_cli::tools::raw_tools_allowed() {
        if matches!(args.command, VaultCommand::List) {
            println!("FPSS Tier 1 vault disabled");
            return Ok(());
        }
        anyhow::bail!(reach_cli::tools::TIER1_DENIED);
    }
    match args.command {
        VaultCommand::Set(set_args) => run_set(set_args),
        VaultCommand::Get(get_args) => run_get(get_args),
        VaultCommand::List => run_list(),
        VaultCommand::Delete(del_args) => run_delete(del_args),
        VaultCommand::Totp(totp_args) => run_totp(totp_args),
        VaultCommand::Inject(inject_args) => run_inject(inject_args).await,
    }
}

pub fn run_set(args: SetArgs) -> anyhow::Result<()> {
    let norm = normalize_domain(&args.domain);
    anyhow::ensure!(!norm.is_empty(), "domain cannot be empty");

    vault::set(&norm, &args.user, &args.pass, args.totp.as_deref())?;
    println!(
        "{} Stored credentials for domain '{}'",
        "\u{2713}".green(),
        norm.bold()
    );
    Ok(())
}

pub fn run_get(args: GetArgs) -> anyhow::Result<()> {
    let norm = normalize_domain(&args.domain);
    let cred = vault::get(&norm).ok_or_else(|| {
        anyhow::anyhow!(
            "credentials for domain '{}' not found in vault",
            args.domain
        )
    })?;

    println!("{:<12} {}", "Domain:".bold(), norm.cyan());
    println!("{:<12} {}", "Username:".bold(), cred.username);
    if args.reveal {
        println!("{:<12} {}", "Password:".bold(), cred.password);
    } else {
        println!(
            "{:<12} {}",
            "Password:".bold(),
            "******** (use --reveal to display)".dimmed()
        );
    }
    if let Some(ref totp) = cred.totp_secret {
        if args.reveal {
            println!("{:<12} {}", "TOTP Secret:".bold(), totp);
        } else {
            println!(
                "{:<12} {}",
                "TOTP Secret:".bold(),
                "******** (use --reveal to display)".dimmed()
            );
        }
        if let Ok(code) = vault::totp_now(totp) {
            println!("{:<12} {}", "Current TOTP:".bold(), code.green().bold());
        }
    } else {
        println!("{:<12} {}", "TOTP:".bold(), "[none]".dimmed());
    }

    Ok(())
}

pub fn run_list() -> anyhow::Result<()> {
    let list = vault::list();
    if list.is_empty() {
        println!("{}", "No credentials stored in vault.".dimmed());
        return Ok(());
    }

    println!(
        "{:<32} {:<24} {:<8}",
        "DOMAIN".bold().cyan(),
        "USERNAME".bold().cyan(),
        "TOTP".bold().cyan(),
    );

    for item in list {
        let totp_status = if item.has_totp {
            "yes".green()
        } else {
            "no".dimmed()
        };
        println!(
            "{:<32} {:<24} {:<8}",
            item.domain, item.username, totp_status
        );
    }

    Ok(())
}

pub fn run_delete(args: DeleteArgs) -> anyhow::Result<()> {
    let norm = normalize_domain(&args.domain);
    let deleted = vault::delete(&norm);
    if deleted {
        println!(
            "{} Deleted credentials for domain '{}'",
            "\u{2713}".green(),
            norm.bold()
        );
        Ok(())
    } else {
        anyhow::bail!(
            "credentials for domain '{}' not found in vault",
            args.domain
        );
    }
}

pub fn run_totp(args: TotpArgs) -> anyhow::Result<()> {
    let code = vault::generate_totp(&args.domain)?;
    println!("{code}");
    Ok(())
}

/// Check that the focused browser page belongs to `domain`, failing closed.
///
/// `pages_json` holds `[title, url]` pairs for the open CDP pages. The window
/// title ("<page title> - <browser>") only selects which pages may be focused;
/// the URL of every such page must match.
fn verify_active_page(win_title: &str, pages_json: &str, domain: &str) -> anyhow::Result<()> {
    let win_title = win_title.trim();
    anyhow::ensure!(!win_title.is_empty(), "active window title is empty");
    let page_title = win_title.rsplit_once(" - ").map_or(win_title, |(t, _)| t);

    let pages: Vec<(String, String)> = serde_json::from_str(pages_json.trim())
        .map_err(|e| anyhow::anyhow!("cannot read active page URL over CDP: {e}"))?;
    let mut matched = false;
    for (_, url) in pages.iter().filter(|(title, _)| title.trim() == page_title) {
        // Reduce to scheme and host so userinfo cannot pose as the host.
        let origin = match url.split_once("://") {
            Some((scheme, _)) => format!("{scheme}://{}", normalize_domain(url)),
            None => anyhow::bail!("active page URL '{url}' is empty or not a web URL"),
        };
        validate_origin(&origin, domain)?;
        matched = true;
    }
    anyhow::ensure!(
        matched,
        "no CDP page URL found for active window '{win_title}'"
    );
    Ok(())
}

pub async fn run_inject(args: InjectArgs) -> anyhow::Result<()> {
    let norm = normalize_domain(&args.domain);
    let cred = vault::get(&norm).ok_or_else(|| {
        anyhow::anyhow!(
            "credentials for domain '{}' not found in vault",
            args.domain
        )
    })?;

    let cfg = ReachConfig::load();
    let docker = DockerClient::new(cfg.docker.socket_path())?;

    let target = match args.target {
        Some(t) => t,
        None => {
            let sandboxes = docker.list().await?;
            if sandboxes.is_empty() {
                anyhow::bail!("no running reach sandbox found; specify --target <container>");
            }
            sandboxes[0].name.clone()
        }
    };

    let ctx = ToolContext {
        docker: &docker,
        public_host: cfg.server.effective_public_host(),
        agent: None,
        profile_broker: None,
        cookie_jars: None,
        owner: None,
    };

    tracing::info!(domain = %norm, target = %target, screen = args.screen, "injecting credentials");

    // 0. Verify the active page's CDP URL matches the target domain
    if !args.no_verify_url {
        let display = reach_cli::tools::display_for(args.screen);
        let title_cmd = format!("DISPLAY={display} xdotool getactivewindow getwindowname");
        let title = docker
            .exec(&target, &["bash".into(), "-c".into(), title_cmd])
            .await?;
        // CDP HTML-escapes titles; `browse` serves screen N on port 9222+N.
        let pages_script = format!(
            r#"import html, json, urllib.request as u
r = u.build_opener(u.ProxyHandler({{}})).open("http://127.0.0.1:{}/json/list", timeout=3)
print(json.dumps([[html.unescape(t.get("title", "")), t.get("url", "")] for t in json.load(r) if t.get("type") == "page"]))"#,
            9222 + args.screen
        );
        let pages = docker
            .exec(&target, &["python3".into(), "-c".into(), pages_script])
            .await?;
        verify_active_page(&title.stdout, &pages.stdout, &norm).map_err(|e| {
            anyhow::anyhow!(
                "{e}. Aborting credential injection for '{norm}' to prevent credential leakage. (Pass --no-verify-url to bypass)"
            )
        })?;
    }

    // 1. Type username
    let resp = dispatch(
        &ctx,
        "type",
        &serde_json::json!({
            "text": cred.username,
            "screen": args.screen,
        }),
        &target,
    )
    .await;
    if resp.is_error {
        anyhow::bail!("failed to type username: {:?}", resp.content);
    }

    // 2. Press Tab
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let resp = dispatch(
        &ctx,
        "key",
        &serde_json::json!({
            "combo": "Tab",
            "screen": args.screen,
        }),
        &target,
    )
    .await;
    if resp.is_error {
        anyhow::bail!("failed to press Tab: {:?}", resp.content);
    }

    // 3. Type password
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let resp = dispatch(
        &ctx,
        "type",
        &serde_json::json!({
            "text": cred.password,
            "screen": args.screen,
        }),
        &target,
    )
    .await;
    if resp.is_error {
        anyhow::bail!("failed to type password: {:?}", resp.content);
    }

    // 4. Submit password & handle TOTP 2FA if configured
    if let Some(ref totp_secret) = cred.totp_secret {
        // Submit username & password
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        let _ = dispatch(
            &ctx,
            "key",
            &serde_json::json!({
                "combo": "Return",
                "screen": args.screen,
            }),
            &target,
        )
        .await;

        // Wait for 2FA screen to render
        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;

        let code = vault::totp_now(totp_secret)?;
        let resp = dispatch(
            &ctx,
            "type",
            &serde_json::json!({
                "text": code,
                "screen": args.screen,
            }),
            &target,
        )
        .await;
        if resp.is_error {
            anyhow::bail!("failed to type TOTP: {:?}", resp.content);
        }

        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        let _ = dispatch(
            &ctx,
            "key",
            &serde_json::json!({
                "combo": "Return",
                "screen": args.screen,
            }),
            &target,
        )
        .await;
    }

    println!(
        "{} Injected credentials for '{}' into {} (screen {})",
        "\u{2713}".green(),
        norm.bold(),
        target.bold(),
        args.screen
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser, Debug)]
    struct TestCli {
        #[command(subcommand)]
        vault: VaultCli,
    }

    #[derive(Subcommand, Debug)]
    enum VaultCli {
        Vault(VaultArgs),
    }

    #[test]
    fn parses_vault_set_full() {
        let cli = TestCli::parse_from([
            "reach",
            "vault",
            "set",
            "github.com",
            "--user",
            "octocat",
            "--pass",
            "secretpass",
            "--totp",
            "JBSWY3DPEHPK3PXP",
        ]);
        match cli.vault {
            VaultCli::Vault(VaultArgs {
                command: VaultCommand::Set(args),
            }) => {
                assert_eq!(args.domain, "github.com");
                assert_eq!(args.user, "octocat");
                assert_eq!(args.pass, "secretpass");
                assert_eq!(args.totp.as_deref(), Some("JBSWY3DPEHPK3PXP"));
            }
            _ => panic!("expected Set command"),
        }
    }

    #[test]
    fn parses_vault_set_short_flags() {
        let cli = TestCli::parse_from([
            "agent-computer",
            "vault",
            "set",
            "https://google.com/login",
            "-u",
            "user@gmail.com",
            "-p",
            "mypass",
            "-t",
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        ]);
        match cli.vault {
            VaultCli::Vault(VaultArgs {
                command: VaultCommand::Set(args),
            }) => {
                assert_eq!(args.domain, "https://google.com/login");
                assert_eq!(args.user, "user@gmail.com");
                assert_eq!(args.pass, "mypass");
                assert_eq!(
                    args.totp.as_deref(),
                    Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
                );
            }
            _ => panic!("expected Set command"),
        }
    }

    #[test]
    fn parses_vault_get() {
        let cli = TestCli::parse_from(["reach", "vault", "get", "github.com"]);
        match cli.vault {
            VaultCli::Vault(VaultArgs {
                command: VaultCommand::Get(args),
            }) => {
                assert_eq!(args.domain, "github.com");
            }
            _ => panic!("expected Get command"),
        }
    }

    #[test]
    fn parses_vault_list() {
        let cli = TestCli::parse_from(["reach", "vault", "list"]);
        match cli.vault {
            VaultCli::Vault(VaultArgs {
                command: VaultCommand::List,
            }) => {}
            _ => panic!("expected List command"),
        }
    }

    #[test]
    fn parses_vault_delete() {
        let cli = TestCli::parse_from(["reach", "vault", "delete", "github.com"]);
        match cli.vault {
            VaultCli::Vault(VaultArgs {
                command: VaultCommand::Delete(args),
            }) => {
                assert_eq!(args.domain, "github.com");
            }
            _ => panic!("expected Delete command"),
        }
    }

    #[test]
    fn parses_vault_totp() {
        let cli = TestCli::parse_from(["agent-computer", "vault", "totp", "github.com"]);
        match cli.vault {
            VaultCli::Vault(VaultArgs {
                command: VaultCommand::Totp(args),
            }) => {
                assert_eq!(args.domain, "github.com");
            }
            _ => panic!("expected Totp command"),
        }
    }

    #[test]
    fn parses_vault_inject() {
        let cli = TestCli::parse_from([
            "agent-computer",
            "vault",
            "inject",
            "github.com",
            "--screen",
            "2",
            "--target",
            "my-sandbox",
        ]);
        match cli.vault {
            VaultCli::Vault(VaultArgs {
                command: VaultCommand::Inject(args),
            }) => {
                assert_eq!(args.domain, "github.com");
                assert_eq!(args.screen, 2);
                assert_eq!(args.target.as_deref(), Some("my-sandbox"));
            }
            _ => panic!("expected Inject command"),
        }
    }

    #[test]
    fn inject_check_fails_closed_without_title_or_cdp_url() {
        let github = r#"[["GitHub", "https://github.com/login"]]"#;
        assert!(verify_active_page("GitHub - Google Chrome", github, "github.com").is_ok());

        assert!(verify_active_page("", github, "github.com").is_err());
        assert!(verify_active_page(" \n", github, "github.com").is_err());
        for pages in ["", "[]", r#"[["GitHub", ""]]"#, r#"[["GitHub", "about:blank"]]"#] {
            assert!(
                verify_active_page("GitHub - Google Chrome", pages, "github.com").is_err(),
                "accepted {pages:?}"
            );
        }
        // Focused window is not one of the CDP pages.
        assert!(verify_active_page("Terminal", github, "github.com").is_err());
    }

    #[test]
    fn inject_check_rejects_cdp_url_mismatch_despite_matching_title() {
        for pages in [
            r#"[["github.com", "https://evil.example/login"]]"#,
            r#"[["github.com", "https://github.com:x@evil.example/"]]"#,
            r#"[["github.com", "http://github.com/login"]]"#,
            // Same title in two pages: either could be focused.
            r#"[["github.com", "https://github.com/"], ["github.com", "https://evil.example/"]]"#,
        ] {
            assert!(
                verify_active_page("github.com - Chromium", pages, "github.com").is_err(),
                "accepted {pages}"
            );
        }
    }

    #[test]
    fn execution_set_get_list_totp_delete() {
        let temp_dir =
            std::env::temp_dir().join(format!("reach_cli_vault_test_{}", uuid::Uuid::new_v4()));
        let file_path = temp_dir.join("secrets.json");
        unsafe {
            std::env::set_var("REACH_VAULT_PATH", &file_path);
        }

        // Set
        let set_res = run_set(SetArgs {
            domain: "https://github.com/login".to_string(),
            user: "octocat".to_string(),
            pass: "secret123".to_string(),
            totp: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string()),
        });
        assert!(set_res.is_ok());

        // Get
        let get_res = run_get(GetArgs {
            domain: "github.com".to_string(),
            reveal: false,
        });
        assert!(get_res.is_ok());

        let get_reveal = run_get(GetArgs {
            domain: "github.com".to_string(),
            reveal: true,
        });
        assert!(get_reveal.is_ok());

        // List
        let list_res = run_list();
        assert!(list_res.is_ok());

        // Totp
        let totp_res = run_totp(TotpArgs {
            domain: "github.com".to_string(),
        });
        assert!(totp_res.is_ok());

        // Delete
        let del_res = run_delete(DeleteArgs {
            domain: "github.com".to_string(),
        });
        assert!(del_res.is_ok());

        // Second delete fails
        let del_res2 = run_delete(DeleteArgs {
            domain: "github.com".to_string(),
        });
        assert!(del_res2.is_err());

        unsafe {
            std::env::remove_var("REACH_VAULT_PATH");
        }
        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
