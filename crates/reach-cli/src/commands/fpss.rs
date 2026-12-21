//! Strict host bridge. Until the HTTP client lands, REACH_FPSS_HOST_ADAPTER
//! names a trusted host executable. It receives one operation argument and
//! JSON on stdin. Success requires exit 0 and {"confirmed":true}, or the
//! current ManifestAuthority for "authority". Never echo adapter diagnostics.
use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Subcommand};
use reach_cli::fpss::*;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::{env, fs, path::PathBuf, process::Stdio, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command, runtime::Handle, time::timeout};

#[derive(Args)]
pub struct FpssArgs {
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Show lifecycle checkpoints without credentials or envelope contents
    Status { name: Option<String> },
    /// Withdraw authority and destroy the bound local instance
    Revoke {
        name: String,
        #[arg(value_enum, default_value = "destroy")]
        reason: Reason,
        /// Fence a delayed startup failure against same-name replacements
        instance_id: Option<String>,
    },
    /// Retry incomplete revocations and pending termination evidence
    Reconcile { name: String },
    /// Register a stopped, isolated container before startup (host launcher)
    Register {
        name: String,
        instance_id: String,
        evidence_ref: String,
        /// Verify this candidate before retiring the prior registered instance.
        #[arg(long, value_enum)]
        replace: Option<Reason>,
    },
}

/// The ordinary DockerClient starts workloads without an enforcement point.
/// Refuse strictly before config, profile, workspace or Docker access.
pub fn guard_docker_start() -> Result<()> {
    ensure!(
        ExecutionProfile::from_env()? == ExecutionProfile::Legacy,
        "fpss-tier1 requires pre-start lifecycle admission via scripts/microvm.sh"
    );
    Ok(())
}

pub async fn destroy_if_strict(name: &str) -> Result<bool> {
    if ExecutionProfile::from_env()? == ExecutionProfile::Legacy {
        return Ok(false);
    }
    run(FpssArgs {
        command: Action::Revoke {
            name: name.into(),
            reason: Reason::Destroy,
            instance_id: None,
        },
    })
    .await?;
    Ok(true)
}

struct Host;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirmation {
    confirmed: bool,
}

fn validate_adapter(path: &std::path::Path, euid: u32) -> Result<()> {
    ensure!(path.is_absolute(), "FPSS host adapter must be absolute");
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_file()
            && meta.uid() == euid
            && meta.mode() & 0o100 != 0
            && meta.mode() & 0o022 == 0,
        "insecure FPSS host adapter"
    );
    Ok(())
}

impl Host {
    fn request<T: DeserializeOwned>(&self, op: &str, input: impl Serialize) -> Result<T> {
        let program =
            env::var_os("REACH_FPSS_HOST_ADAPTER").context("FPSS host adapter unavailable")?;
        validate_adapter(program.as_ref(), unsafe { libc::geteuid() })?;
        let payload = serde_json::to_vec(&input)?;
        let response = Handle::current()
            .block_on(async {
                timeout(Duration::from_secs(5), async {
                    let mut child = Command::new(program)
                        .arg(op)
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null())
                        .kill_on_drop(true)
                        .spawn()?;
                    child
                        .stdin
                        .take()
                        .context("adapter stdin unavailable")?
                        .write_all(&payload)
                        .await?;
                    child.wait_with_output().await.map_err(anyhow::Error::from)
                })
                .await
            })
            .context("FPSS adapter timeout")??;
        ensure!(response.status.success(), "FPSS adapter denied request");
        serde_json::from_slice(&response.stdout)
            .map_err(|_| anyhow::anyhow!("invalid FPSS adapter response"))
    }

    fn confirm(&self, op: &str, input: impl Serialize) -> Result<()> {
        let reply: Confirmation = self.request(op, input)?;
        ensure!(reply.confirmed, "FPSS operation unconfirmed");
        Ok(())
    }
}

impl BrokerLifecycleClient for Host {
    fn verify(&self, envelope: &RunEnvelope, run: &RunRecord) -> Result<()> {
        self.confirm(
            "verify",
            serde_json::json!({"run_envelope": envelope, "run": run}),
        )
    }

    fn register(
        &self,
        envelope: &RunEnvelope,
        work: &ExpectedWorkManifest,
        spec: &ExecutionSpec,
        run: &RunRecord,
    ) -> Result<()> {
        self.confirm(
            "register",
            serde_json::json!({
                "run_envelope": envelope, "expected_work_manifest": work, "spec": spec, "run": run
            }),
        )
    }

    fn close_transport(&self, run: &RunRecord) -> Result<()> {
        self.confirm("close-transport", run)
    }

    fn revoke(&self, run: &RunRecord) -> Result<()> {
        self.confirm("revoke", run)
    }
}

impl WitnessRecorder for Host {
    fn verify_ack(&self, work: &ExpectedWorkManifest, run: &RunRecord) -> Result<()> {
        self.confirm(
            "verify-ack",
            serde_json::json!({"expected_work_manifest": work, "run": run}),
        )
    }

    fn record_termination(&self, run: &RunRecord) -> Result<()> {
        self.confirm("record-termination", run)
    }
}

impl ManifestAuthorityChecker for Host {
    fn current(&self, run: &RunRecord) -> Result<ManifestAuthority> {
        self.request("authority", run)
    }
}

fn check_id(id: &str) -> Result<()> {
    ensure!(
        id.len() == 64 && id.bytes().all(|c| c.is_ascii_hexdigit()),
        "expected full Docker ID"
    );
    Ok(())
}

impl InstanceTerminator for Host {
    fn terminate(&self, run: &RunRecord) -> Result<()> {
        let id = &run.instance_id;
        check_id(id)?;
        let docker = |args: &[&str]| {
            std::process::Command::new("docker")
                .args(args)
                .env_remove("DOCKER_CONTEXT")
                .env_remove("DOCKER_HOST")
                .env("DOCKER_CONFIG", "/dev/null")
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
        };
        if docker(&["rm", "-f", id])?.status.success() {
            return Ok(());
        }
        // A crash after removal may have left an earlier checkpoint.
        let result = docker(&["ps", "-aq", "--no-trunc", "--filter", &format!("id={id}")])?;
        ensure!(
            result.status.success() && result.stdout.is_empty(),
            "local termination unconfirmed"
        );
        Ok(())
    }
}

fn input<T: DeserializeOwned>(key: &str) -> Result<T> {
    let path = env::var_os(key).context("missing FPSS input file")?;
    read_input(path.as_ref())
}

fn read_input<T: DeserializeOwned>(path: &std::path::Path) -> Result<T> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= 65536,
        "invalid FPSS input file"
    );
    serde_json::from_reader(file).map_err(|_| anyhow::anyhow!("invalid FPSS input"))
}

pub async fn run(args: FpssArgs) -> Result<()> {
    tokio::task::spawn_blocking(move || execute(args.command)).await?
}

fn execute(command: Action) -> Result<()> {
    let dir =
        PathBuf::from(env::var_os("REACH_FPSS_STATE_DIR").context("missing REACH_FPSS_STATE_DIR")?);
    ensure!(dir.is_absolute(), "FPSS state directory must be absolute");
    let mut registry = FpssLifecycleRegistry::open(dir, &Host, &Host, &Host, &Host)?;
    match command {
        Action::Status { name } => {
            for r in registry
                .records()
                .iter()
                .filter(|r| name.as_ref().is_none_or(|n| n == &r.instance_name))
            {
                println!(
                    "{}",
                    serde_json::json!({"name": r.instance_name, "run_id": r.run_id,
                    "state": r.state, "pending_witness": r.pending_witness, "locally_destroyed": r.locally_destroyed})
                );
            }
            Ok(())
        }
        Action::Register {
            name,
            instance_id,
            evidence_ref,
            replace,
        } => {
            ensure!(
                ExecutionProfile::from_env()? == ExecutionProfile::FpssTier1,
                "strict profile required"
            );
            check_id(&instance_id)?;
            let envelope: RunEnvelope = input("REACH_FPSS_RUN_ENVELOPE_FILE")?;
            let work: ExpectedWorkManifest = input("REACH_FPSS_WORK_MANIFEST_FILE")?;
            let spec = ExecutionSpec {
                instance_name: name,
                containment_evidence_ref: evidence_ref,
                manifest_authority: work.manifest_authority.clone(),
            };
            match replace {
                Some(reason) => {
                    registry.replace_or_reset(reason, &instance_id, &spec, &envelope, &work)
                }
                None => registry.admit_and_register(&instance_id, &spec, &envelope, &work),
            }
        }
        Action::Revoke {
            name,
            reason,
            instance_id,
        } => {
            if let Some(id) = instance_id {
                ensure!(
                    registry.latest(&name).is_some_and(|r| r.instance_id == id),
                    "stale instance"
                );
            }
            registry.revoke_and_terminate(&name, reason)
        }
        Action::Reconcile { name } => {
            if registry.latest(&name).is_none() {
                bail!("unknown instance");
            }
            registry.reconcile(&name)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn adapter_and_inputs_reject_unsafe_paths() -> Result<()> {
        let dir = env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        fs::create_dir(&dir)?;
        let path = dir.join("adapter");
        let link = dir.join("link");
        fs::write(&path, b"{}")?;
        symlink(&path, &link)?;
        let uid = unsafe { libc::geteuid() };
        for mode in [0o600, 0o720, 0o702] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
            assert!(validate_adapter(&path, uid).is_err());
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        validate_adapter(&path, uid)?;
        assert!(validate_adapter(&path, uid ^ 1).is_err());
        assert!(validate_adapter("adapter".as_ref(), uid).is_err());
        assert!(validate_adapter(&dir, uid).is_err());
        assert!(validate_adapter(&link, uid).is_err());
        read_input::<serde_json::Value>(&path)?;
        assert!(read_input::<serde_json::Value>(&link).is_err());
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
