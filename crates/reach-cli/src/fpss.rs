//! Host-only run lifecycle. An open registry holds the writer lock, including
//! across replacement and broker calls. Adapters must be bounded and idempotent.
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExecutionProfile {
    #[default]
    Legacy,
    FpssTier1,
}

impl FromStr for ExecutionProfile {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "legacy" => Ok(Self::Legacy),
            "fpss-tier1" => Ok(Self::FpssTier1),
            _ => bail!("unknown execution profile"),
        }
    }
}

impl ExecutionProfile {
    pub fn from_env() -> Result<Self> {
        match std::env::var("REACH_EXECUTION_PROFILE") {
            Ok(value) => value.parse(),
            Err(std::env::VarError::NotPresent) => Ok(Self::Legacy),
            Err(_) => bail!("invalid execution profile"),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunEnvelope {
    pub claims: RunClaims,
    pub sig: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunClaims {
    pub iss: String,
    pub kid: String,
    pub run_id: String,
    pub tenant_id: String,
    pub principal: String,
    pub model: Model,
    pub spec_hash: String,
    pub allowed_tools: Vec<String>,
    pub side_effect_class: String,
    // Preserve the signed string representation across verification.
    pub iat: String,
    pub exp: String,
    pub jti: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Model {
    pub provider: String,
    pub name: String,
    pub version: String,
}

fn nonempty(values: &[&str]) -> Result<()> {
    ensure!(
        values
            .iter()
            .all(|v| !v.trim().is_empty() && v.len() <= 512 && !v.contains(char::is_control)),
        "invalid FPSS field"
    );
    Ok(())
}

fn digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

impl RunEnvelope {
    pub fn validate(&self, now: DateTime<Utc>) -> Result<DateTime<Utc>> {
        let c = &self.claims;
        nonempty(&[
            &self.sig,
            &c.iss,
            &c.kid,
            &c.run_id,
            &c.tenant_id,
            &c.principal,
            &c.model.provider,
            &c.model.name,
            &c.model.version,
            &c.side_effect_class,
            &c.jti,
        ])?;
        ensure!(digest(&c.spec_hash), "invalid spec hash");
        let mut tools = std::collections::HashSet::new();
        for tool in &c.allowed_tools {
            nonempty(&[tool])?;
            ensure!(tools.insert(tool), "duplicate tool");
        }
        let time = |s: &str| -> Result<DateTime<Utc>> {
            let t = DateTime::parse_from_rfc3339(s)?;
            ensure!(t.offset().local_minus_utc() == 0, "expected UTC");
            Ok(t.to_utc())
        };
        let (iat, exp) = (time(&c.iat)?, time(&c.exp)?);
        ensure!(
            iat < exp && exp - iat <= chrono::Duration::seconds(1800),
            "invalid envelope lifetime"
        );
        ensure!(iat <= now && now < exp, "envelope outside validity window");
        Ok(exp)
    }
}

// Keep the fixed ASCII keys in RFC 8785 order. The only number in this
// specification is an exactly representable, nonnegative integer.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManifestAuthority {
    pub authority_epoch: u64,
    pub lease_id: String,
    pub task_id: String,
    pub task_version: String,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ExecutionSpec {
    pub containment_evidence_ref: String,
    pub instance_name: String,
    pub manifest_authority: ManifestAuthority,
}

impl ExecutionSpec {
    pub fn spec_hash(&self) -> Result<String> {
        let a = &self.manifest_authority;
        nonempty(&[
            &self.instance_name,
            &a.lease_id,
            &a.task_id,
            &a.task_version,
        ])?;
        ensure!(
            a.authority_epoch < (1 << 53) && digest(&self.containment_evidence_ref),
            "invalid execution spec"
        );
        Ok(format!(
            "sha256:{:x}",
            Sha256::digest(serde_json::to_vec(self)?)
        ))
    }
}

/// Reference to independently signed work. The witness adapter must resolve
/// the ACK and check the signed work against the complete run and tenant.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedWorkManifest {
    pub run_id: String,
    pub spec_hash: String,
    pub manifest_authority: ManifestAuthority,
    pub witness_ack_ref: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LifecycleState {
    Pending,
    Active,
    Quarantined,
    TransportClosed,
    GrantRevoked,
    TerminationRecorded,
    Destroyed,
    UnconfirmedRevocation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
#[value(rename_all = "snake_case")]
pub enum Reason {
    Reset,
    Destroy,
    Replacement,
    StartupFailed,
    Cancelled,
    Expired,
    AuthorityWithdrawn,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Termination {
    pub reason: Reason,
    pub requested_at: DateTime<Utc>,
}

/// Only non-secret correlation data and recovery checkpoints go to disk.
/// Never persist the signed envelope, credentials or a session handle.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunRecord {
    pub instance_name: String,
    pub instance_id: String,
    pub transport_binding: String,
    pub tenant_id: String,
    pub run_id: String,
    pub jti: String,
    pub spec_hash: String,
    pub manifest_authority: ManifestAuthority,
    pub expires_at: DateTime<Utc>,
    pub state: LifecycleState,
    pub termination: Option<Termination>,
    pub pending_witness: bool,
    pub locally_destroyed: bool,
    transport_closed: bool,
    grant_revoked: bool,
}

pub trait BrokerLifecycleClient {
    /// Verify Flagship signature, issuer/key status and authenticated binding
    /// before reserving a run ID. This check must have no grant side effects.
    fn verify(&self, envelope: &RunEnvelope, run: &RunRecord) -> Result<()>;
    /// Return success only after registration and confirmed activation.
    fn register(
        &self,
        envelope: &RunEnvelope,
        work: &ExpectedWorkManifest,
        spec: &ExecutionSpec,
        run: &RunRecord,
    ) -> Result<()>;
    fn close_transport(&self, run: &RunRecord) -> Result<()>;
    /// Success means confirmed revocation, including an already revoked grant.
    fn revoke(&self, run: &RunRecord) -> Result<()>;
}

pub trait WitnessRecorder {
    fn verify_ack(&self, work: &ExpectedWorkManifest, run: &RunRecord) -> Result<()>;
    fn record_termination(&self, run: &RunRecord) -> Result<()>;
}

pub trait InstanceTerminator {
    /// Target the immutable instance ID. Already absent counts as success.
    fn terminate(&self, run: &RunRecord) -> Result<()>;
}

pub trait ManifestAuthorityChecker {
    /// Query the live task, denying holds, expired leases and withdrawals.
    fn current(&self, run: &RunRecord) -> Result<ManifestAuthority>;
}

fn secure_registry(meta: &fs::Metadata, euid: u32) -> bool {
    meta.is_file() && meta.uid() == euid && meta.mode() & 0o777 == 0o600
}

pub struct FpssLifecycleRegistry<'a> {
    dir: PathBuf,
    _lock: File,
    runs: Vec<RunRecord>,
    broker: &'a dyn BrokerLifecycleClient,
    witness: &'a dyn WitnessRecorder,
    terminator: &'a dyn InstanceTerminator,
    authority: &'a dyn ManifestAuthorityChecker,
}

impl<'a> FpssLifecycleRegistry<'a> {
    pub fn open(
        dir: impl AsRef<Path>,
        broker: &'a dyn BrokerLifecycleClient,
        witness: &'a dyn WitnessRecorder,
        terminator: &'a dyn InstanceTerminator,
        authority: &'a dyn ManifestAuthorityChecker,
    ) -> Result<Self> {
        let dir = dir.as_ref().to_owned();
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        let meta = fs::symlink_metadata(&dir)?;
        // Reject shared directories rather than chmod an arbitrary host path.
        ensure!(
            meta.is_dir()
                && meta.uid() == unsafe { libc::geteuid() }
                && meta.mode() & 0o777 == 0o700,
            "FPSS state directory must be private (0700)"
        );
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join("registry.lock"))?;
        lock.lock()?;
        let runs = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join("registry.json"))
        {
            Ok(file) => {
                ensure!(
                    secure_registry(&file.metadata()?, unsafe { libc::geteuid() }),
                    "insecure registry file"
                );
                serde_json::from_reader(file).context("invalid FPSS registry")?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            dir,
            _lock: lock,
            runs,
            broker,
            witness,
            terminator,
            authority,
        })
    }

    fn save(&self) -> Result<()> {
        let path = self.dir.join(format!(".{}.tmp", uuid::Uuid::new_v4()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        let result = (|| {
            serde_json::to_writer(&mut file, &self.runs)?;
            file.sync_all()?;
            fs::rename(&path, self.dir.join("registry.json"))?;
            File::open(&self.dir)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(path);
        }
        result
    }

    pub fn records(&self) -> &[RunRecord] {
        &self.runs
    }

    pub fn latest(&self, name: &str) -> Option<&RunRecord> {
        self.runs.iter().rev().find(|r| r.instance_name == name)
    }

    fn live(&self, run: &RunRecord) -> bool {
        self.authority
            .current(run)
            .is_ok_and(|a| a == run.manifest_authority)
            && Utc::now() < run.expires_at
    }

    pub fn admit_and_register(
        &mut self,
        instance_id: &str,
        spec: &ExecutionSpec,
        envelope: &RunEnvelope,
        work: &ExpectedWorkManifest,
    ) -> Result<()> {
        self.admit(instance_id, spec, envelope, work, None)
    }

    // Keep the same verified envelope, instance ID and transport binding under
    // the registry lock from replay checks through replacement and activation.
    fn admit(
        &mut self,
        instance_id: &str,
        spec: &ExecutionSpec,
        envelope: &RunEnvelope,
        work: &ExpectedWorkManifest,
        replacement: Option<Reason>,
    ) -> Result<()> {
        let c = &envelope.claims;
        let expires_at = envelope.validate(Utc::now())?;
        nonempty(&[instance_id, &work.witness_ack_ref])?;
        ensure!(
            work.run_id == c.run_id
                && work.spec_hash == c.spec_hash
                && work.manifest_authority == spec.manifest_authority
                && spec.spec_hash()? == c.spec_hash,
            "expected work mismatch"
        );
        for r in &self.runs {
            ensure!(
                r.run_id != c.run_id && r.jti != c.jti && r.instance_id != instance_id,
                "replayed run, jti or instance"
            );
            ensure!(
                r.instance_name != spec.instance_name
                    || r.state == LifecycleState::Destroyed
                    || (replacement.is_some() && r.state == LifecycleState::Active),
                "instance still registered or awaiting reconciliation"
            );
        }
        let run = RunRecord {
            instance_name: spec.instance_name.clone(),
            instance_id: instance_id.into(),
            transport_binding: uuid::Uuid::new_v4().to_string(),
            tenant_id: c.tenant_id.clone(),
            run_id: c.run_id.clone(),
            jti: c.jti.clone(),
            spec_hash: c.spec_hash.clone(),
            manifest_authority: work.manifest_authority.clone(),
            expires_at,
            state: LifecycleState::Pending,
            termination: None,
            pending_witness: false,
            locally_destroyed: false,
            transport_closed: false,
            grant_revoked: false,
        };
        self.broker.verify(envelope, &run)?;
        self.witness.verify_ack(work, &run)?;
        ensure!(self.live(&run), "Manifest authority unavailable or stale");
        if let Some(reason) = replacement
            && self.latest(&spec.instance_name).is_some()
        {
            self.revoke_and_terminate(&spec.instance_name, reason)?;
            ensure!(self.live(&run), "Manifest authority unavailable or stale");
        }
        let i = self.runs.len();
        self.runs.push(run);
        self.save()?;
        // A lost registration response may already have allocated a grant.
        if self
            .broker
            .register(envelope, work, spec, &self.runs[i])
            .is_err()
            || !self.live(&self.runs[i])
        {
            self.handle_failed_spawn(&spec.instance_name)?;
            bail!("activation failed");
        }
        self.runs[i].state = LifecycleState::Active;
        if let Err(e) = self.save() {
            self.handle_failed_spawn(&spec.instance_name)?;
            return Err(e);
        }
        Ok(())
    }

    pub fn replace_or_reset(
        &mut self,
        reason: Reason,
        instance_id: &str,
        spec: &ExecutionSpec,
        envelope: &RunEnvelope,
        work: &ExpectedWorkManifest,
    ) -> Result<()> {
        ensure!(
            matches!(reason, Reason::Reset | Reason::Replacement),
            "invalid replacement reason"
        );
        ensure!(
            reason != Reason::Reset || self.latest(&spec.instance_name).is_some(),
            "unknown instance"
        );
        self.admit(instance_id, spec, envelope, work, Some(reason))
    }

    pub fn handle_failed_spawn(&mut self, name: &str) -> Result<()> {
        self.revoke_and_terminate(name, Reason::StartupFailed)
    }

    pub fn verify_live_authority(&mut self, run_id: &str) -> Result<()> {
        let run = self
            .runs
            .iter()
            .find(|r| r.run_id == run_id)
            .context("unknown run")?;
        ensure!(run.state == LifecycleState::Active, "run inactive");
        if self.live(run) {
            return Ok(());
        }
        let reason = if Utc::now() >= run.expires_at {
            Reason::Expired
        } else {
            Reason::AuthorityWithdrawn
        };
        self.revoke_and_terminate(&run.instance_name.clone(), reason)?;
        bail!("run authority withdrawn")
    }

    pub fn revoke_and_terminate(&mut self, name: &str, reason: Reason) -> Result<()> {
        let i = self
            .runs
            .iter()
            .rposition(|r| r.instance_name == name)
            .context("unknown instance")?;
        ensure!(
            self.runs[i].state != LifecycleState::UnconfirmedRevocation,
            "reconciliation required"
        );
        self.finish(i, reason)
    }

    fn finish(&mut self, i: usize, reason: Reason) -> Result<()> {
        use LifecycleState::*;
        if self.runs[i].state == Destroyed {
            return Ok(());
        }
        // Never let a failed checkpoint, transport, broker or witness prevent
        // local destruction. Keep the first error visible to the operator.
        let mut durable = Ok(());
        if self.runs[i].termination.is_none() {
            self.runs[i].termination = Some(Termination {
                reason,
                requested_at: Utc::now(),
            });
            self.runs[i].state = Quarantined;
            durable = self.save();
        }
        if !self.runs[i].transport_closed && self.broker.close_transport(&self.runs[i]).is_ok() {
            self.runs[i].transport_closed = true;
            self.runs[i].state = TransportClosed;
            durable = durable.and(self.save());
        }
        if !self.runs[i].grant_revoked {
            self.runs[i].grant_revoked = self.broker.revoke(&self.runs[i]).is_ok();
        }
        let confirmed = self.runs[i].transport_closed && self.runs[i].grant_revoked;
        if !confirmed {
            self.runs[i].state = UnconfirmedRevocation;
        } else if self.runs[i].state != TerminationRecorded {
            // An earlier unconfirmed attempt may already have been witnessed
            // and killed locally. Confirmation is a separate durable event.
            self.runs[i].pending_witness = true;
            self.runs[i].state = GrantRevoked;
            durable = durable.and(self.save());
        }
        if !self.runs[i].locally_destroyed && self.runs[i].state != TerminationRecorded {
            self.runs[i].pending_witness = true;
        }
        if confirmed {
            self.runs[i].state = TerminationRecorded;
        }
        // Local outbox first. A witness timeout cannot delay the kill.
        durable = durable.and(self.save());
        if !self.runs[i].locally_destroyed {
            self.terminator.terminate(&self.runs[i])?;
            self.runs[i].locally_destroyed = true;
        }
        if confirmed {
            self.runs[i].state = Destroyed;
        }
        durable = durable.and(self.save());
        self.flush_witness(i)?;
        durable?;
        ensure!(confirmed, "unconfirmed revocation; reconciliation required");
        Ok(())
    }

    fn flush_witness(&mut self, i: usize) -> Result<()> {
        if self.runs[i].pending_witness && self.witness.record_termination(&self.runs[i]).is_ok() {
            self.runs[i].pending_witness = false;
            self.save()?;
        }
        Ok(())
    }

    pub fn reconcile(&mut self, name: &str) -> Result<()> {
        for i in 0..self.runs.len() {
            if self.runs[i].instance_name != name {
                continue;
            }
            match self.runs[i].state {
                LifecycleState::Active => continue,
                LifecycleState::Destroyed => self.flush_witness(i)?,
                _ => self.finish(i, Reason::StartupFailed)?,
            }
        }
        ensure!(
            !self
                .runs
                .iter()
                .any(|r| r.instance_name == name && r.pending_witness),
            "termination witness pending"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_requires_effective_owner() -> Result<()> {
        let path = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        fs::remove_file(path)?;
        let meta = file.metadata()?;
        assert!(secure_registry(&meta, meta.uid()));
        assert!(!secure_registry(&meta, meta.uid() ^ 1));
        Ok(())
    }
}
