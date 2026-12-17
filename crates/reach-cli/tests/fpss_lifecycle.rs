use anyhow::{Result, ensure};
use chrono::{Duration, Utc};
use reach_cli::fpss::*;
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

const NAME: &str = "synthetic";

struct Fixture {
    dir: PathBuf,
    authority: RefCell<ManifestAuthority>,
    events: RefCell<Vec<String>>,
    grants: RefCell<HashSet<String>>,
    witness_down: Cell<bool>,
    witnessed: RefCell<Vec<LifecycleState>>,
    broker_down: Cell<bool>,
    lose_registration_response: Cell<bool>,
    fail_kill: Cell<bool>,
}

impl Fixture {
    fn new() -> Self {
        Self {
            dir: std::env::temp_dir().join(format!("fpss-{}", uuid::Uuid::new_v4())),
            authority: RefCell::new(ManifestAuthority {
                task_id: "task".into(),
                task_version: "v1".into(),
                lease_id: "lease".into(),
                authority_epoch: 7,
            }),
            events: RefCell::default(),
            grants: RefCell::default(),
            witness_down: Cell::default(),
            witnessed: RefCell::default(),
            broker_down: Cell::default(),
            lose_registration_response: Cell::default(),
            fail_kill: Cell::default(),
        }
    }

    fn open(&self) -> FpssLifecycleRegistry<'_> {
        FpssLifecycleRegistry::open(&self.dir, self, self, self, self).unwrap()
    }

    fn inputs(&self, id: &str) -> (ExecutionSpec, RunEnvelope, ExpectedWorkManifest) {
        let spec = ExecutionSpec {
            instance_name: NAME.into(),
            containment_evidence_ref: format!("sha256:{}", "a".repeat(64)),
            manifest_authority: self.authority.borrow().clone(),
        };
        let now = Utc::now() - Duration::seconds(5);
        let envelope = RunEnvelope {
            claims: RunClaims {
                iss: "synthetic-issuer".into(),
                kid: "synthetic-key-id".into(),
                run_id: id.into(),
                tenant_id: "internal".into(),
                principal: "fixture".into(),
                model: Model {
                    provider: "fixture".into(),
                    name: "fixture".into(),
                    version: "v1".into(),
                },
                spec_hash: spec.spec_hash().unwrap(),
                allowed_tools: vec!["synthetic.read".into()],
                side_effect_class: "read".into(),
                iat: now.to_rfc3339(),
                exp: (now + Duration::seconds(1800)).to_rfc3339(),
                jti: format!("jti-{id}"),
            },
            sig: "synthetic-signature".into(),
        };
        let work = ExpectedWorkManifest {
            spec_hash: envelope.claims.spec_hash.clone(),
            run_id: id.into(),
            manifest_authority: spec.manifest_authority.clone(),
            witness_ack_ref: format!("ack-{id}"),
        };
        (spec, envelope, work)
    }

    fn admit(&self, registry: &mut FpssLifecycleRegistry<'_>, id: &str) -> Result<()> {
        let (s, e, w) = self.inputs(id);
        registry.admit_and_register(&format!("instance-{id}"), &s, &e, &w)
    }

    fn event(&self, op: &str, run: &RunRecord) {
        self.events
            .borrow_mut()
            .push(format!("{op}-{}", run.run_id));
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl BrokerLifecycleClient for Fixture {
    fn verify(&self, e: &RunEnvelope, _: &RunRecord) -> Result<()> {
        ensure!(e.sig == "synthetic-signature");
        Ok(())
    }

    fn register(
        &self,
        _: &RunEnvelope,
        _: &ExpectedWorkManifest,
        _: &ExecutionSpec,
        run: &RunRecord,
    ) -> Result<()> {
        assert_eq!(run.state, LifecycleState::Pending);
        self.event("register", run);
        assert!(self.grants.borrow_mut().insert(run.run_id.clone()));
        ensure!(!self.lose_registration_response.get());
        Ok(())
    }

    fn close_transport(&self, run: &RunRecord) -> Result<()> {
        assert_eq!(run.state, LifecycleState::Quarantined);
        self.event("close", run);
        Ok(())
    }

    fn revoke(&self, run: &RunRecord) -> Result<()> {
        self.event("revoke", run);
        ensure!(!self.broker_down.get());
        self.grants.borrow_mut().remove(&run.run_id);
        Ok(())
    }
}

impl WitnessRecorder for Fixture {
    fn verify_ack(&self, work: &ExpectedWorkManifest, run: &RunRecord) -> Result<()> {
        ensure!(!self.witness_down.get() && work.witness_ack_ref == format!("ack-{}", run.run_id));
        Ok(())
    }

    fn record_termination(&self, run: &RunRecord) -> Result<()> {
        self.event("witness", run);
        ensure!(!self.witness_down.get());
        self.witnessed.borrow_mut().push(run.state);
        Ok(())
    }
}

impl ManifestAuthorityChecker for Fixture {
    fn current(&self, _: &RunRecord) -> Result<ManifestAuthority> {
        Ok(self.authority.borrow().clone())
    }
}

impl InstanceTerminator for Fixture {
    fn terminate(&self, run: &RunRecord) -> Result<()> {
        let disk: Vec<RunRecord> =
            serde_json::from_slice(&fs::read(self.dir.join("registry.json"))?)?;
        let saved = disk.iter().find(|r| r.run_id == run.run_id).unwrap();
        assert!(saved.pending_witness && saved.termination.is_some());
        assert!(matches!(
            saved.state,
            LifecycleState::TerminationRecorded | LifecycleState::UnconfirmedRevocation
        ));
        self.event("kill", run);
        ensure!(!self.fail_kill.get());
        Ok(())
    }
}

#[test]
fn spawn_issues_unique_run_and_jti() -> Result<()> {
    let f = Fixture::new();
    {
        let mut reg = f.open();
        f.admit(&mut reg, "one")?;
        assert_eq!(reg.latest(NAME).unwrap().state, LifecycleState::Active);
        reg.revoke_and_terminate(NAME, Reason::Destroy)?;
    }
    let mut reg = f.open();
    let (s, mut e, w) = f.inputs("two");
    e.claims.jti = "jti-one".into();
    assert!(reg.admit_and_register("new", &s, &e, &w).is_err());
    let (s, mut e, w) = f.inputs("one");
    e.claims.jti = "fresh".into();
    assert!(reg.admit_and_register("new", &s, &e, &w).is_err());
    f.admit(&mut reg, "two")?;
    assert_ne!(
        reg.records()[0].transport_binding,
        reg.records()[1].transport_binding
    );
    assert_eq!(fs::metadata(&f.dir)?.permissions().mode() & 0o777, 0o700);
    let path = f.dir.join("registry.json");
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    assert!(!fs::read_to_string(path)?.contains("synthetic-signature"));
    Ok(())
}

fn replacement(reason: Reason) -> Result<()> {
    let f = Fixture::new();
    let mut reg = f.open();
    f.admit(&mut reg, "one")?;
    assert!(f.admit(&mut reg, "two").is_err());
    let (s, e, w) = f.inputs("two");
    reg.replace_or_reset(reason, "instance-two", &s, &e, &w)?;
    assert_eq!(
        reg.records()[0].termination.as_ref().unwrap().reason,
        reason
    );
    assert_eq!(
        *f.events.borrow(),
        [
            "register-one",
            "close-one",
            "revoke-one",
            "kill-one",
            "witness-one",
            "register-two"
        ]
    );
    assert_eq!(*f.grants.borrow(), HashSet::from(["two".into()]));
    Ok(())
}

#[test]
fn reset_revokes_before_replacement() -> Result<()> {
    replacement(Reason::Reset)
}

#[test]
fn same_name_replacement_revokes_previous_run() -> Result<()> {
    replacement(Reason::Replacement)
}

#[test]
fn failed_spawn_closes_grant() -> Result<()> {
    for lost in [false, true] {
        let f = Fixture::new();
        let mut reg = f.open();
        f.lose_registration_response.set(lost);
        if lost {
            assert!(f.admit(&mut reg, "one").is_err());
        } else {
            f.admit(&mut reg, "one")?;
            reg.handle_failed_spawn(NAME)?;
        }
        reg.handle_failed_spawn(NAME)?;
        let run = reg.latest(NAME).unwrap();
        assert_eq!(
            run.termination.as_ref().unwrap().reason,
            Reason::StartupFailed
        );
        assert_eq!(run.state, LifecycleState::Destroyed);
        assert!(f.grants.borrow().is_empty());
        assert_eq!(f.events.borrow().len(), 5);
    }
    Ok(())
}

#[test]
fn kill_survives_witness_outage() -> Result<()> {
    let f = Fixture::new();
    {
        let mut reg = f.open();
        f.admit(&mut reg, "one")?;
        f.witness_down.set(true);
        reg.revoke_and_terminate(NAME, Reason::Cancelled)?;
    }
    let mut reg = f.open();
    let r = reg.latest(NAME).unwrap();
    assert_eq!(r.state, LifecycleState::Destroyed);
    assert!(r.locally_destroyed && r.pending_witness);
    assert!(f.grants.borrow().is_empty());
    assert!(reg.reconcile(NAME).is_err());
    f.witness_down.set(false);
    f.admit(&mut reg, "two")?;
    reg.reconcile(NAME)?;
    assert!(!reg.records()[0].pending_witness);
    assert_eq!(reg.records()[1].state, LifecycleState::Active);
    Ok(())
}

#[test]
fn unconfirmed_revocation_blocks_replacement() -> Result<()> {
    let f = Fixture::new();
    {
        let mut reg = f.open();
        f.admit(&mut reg, "one")?;
        f.broker_down.set(true);
        assert!(reg.revoke_and_terminate(NAME, Reason::Reset).is_err());
    }
    let mut reg = f.open();
    let r = reg.latest(NAME).unwrap();
    assert_eq!(r.state, LifecycleState::UnconfirmedRevocation);
    assert!(r.locally_destroyed);
    assert!(reg.reconcile(NAME).is_err());
    f.broker_down.set(false);
    assert!(f.admit(&mut reg, "two").is_err());
    let (s, e, w) = f.inputs("two");
    assert!(
        reg.replace_or_reset(Reason::Reset, "new", &s, &e, &w)
            .is_err()
    );
    reg.reconcile(NAME)?;
    assert!(f.grants.borrow().is_empty());
    assert_eq!(
        f.events
            .borrow()
            .iter()
            .filter(|s| *s == "kill-one")
            .count(),
        1
    );
    f.admit(&mut reg, "two")
}

#[test]
fn manifest_lease_change_invalidates_authority() -> Result<()> {
    for field in 0..4 {
        let f = Fixture::new();
        let mut reg = f.open();
        f.admit(&mut reg, "one")?;
        reg.verify_live_authority("one")?;
        match field {
            0 => f.authority.borrow_mut().lease_id = "other".into(),
            1 => f.authority.borrow_mut().authority_epoch += 1,
            2 => f.authority.borrow_mut().task_id = "other".into(),
            _ => f.authority.borrow_mut().task_version = "v2".into(),
        }
        assert!(reg.verify_live_authority("one").is_err());
        assert!(f.grants.borrow().is_empty());
        assert_eq!(
            reg.latest(NAME)
                .unwrap()
                .termination
                .as_ref()
                .unwrap()
                .reason,
            Reason::AuthorityWithdrawn
        );
    }
    Ok(())
}

#[test]
fn envelope_denies_unknown_fields_and_excess_lifetime() -> Result<()> {
    let f = Fixture::new();
    let (s, mut e, w) = f.inputs("one");
    let mut reg = f.open();
    for key in ["task_id", "lease_id", "authority_epoch", "task_version"] {
        let mut invalid = serde_json::to_value(&e)?;
        invalid["claims"][key] = "extra".into();
        assert!(serde_json::from_value::<RunEnvelope>(invalid).is_err());
    }
    let issued = e.claims.iat.parse::<chrono::DateTime<Utc>>()?;
    e.claims.exp = (issued + Duration::seconds(1801)).to_rfc3339();
    assert!(reg.admit_and_register("id", &s, &e, &w).is_err());
    e.claims.exp = (issued + Duration::seconds(1)).to_rfc3339();
    assert!(reg.admit_and_register("id", &s, &e, &w).is_err());
    assert!(reg.records().is_empty());
    Ok(())
}

#[test]
fn admission_checks_ack_spec_signature_and_live_authority() {
    let f = Fixture::new();
    let mut reg = f.open();
    let (mut s, mut e, mut w) = f.inputs("one");
    // Independent canonical JSON fixture, including all four authority fields.
    assert_eq!(
        e.claims.spec_hash,
        "sha256:d2506af3c89027f439b792ae8a13e97080a7b4030bde621c104243b016b81d37"
    );
    w.witness_ack_ref = "wrong".into();
    assert!(reg.admit_and_register("id", &s, &e, &w).is_err());
    w.witness_ack_ref = "ack-one".into();
    e.sig = "invalid".into();
    assert!(reg.admit_and_register("id", &s, &e, &w).is_err());
    e.sig = "synthetic-signature".into();
    f.authority.borrow_mut().authority_epoch += 1;
    assert!(reg.admit_and_register("id", &s, &e, &w).is_err());
    s.manifest_authority = f.authority.borrow().clone();
    w.manifest_authority = s.manifest_authority.clone();
    assert!(reg.admit_and_register("id", &s, &e, &w).is_err());
    assert!(reg.records().is_empty());
}

#[test]
fn interrupted_kill_resumes_without_reissuing_revocation() -> Result<()> {
    let f = Fixture::new();
    {
        let mut reg = f.open();
        f.admit(&mut reg, "one")?;
        f.fail_kill.set(true);
        assert!(reg.revoke_and_terminate(NAME, Reason::Destroy).is_err());
    }
    let mut reg = f.open();
    assert!(f.admit(&mut reg, "two").is_err());
    f.fail_kill.set(false);
    reg.reconcile(NAME)?;
    assert_eq!(
        *f.events.borrow(),
        [
            "register-one",
            "close-one",
            "revoke-one",
            "kill-one",
            "kill-one",
            "witness-one"
        ]
    );
    Ok(())
}

#[test]
fn strict_cli_guards_precede_docker() {
    for args in [
        vec!["create"],
        vec!["recreate", NAME],
        vec!["destroy", NAME],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_reach"))
            .args(args)
            .env_clear()
            .env("REACH_EXECUTION_PROFILE", "fpss-tier1")
            .output()
            .unwrap();
        assert!(!out.status.success());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("pre-start lifecycle admission")
                || err.contains("missing REACH_FPSS_STATE_DIR"),
            "{err}"
        );
    }
}

#[test]
fn cli_reconciles_after_host_adapter_outage() -> Result<()> {
    let f = Fixture::new();
    let (spec, envelope, work) = f.inputs("one");
    fs::create_dir(&f.dir)?;
    let adapter = f.dir.join("adapter");
    let docker = f.dir.join("docker");
    fs::write(
        &adapter,
        r#"#!/bin/sh
read -r request || test -n "$request" || exit 1
case "$1" in
  authority) echo '{"task_id":"task","task_version":"v1","lease_id":"lease","authority_epoch":7}' ;;
  verify|verify-ack|register|close-transport|revoke|record-termination) echo '{"confirmed":true}' ;;
  *) exit 1 ;;
esac
"#,
    )?;
    fs::write(&docker, "#!/bin/sh\necho \"$*\" >> \"$CALLS\"\n")?;
    for path in [&adapter, &docker] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    fs::write(f.dir.join("input"), serde_json::to_vec(&envelope)?)?;
    fs::write(f.dir.join("work"), serde_json::to_vec(&work)?)?;
    let reach = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_reach"));
        cmd.env_clear()
            .env("PATH", &f.dir)
            .env("CALLS", f.dir.join("calls"))
            .env("REACH_EXECUTION_PROFILE", "fpss-tier1")
            .env("REACH_FPSS_HOST_ADAPTER", &adapter)
            .env("REACH_FPSS_STATE_DIR", f.dir.join("state"))
            .env("REACH_FPSS_RUN_ENVELOPE_FILE", f.dir.join("input"))
            .env("REACH_FPSS_WORK_MANIFEST_FILE", f.dir.join("work"));
        cmd
    };
    let id = "a".repeat(64);
    let register = reach()
        .args([
            "fpss",
            "register",
            NAME,
            &id,
            &spec.containment_evidence_ref,
        ])
        .output()?;
    assert!(register.status.success(), "{register:?}");
    let revoke = reach()
        .env_remove("REACH_FPSS_HOST_ADAPTER")
        .args(["destroy", NAME])
        .output()?;
    assert!(!revoke.status.success());
    let status = || -> Result<serde_json::Value> {
        let output = reach().args(["fpss", "status", NAME]).output()?;
        Ok(serde_json::from_slice(&output.stdout)?)
    };
    let pending = status()?;
    assert_eq!(pending["state"], "UnconfirmedRevocation");
    assert_eq!(pending["pending_witness"], true);
    assert_eq!(pending["locally_destroyed"], true);
    assert!(
        reach()
            .args(["fpss", "reconcile", NAME])
            .status()?
            .success()
    );
    let done = status()?;
    assert_eq!(done["state"], "Destroyed");
    assert_eq!(done["pending_witness"], false);
    assert_eq!(
        fs::read_to_string(f.dir.join("calls"))?,
        format!("rm -f {id}\n")
    );
    Ok(())
}

#[test]
fn rejected_replacements_leave_active_grant_untouched() -> Result<()> {
    for reason in [Reason::Reset, Reason::Replacement] {
        let f = Fixture::new();
        let mut reg = f.open();
        f.admit(&mut reg, "one")?;
        let (s, mut e, mut w) = f.inputs("two");
        e.sig = "bad".into();
        assert!(reg.replace_or_reset(reason, "new", &s, &e, &w).is_err());
        e.sig = "synthetic-signature".into();
        w.witness_ack_ref = "bad".into();
        assert!(reg.replace_or_reset(reason, "new", &s, &e, &w).is_err());
        let (s, mut e, w) = f.inputs("two");
        e.claims.jti = "jti-one".into();
        assert!(reg.replace_or_reset(reason, "new", &s, &e, &w).is_err());
        let (s, e, w) = f.inputs("one");
        assert!(reg.replace_or_reset(reason, "new", &s, &e, &w).is_err());
        assert_eq!(reg.latest(NAME).unwrap().state, LifecycleState::Active);
        assert_eq!(*f.events.borrow(), ["register-one"]);
        assert_eq!(*f.grants.borrow(), HashSet::from(["one".into()]));
    }
    Ok(())
}

#[test]
fn reconciliation_witnesses_confirmation_after_unconfirmed_delivery() -> Result<()> {
    let f = Fixture::new();
    {
        let mut reg = f.open();
        f.admit(&mut reg, "one")?;
        f.broker_down.set(true);
        assert!(reg.revoke_and_terminate(NAME, Reason::Destroy).is_err());
        assert!(!reg.latest(NAME).unwrap().pending_witness);
        assert_eq!(
            *f.witnessed.borrow(),
            [LifecycleState::UnconfirmedRevocation]
        );
        f.broker_down.set(false);
        f.witness_down.set(true);
        assert!(reg.reconcile(NAME).is_err());
    }
    let mut reg = f.open();
    assert!(reg.latest(NAME).unwrap().pending_witness);
    f.witness_down.set(false);
    reg.reconcile(NAME)?;
    reg.reconcile(NAME)?;
    assert_eq!(
        *f.witnessed.borrow(),
        [
            LifecycleState::UnconfirmedRevocation,
            LifecycleState::Destroyed
        ]
    );
    assert!(!reg.latest(NAME).unwrap().pending_witness);
    Ok(())
}

#[test]
fn launcher_replay_cleans_up_only_the_staged_container() -> Result<()> {
    use reach_secrets::evidence::canonical_hash;
    use serde_json::{Value, json};

    let f = Fixture::new();
    let active = "a".repeat(64);
    let staged = "b".repeat(64);
    let chain: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/fpss/witnessed-bundle.json"
    ))?;
    let report = &chain[1]["evidence_bundle"]["containment"];
    let mut policy: Value =
        serde_json::from_str(include_str!("../../../config/fpss/edge-policy.json"))?;
    policy["approved_evidence_digests"] = json!([canonical_hash(report)]);
    let (mut spec, mut envelope, mut work) = f.inputs("one");
    spec.containment_evidence_ref = canonical_hash(report);
    envelope.claims.spec_hash = spec.spec_hash()?;
    work.spec_hash = spec.spec_hash()?;
    f.open()
        .admit_and_register(&active, &spec, &envelope, &work)?;
    fs::write(f.dir.join("policy"), serde_json::to_vec(&policy)?)?;
    fs::write(f.dir.join("report"), serde_json::to_vec(report)?)?;
    fs::write(f.dir.join("input"), serde_json::to_vec(&envelope)?)?;
    fs::write(f.dir.join("work"), serde_json::to_vec(&work)?)?;
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_reach"), f.dir.join("reach"))?;
    let docker = f.dir.join("docker");
    fs::write(
        &docker,
        r#"#!/bin/sh
case "$1" in
  image) echo "$REACH_FPSS_DIGEST" ;;
  create) echo "$STAGED" ;;
  *) echo "$*" >> "$CALLS" ;;
esac
"#,
    )?;
    fs::set_permissions(&docker, fs::Permissions::from_mode(0o700))?;
    for cmd in ["spawn", "reset"] {
        fs::write(f.dir.join("calls"), "")?;
        let output = Command::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../scripts/microvm.sh"
        ))
        .args([cmd, NAME])
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", f.dir.display()))
        .env("CALLS", f.dir.join("calls"))
        .env("STAGED", &staged)
        .env("MICROVM_MODE", "docker")
        .env("REACH_EXECUTION_PROFILE", "fpss-tier1")
        .env("REACH_FPSS_DIGEST", report["digest"].as_str().unwrap())
        .env("REACH_FPSS_POLICY_FILE", f.dir.join("policy"))
        .env("REACH_FPSS_EGRESS_EVIDENCE", f.dir.join("report"))
        .env("REACH_FPSS_STATE_DIR", &f.dir)
        .env("REACH_FPSS_RUN_ENVELOPE_FILE", f.dir.join("input"))
        .env("REACH_FPSS_WORK_MANIFEST_FILE", f.dir.join("work"))
        .output()?;
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("replayed run"),
            "{output:?}"
        );
        assert_eq!(
            fs::read_to_string(f.dir.join("calls"))?,
            format!("rm -f {staged}\n")
        );
        let reg = f.open();
        assert_eq!(reg.latest(NAME).unwrap().instance_id, active);
        assert_eq!(reg.latest(NAME).unwrap().state, LifecycleState::Active);
    }
    Ok(())
}
