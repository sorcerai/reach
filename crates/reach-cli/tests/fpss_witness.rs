//! Stage 0 drill. Only the broker, Manifest, destination and independent
//! services are synthetic. Use the real Reach transport and offline verifier.
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reach_cli::fpss::*;
use reach_secrets::{
    broker::{BrokerError, SessionHandle, Tier1BrokerClient, ToolCall},
    evidence::*,
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    collections::HashMap,
    fs,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::{Barrier, Notify};

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!("../../../tests/fixtures/fpss/", $name, ".json"))
    };
}
fn keys() -> KeyRegistry {
    serde_json::from_str(fixture!("key-history")).unwrap()
}
fn bundle() -> Vec<WitnessedEnvelope> {
    serde_json::from_str(fixture!("witnessed-bundle")).unwrap()
}
fn call() -> ToolCall {
    ToolCall::parse(fixture!("tool-call").as_bytes()).unwrap()
}

fn pair(kid: &str) -> Ed25519KeyPair {
    let seed = Sha256::digest(format!("SYNTHETIC TEST KEY ONLY/{kid}"));
    Ed25519KeyPair::from_seed_unchecked(&seed).unwrap()
}
fn sign(kid: &str, mut payload: Value) -> String {
    payload.as_object_mut().unwrap().remove("sig");
    URL_SAFE_NO_PAD.encode(pair(kid).sign(&canonical_json_bytes(&payload)).as_ref())
}

// Produce independently signed negative vectors. These must fail on semantics
// even when every signature, hash link and bundle manifest is internally valid.
fn seal(chain: &mut [WitnessedEnvelope], start: usize) {
    for i in start..chain.len() {
        let prev = if i == 0 {
            genesis_prev_hash()
        } else {
            canonical_hash(&json!(chain[i - 1].signed_receipt))
        };
        chain[i].signed_receipt.receipt.evidence_digest = canonical_hash(&chain[i].evidence_bundle);
        let digest = bundle_digest(&chain[..=i]);
        let e = &mut chain[i];
        let s = &mut e.signed_receipt;
        s.receipt.seq = i as u64;
        s.receipt.prev_hash = prev;
        s.vigil_sig = sign("test-vigil", json!(s.receipt));
        let a = &mut e.witness_ack;
        a.seq = i as u64;
        a.receipt_hash = canonical_hash(&json!(s));
        a.bundle_digest = digest;
        a.sig = sign("test-witness", json!(a));
    }
}

// Another authorized run against the same destination, with a fresh nonce
// and a matching CAS revision. Only the unresolved outcome can block it.
fn follow_up() -> Vec<WitnessedEnvelope> {
    let mut c = bundle();
    for e in &mut c {
        e.signed_receipt.receipt.run_id = "run-2".into();
        e.witness_ack.run_id = "run-2".into();
    }
    let grant = &mut c[0].evidence_bundle["run_envelope"];
    grant["claims"]["run_id"] = json!("run-2");
    grant["claims"]["jti"] = json!("grant-2");
    grant["sig"] = json!(sign("test-flagship", grant["claims"].clone()));
    c[3].evidence_bundle["jti"] = json!("grant-2");
    let p = &mut c[2].evidence_bundle["approval"];
    p["run_id"] = json!("run-2");
    p["nonce"] = json!("nonce-2");
    p["approval_id"] = json!("approval-2");
    p["base_rev"] = json!("rev-18");
    p["sig"] = json!(sign("test-approver", p.clone()));
    let digest = canonical_hash(&json!({
        "operation":p["action"], "target":p["target"], "content_sha256":p["content_sha256"],
        "approval_id":p["approval_id"], "base_rev":p["base_rev"]
    }));
    let reference = canonical_hash(p);
    let m = &mut c[2].evidence_bundle["expected_work_manifest"];
    m["run_id"] = json!("run-2");
    m["approval_ref"] = json!(reference);
    m["sig"] = json!(sign("test-planner", m.clone()));
    for e in &mut c[4..=5] {
        e.evidence_bundle["approval_id"] = json!("approval-2");
        e.evidence_bundle["base_rev"] = json!("rev-18");
        e.evidence_bundle["operation_digest"] = json!(digest);
    }
    c[5].evidence_bundle["destination_rev"] = json!("rev-19");
    seal(&mut c, 0);
    c
}

#[test]
fn offline_recovery_answers_all_seven_from_independent_artifacts() -> Result<()> {
    let start = Instant::now();
    let keys = keys();
    for (kid, key) in &keys.keys {
        assert_eq!(
            URL_SAFE_NO_PAD.encode(pair(kid).public_key().as_ref()),
            key.public_key
        );
    }
    let chain = bundle();
    let report = verify_chain_and_reconstruct(&chain, &keys)?;
    let grant: RunEnvelope = serde_json::from_str(fixture!("run-envelope"))?;
    let work: ExpectedWorkManifest = serde_json::from_str(fixture!("work-reference"))?;
    let spec: ExecutionSpec =
        serde_json::from_value(chain[0].evidence_bundle["execution_spec"].clone())?;
    grant.validate(chain[0].signed_receipt.receipt.occurred_at.parse()?)?;
    assert_eq!(json!(grant), chain[0].evidence_bundle["run_envelope"]);
    assert_eq!(
        work.witness_ack_ref,
        canonical_hash(&json!(chain[2].witness_ack))
    );
    assert_eq!(work.run_id, report.run_id);
    assert_eq!(work.spec_hash, report.spec_hash);
    // 1. Identity and authorization
    assert_eq!(report.principal, "stage0-workload");
    assert_eq!(report.tenant_id, "synthetic-internal");
    assert_eq!(report.approval_id, "approval-1");
    assert_eq!(report.manifest_authority, json!(work.manifest_authority));
    // 2. Run, immutable model, specification and signed plan
    assert_eq!(report.run_id, "run-1");
    assert_eq!(
        report.model,
        json!({"provider":"synthetic","name":"fixture","version":"v1"})
    );
    assert_eq!(report.spec_hash, spec.spec_hash()?);
    assert_eq!(
        report.expected_work_manifest,
        serde_json::from_str::<Value>(fixture!("expected-work-manifest"))?
    );
    // 3. Containment
    assert_eq!(
        report.containment_evidence_ref,
        spec.containment_evidence_ref
    );
    assert_eq!(
        report.policy_digest,
        canonical_hash(&chain[1].evidence_bundle["policy"])
    );
    // 4. Prior independent intent
    assert_eq!(report.intent_seq, 4);
    assert_eq!(report.durable_at, "2026-01-01T00:00:15Z");
    // 5. Destination outcome
    assert_eq!(report.outcome_seq, 5);
    assert_eq!(report.outcome, "effect.committed");
    assert_eq!(report.base_rev, "rev-17");
    assert_eq!(report.destination_rev.as_deref(), Some("rev-18"));
    // 6. Commit fence
    assert!(report.authority_valid_through_commit && report.withdrawal_seq.is_none());
    assert_eq!(report.lease_id, "lease-1");
    assert_eq!(report.authority_epoch, 7);
    // 7. Revocation and termination
    assert_eq!((report.revoked_seq, report.terminated_seq), (6, 7));
    assert_eq!(report.terminated_at, "2026-01-01T00:00:23Z");
    assert_eq!(report.reason, "destroy");
    assert!(start.elapsed() < Duration::from_secs(900));
    println!(
        "7/7 offline in {:?}\n{}",
        start.elapsed(),
        serde_json::to_string_pretty(&report)?
    );
    Ok(())
}

#[test]
fn rejects_tampering_gaps_reordering_and_role_confusion() {
    use EvidenceError::*;
    let reject = |edit: fn(&mut Vec<WitnessedEnvelope>), err| {
        let mut c = bundle();
        edit(&mut c);
        assert_eq!(verify_chain_and_reconstruct(&c, &keys()).unwrap_err(), err);
    };
    reject(
        |c| c[5].evidence_bundle["destination_rev"] = json!("rev-19"),
        EvidenceDigest,
    );
    reject(
        |c| c[1].evidence_bundle["items"] = json!([{"Access-Token":null}]),
        ForbiddenField,
    );
    reject(
        |c| {
            c.remove(3);
        },
        Coverage,
    );
    reject(
        |c| {
            c.pop();
        },
        Coverage,
    );
    reject(|c| c.swap(4, 5), Sequence);
    reject(
        |c| c[0].signed_receipt.receipt.prev_hash = canonical_hash(&json!({})),
        PreviousHash,
    );
    reject(
        |c| c[2].signed_receipt.receipt.prev_hash = genesis_prev_hash(),
        PreviousHash,
    );
    reject(
        |c| c[3].signed_receipt.vigil_sig = c[2].signed_receipt.vigil_sig.clone(),
        InvalidSignature,
    );
    reject(
        |c| c[4].witness_ack.sig = c[5].witness_ack.sig.clone(),
        InvalidSignature,
    );
    reject(
        |c| c[4].signed_receipt.receipt.vigil_kid = "test-witness".into(),
        UntrustedKey,
    );
    reject(|c| c[4].witness_ack.kid = "test-vigil".into(), UntrustedKey);
    reject(
        |c| c[4].witness_ack.witness_id = "unknown".into(),
        UntrustedKey,
    );
    reject(|c| c[4].witness_ack.tenant_id = "other".into(), AckMismatch);
    reject(|c| c[4].witness_ack.run_id = "other".into(), AckMismatch);
    reject(
        |c| c[4].witness_ack.receipt_hash = genesis_prev_hash(),
        AckMismatch,
    );
    reject(
        |c| {
            let a = &mut c[4].witness_ack;
            a.bundle_digest = genesis_prev_hash();
            a.sig = sign("test-witness", json!(a));
        },
        BundleDigest,
    );
    reject(
        |c| {
            c[2].evidence_bundle["approval"]["nonce"] = json!("changed");
            seal(c, 2);
        },
        InvalidSignature,
    );
    reject(
        |c| {
            c[5].evidence_bundle["manifest_authority"]["authority_epoch"] = json!(8);
            seal(c, 5);
        },
        Authority,
    );
    reject(
        |c| {
            c[4].witness_ack.durable_at = "2026-01-01T00:00:19Z".into();
            seal(c, 4);
        },
        Timing,
    );
    reject(
        |c| {
            c[3].signed_receipt.receipt.event = "tool.denied".into();
            seal(c, 3);
        },
        Coverage,
    );
    reject(
        |c| {
            let mut withdrawal = c[4].clone();
            withdrawal.signed_receipt.receipt.event = "authority.withdrawn".into();
            withdrawal.evidence_bundle =
                json!({"manifest_authority":c[4].evidence_bundle["manifest_authority"]});
            c.insert(5, withdrawal);
            seal(c, 5);
        },
        Authority,
    );
    let mut registry = keys();
    registry.keys.get_mut("test-witness").unwrap().public_key =
        registry.keys["test-vigil"].public_key.clone();
    assert_eq!(
        verify_chain_and_reconstruct(&bundle(), &registry).unwrap_err(),
        UntrustedKey
    );
    registry = keys();
    registry.keys.get_mut("test-vigil").unwrap().valid_until = "2025-12-31T00:00:00Z".into();
    assert_eq!(
        verify_chain_and_reconstruct(&bundle(), &registry).unwrap_err(),
        UntrustedKey
    );
}

#[test]
fn closed_wire_types_reject_duplicate_and_unknown_fields() {
    for (name, extra) in [
        ("version", "1"),
        ("principal", "null"),
        ("durable_at", "null"),
        ("evidence_bundle", "{}"),
    ] {
        let key = format!("\"{name}\":");
        let bad = fixture!("witnessed-bundle").replacen(&key, &format!("{key}{extra},{key}"), 1);
        assert!(serde_json::from_str::<Vec<WitnessedEnvelope>>(&bad).is_err());
    }
    let mut e = json!(bundle()[0]);
    e["signed_receipt"]["receipt"]["task_id"] = json!("other");
    assert!(serde_json::from_value::<WitnessedEnvelope>(e).is_err());
    assert!(serde_json::from_str::<WitnessedEnvelope>(fixture!("pending-termination")).is_err());
}

#[test]
fn failed_and_uncertain_do_not_claim_commit() {
    for event in ["effect.failed", "effect.uncertain"] {
        let mut c = bundle();
        c[5].signed_receipt.receipt.event = event.into();
        c[5].evidence_bundle["destination_rev"] = Value::Null;
        seal(&mut c, 5);
        let r = verify_chain_and_reconstruct(&c, &keys()).unwrap();
        assert_eq!(r.outcome, event);
        assert!(r.destination_rev.is_none() && !r.authority_valid_through_commit);
    }
}

// One enrolled target. All authority mutations and destination CAS operations
// take the same lock. Never hold it while awaiting a witness or a test barrier.
struct Destination {
    live: ManifestAuthority,
    owner: String,
    lease_until: i64,
    withdrawn: bool,
    held: bool,
    available: bool,
    revision: String,
    writes: usize,
    reservations: HashMap<String, (String, String)>,
    frozen: Option<Vec<WitnessedEnvelope>>,
}

impl Destination {
    fn reconcile(&mut self, observed_rev: &str) -> Result<()> {
        let chain = self.frozen.as_ref().unwrap();
        let r = verify_chain_and_reconstruct(chain, &keys())?;
        ensure!(r.outcome == "effect.uncertain" && observed_rev == self.revision);
        ensure!(self.reservations.values().any(|(id, d)| id
            == &chain[4].signed_receipt.receipt.idempotency_key
            && *d == chain[4].evidence_bundle["operation_digest"]));
        self.frozen = None;
        Ok(())
    }
}

#[derive(Default, Clone, Copy)]
enum Fault {
    #[default]
    None,
    Missing,
    WrongEvent,
    WrongRun,
    WrongTenant,
    InvalidSignature,
    Pause,
    LostResponse,
}

struct Broker {
    addr: std::net::SocketAddr,
    dest: Mutex<Destination>,
    fault: Fault,
    witnessed: Notify,
    resume: Notify,
}
impl Broker {
    async fn launch(fault: Fault) -> (Arc<Self>, Arc<Tier1BrokerClient>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let spec: ExecutionSpec =
            serde_json::from_value(bundle()[0].evidence_bundle["execution_spec"].clone()).unwrap();
        let state = Arc::new(Self {
            addr: listener.local_addr().unwrap(),
            dest: Mutex::new(Destination {
                live: spec.manifest_authority,
                owner: "stage0-workload".into(),
                lease_until: 1500,
                withdrawn: false,
                held: false,
                available: true,
                revision: "rev-17".into(),
                reservations: HashMap::new(),
                writes: 0,
                frozen: None,
            }),
            fault,
            witnessed: Notify::new(),
            resume: Notify::new(),
        });
        let client = Tier1BrokerClient::for_loopback_test(state.addr, "run-1").unwrap();
        let app = Router::new()
            .route("/v1/tool-calls", post(dispatch))
            .with_state(state.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (state, Arc::new(client))
    }
}

async fn dispatch(
    State(b): State<Arc<Broker>>,
    headers: HeaderMap,
    Json(input): Json<ToolCall>,
) -> Result<Json<Value>, StatusCode> {
    use StatusCode as Http;
    let mut c = match headers["x-reach-run-id"].to_str().unwrap() {
        "run-1" => bundle(),
        "run-2" => follow_up(),
        _ => return Err(Http::FORBIDDEN),
    };
    let id = headers["idempotency-key"].to_str().unwrap();
    let approval = &c[2].evidence_bundle["approval"];
    if !headers.contains_key("authorization")
        || input.approval_id.as_deref() != approval["approval_id"].as_str()
    {
        return Err(Http::FORBIDDEN);
    }
    {
        let mut d = b.dest.lock().unwrap();
        if d.frozen.is_some() {
            return Err(Http::CONFLICT);
        }
        let nonce = approval["nonce"].as_str().unwrap().to_owned();
        let digest = c[4].evidence_bundle["operation_digest"]
            .as_str()
            .unwrap()
            .to_owned();
        if d.reservations.contains_key(&nonce) {
            return Err(Http::CONFLICT);
        }
        d.reservations.insert(nonce, (id.to_owned(), digest));
    }

    c[4].signed_receipt.receipt.idempotency_key = id.into();
    seal(&mut c[..5], 4);
    match b.fault {
        Fault::Missing => c.truncate(4),
        Fault::WrongEvent => c[4].witness_ack = c[2].witness_ack.clone(),
        Fault::WrongRun | Fault::WrongTenant => {
            let a = &mut c[4].witness_ack;
            if matches!(b.fault, Fault::WrongRun) {
                a.run_id = "other".into();
            } else {
                a.tenant_id = "other".into();
            }
            a.sig = sign("test-witness", json!(a));
        }
        Fault::InvalidSignature => c[4].witness_ack.sig = c[2].witness_ack.sig.clone(),
        _ => {}
    }
    verify_pre_effect(&c[..c.len().min(5)], &keys(), &input).map_err(|e| match e {
        EvidenceError::Coverage => Http::SERVICE_UNAVAILABLE,
        _ => Http::FORBIDDEN,
    })?;
    if matches!(b.fault, Fault::Pause) {
        b.witnessed.notify_one();
        b.resume.notified().await;
    }
    let mut d = b.dest.lock().unwrap();
    let now = 17; // Fixed seconds since fixture grant issuance
    if !d.available
        || d.held
        || d.withdrawn
        || d.lease_until <= now
        || d.owner != c[0].evidence_bundle["run_envelope"]["claims"]["principal"]
        || json!(d.live) != c[4].evidence_bundle["manifest_authority"]
    {
        return Err(Http::FORBIDDEN);
    }
    if input.base_rev.as_deref() != Some(&d.revision) {
        return Err(Http::CONFLICT);
    }
    d.writes += 1;
    d.revision = format!("rev-{}", 17 + d.writes);
    c[5].signed_receipt.receipt.idempotency_key = id.into();
    if matches!(b.fault, Fault::LostResponse) && d.writes == 1 {
        c[5].signed_receipt.receipt.event = "effect.uncertain".into();
        c[5].evidence_bundle["destination_rev"] = Value::Null;
        seal(&mut c, 5);
        d.frozen = Some(c);
        return Err(Http::SERVICE_UNAVAILABLE);
    }
    seal(&mut c, 5);
    let r = verify_chain_and_reconstruct(&c, &keys()).unwrap();
    assert_eq!(r.destination_rev.as_ref(), Some(&d.revision));
    Ok(Json(json!({
        "request_id":headers["x-request-id"].to_str().unwrap(),"run_id":r.run_id,
        "decision":"allowed","result":{"status":"updated"},"witnessed":true,
        "receipt_hash":c[5].witness_ack.receipt_hash
    })))
}

async fn request(client: &Tier1BrokerClient) -> Result<Value, BrokerError> {
    let handle = SessionHandle::new(&uuid::Uuid::new_v4().to_string())?;
    client.tool_call(&handle, &call()).await
}

#[tokio::test]
async fn missing_or_unbound_ack_causes_zero_effects() {
    for fault in [
        Fault::Missing,
        Fault::WrongEvent,
        Fault::WrongRun,
        Fault::WrongTenant,
        Fault::InvalidSignature,
    ] {
        let (b, client) = Broker::launch(fault).await;
        assert!(matches!(
            request(&client).await,
            Err(BrokerError::Http(403 | 503))
        ));
        let d = b.dest.lock().unwrap();
        assert_eq!(d.writes, 0);
        assert_eq!(d.revision, "rev-17");
    }
    let mut changed = call();
    changed.arguments.value = Some("other".into());
    assert_eq!(
        verify_pre_effect(&bundle()[..5], &keys(), &changed),
        Err(EvidenceError::Binding)
    );
    assert!(verify_pre_effect(&bundle()[..4], &keys(), &call()).is_err());
}

#[tokio::test]
async fn authority_and_base_revision_are_checked_after_the_ack() {
    let changes: [fn(&mut Destination); 9] = [
        |d| d.withdrawn = true,
        |d| d.lease_until = 17,
        |d| d.owner = "reassigned".into(),
        |d| d.live.authority_epoch += 1,
        |d| d.live.lease_id = "other".into(),
        |d| d.live.task_version = "v2".into(),
        |d| d.held = true,
        |d| d.available = false,
        |d| d.revision = "concurrent-revision".into(),
    ];
    for change in changes {
        let (b, client) = Broker::launch(Fault::Pause).await;
        let task = tokio::spawn(async move { request(&client).await });
        tokio::time::timeout(Duration::from_secs(3), b.witnessed.notified())
            .await
            .unwrap();
        change(&mut b.dest.lock().unwrap());
        b.resume.notify_one();
        assert!(matches!(
            task.await.unwrap(),
            Err(BrokerError::Http(403 | 409))
        ));
        assert_eq!(b.dest.lock().unwrap().writes, 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_use_approval_serializes_concurrent_consumers() {
    let (b, client) = Broker::launch(Fault::None).await;
    let gate = Arc::new(Barrier::new(16));
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let (gate, client) = (gate.clone(), client.clone());
        tasks.push(tokio::spawn(async move {
            gate.wait().await;
            request(&client).await
        }));
    }
    let mut successes = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(_) => successes += 1,
            Err(BrokerError::Http(409)) => {}
            _ => panic!("unexpected broker result"),
        }
    }
    let d = b.dest.lock().unwrap();
    assert_eq!((successes, d.writes, d.reservations.len()), (1, 1, 1));
    assert_eq!(d.revision, "rev-18");
}

#[tokio::test]
async fn uncertain_effect_freezes_conflicts_until_reconciled() {
    let (b, client) = Broker::launch(Fault::LostResponse).await;
    assert_eq!(request(&client).await, Err(BrokerError::Http(503)));
    let second = Tier1BrokerClient::for_loopback_test(b.addr, "run-2").unwrap();
    let handle = SessionHandle::new(&uuid::Uuid::new_v4().to_string()).unwrap();
    let mut update = call();
    update.approval_id = Some("approval-2".into());
    update.base_rev = Some("rev-18".into());
    assert_eq!(
        second.tool_call(&handle, &update).await,
        Err(BrokerError::Http(409))
    );
    assert!(b.dest.lock().unwrap().reconcile("rev-17").is_err());
    assert_eq!(
        second.tool_call(&handle, &update).await,
        Err(BrokerError::Http(409))
    );
    assert_eq!(b.dest.lock().unwrap().writes, 1);
    b.dest.lock().unwrap().reconcile("rev-18").unwrap();
    // Reconciliation lifts the freeze, never the single-use reservation.
    assert_eq!(request(&client).await, Err(BrokerError::Http(409)));
    second.tool_call(&handle, &update).await.unwrap();
    assert_eq!(b.dest.lock().unwrap().revision, "rev-19");
}

// Replay a persisted quarantine checkpoint so the test is independent of
// wall time and cannot accidentally re-admit an expired historical grant.
struct Recovery {
    local: PathBuf,
    independent: PathBuf,
    killed: Cell<bool>,
    online: Cell<bool>,
}

fn persist(path: PathBuf, obj: &Value) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    serde_json::to_writer(&mut file, obj)?;
    file.sync_all()?;
    fs::File::open(path.parent().unwrap())?.sync_all()?;
    Ok(())
}

impl Recovery {
    fn open(&self) -> Result<FpssLifecycleRegistry<'_>> {
        FpssLifecycleRegistry::open(&self.local, self, self, self, self)
    }

    fn recover(&self) -> Result<()> {
        let p: PendingWitnessRecord =
            serde_json::from_slice(&fs::read(self.independent.join("pending"))?)?;
        let obj: Value = serde_json::from_slice(&fs::read(self.independent.join("object"))?)?;
        verify_pending_record(&p, &obj, &keys())?;
        // The returning witness must sign the exact spooled receipt.
        let mut c = bundle();
        c[7].signed_receipt = p.signed_receipt;
        c[7].evidence_bundle = obj;
        verify_chain_and_reconstruct(&c, &keys())?;
        Ok(())
    }
}
impl Drop for Recovery {
    fn drop(&mut self) {
        for dir in [&self.local, &self.independent] {
            let _ = fs::remove_dir_all(dir);
        }
    }
}
impl ManifestAuthorityChecker for Recovery {
    fn current(&self, _: &RunRecord) -> Result<ManifestAuthority> {
        anyhow::bail!("CT 112 offline")
    }
}
impl BrokerLifecycleClient for Recovery {
    fn verify(&self, _: &RunEnvelope, _: &RunRecord) -> Result<()> {
        unreachable!()
    }
    fn register(
        &self,
        _: &RunEnvelope,
        _: &ExpectedWorkManifest,
        _: &ExecutionSpec,
        _: &RunRecord,
    ) -> Result<()> {
        unreachable!()
    }
    fn close_transport(&self, _: &RunRecord) -> Result<()> {
        Ok(())
    }
    fn revoke(&self, _: &RunRecord) -> Result<()> {
        Ok(())
    }
}
impl InstanceTerminator for Recovery {
    fn terminate(&self, run: &RunRecord) -> Result<()> {
        ensure!(run.instance_id == "instance-1" && run.pending_witness);
        assert!(!self.killed.replace(true));
        Ok(())
    }
}
impl WitnessRecorder for Recovery {
    fn verify_ack(&self, _: &ExpectedWorkManifest, _: &RunRecord) -> Result<()> {
        unreachable!()
    }
    fn record_termination(&self, run: &RunRecord) -> Result<()> {
        ensure!(self.killed.get() && run.locally_destroyed);
        if self.online.get() {
            return self.recover();
        }
        let p: PendingWitnessRecord = serde_json::from_str(fixture!("pending-termination"))?;
        let r = &p.signed_receipt.receipt;
        ensure!(
            r.run_id == run.run_id
                && r.tenant_id == run.tenant_id
                && r.spec_hash == run.spec_hash
                && r.event == "run.terminated"
        );
        let obj = json!({"reason":run.termination.as_ref().unwrap().reason});
        verify_pending_record(&p, &obj, &keys())?;
        persist(self.independent.join("object"), &obj)?;
        persist(self.independent.join("pending"), &json!(p))?;
        anyhow::bail!("awaiting independent ACK")
    }
}

#[test]
fn independent_spool_survives_local_termination_and_registry_restart() -> Result<()> {
    let dir = || std::env::temp_dir().join(format!("stage0-{}", uuid::Uuid::new_v4()));
    let f = Recovery {
        local: dir(),
        independent: dir(),
        killed: Cell::new(false),
        online: Cell::new(false),
    };
    for path in [&f.local, &f.independent] {
        fs::DirBuilder::new().mode(0o700).create(path)?;
    }
    let work: ExpectedWorkManifest = serde_json::from_str(fixture!("work-reference"))?;
    persist(
        f.local.join("registry.json"),
        &json!([{
            "instance_name":"stage0","instance_id":"instance-1","transport_binding":"binding-1",
            "tenant_id":"synthetic-internal","run_id":work.run_id,"jti":"grant-1","spec_hash":work.spec_hash,
            "manifest_authority":work.manifest_authority,"expires_at":"2026-01-01T00:25:00Z","state":"Quarantined",
            "termination":{"reason":"destroy","requested_at":"2026-01-01T00:00:19Z"},
            "pending_witness":false,"locally_destroyed":false,"transport_closed":false,"grant_revoked":false
        }]),
    )?;
    {
        let mut registry = f.open()?;
        assert!(registry.reconcile("stage0").is_err());
        let r = registry.latest("stage0").unwrap();
        assert!(f.killed.get() && r.locally_destroyed && r.pending_witness);
        assert_eq!(r.state, LifecycleState::Destroyed);
    }
    let mut p: PendingWitnessRecord =
        serde_json::from_slice(&fs::read(f.independent.join("pending"))?)?;
    let obj: Value = serde_json::from_slice(&fs::read(f.independent.join("object"))?)?;
    verify_pending_record(&p, &obj, &keys())?;
    p.reason = "changed".into();
    assert_eq!(
        verify_pending_record(&p, &obj, &keys()),
        Err(EvidenceError::InvalidSignature)
    );
    f.online.set(true);
    let mut registry = f.open()?;
    assert!(registry.latest("stage0").unwrap().pending_witness);
    registry.reconcile("stage0")?;
    assert!(!registry.latest("stage0").unwrap().pending_witness);
    Ok(())
}

#[test]
fn shell_admission_reference_reconstructs_from_signed_report() -> Result<()> {
    let chain = bundle();
    let report = &chain[1].evidence_bundle["containment"];
    let mut policy: Value =
        serde_json::from_str(include_str!("../../../config/fpss/edge-policy.json"))?;
    policy["approved_evidence_digests"] = json!([canonical_hash(report)]);
    let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    persist(dir.join("report"), report)?;
    persist(dir.join("policy"), &policy)?;
    let output = std::process::Command::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/fpss_admission.sh"
    ))
    .env_clear()
    .env("PATH", std::env::var_os("PATH").unwrap())
    .current_dir(&dir)
    .args([
        "--policy",
        "policy",
        "--egress-evidence",
        "report",
        "--backend",
        "docker-isolated",
        "--digest",
        report["digest"].as_str().unwrap(),
    ])
    .output()?;
    fs::remove_dir_all(dir)?;
    assert!(output.status.success(), "{output:?}");
    let verdict: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(verdict["admitted"], true);
    let recovered = verify_chain_and_reconstruct(&chain, &keys())?;
    assert_eq!(
        verdict["containment_evidence_ref"],
        recovered.containment_evidence_ref
    );
    Ok(())
}

#[test]
fn evidence_rejects_unsafe_integers_on_wire_and_in_memory() {
    let mut c = bundle();
    let max = (1_u64 << 53) - 1;
    for n in [max, max + 1, max + 2, u64::MAX] {
        c[1].evidence_bundle["nested"] = json!([{"counter": n}]);
        let bytes = serde_json::to_vec(&c[1]).unwrap();
        assert_eq!(
            serde_json::from_slice::<WitnessedEnvelope>(&bytes).is_ok(),
            n == max
        );
        if n > max {
            assert_eq!(
                verify_chain_and_reconstruct(&c, &keys()).unwrap_err(),
                EvidenceError::InvalidField
            );
        }
    }
}

#[test]
fn key_history_rejects_duplicate_ids() {
    let key = serde_json::to_string(&keys().keys["test-vigil"]).unwrap();
    let duplicate = format!(r#"{{"keys":{{"same":{key},"same":{key}}}}}"#);
    assert!(serde_json::from_str::<KeyRegistry>(&duplicate).is_err());
}

#[test]
fn evidence_denies_nested_secret_keys_but_preserves_authority() {
    let public = json!({"authority_epoch":7,"manifest_authority":{},"authorization_id":"id",
        "approval_id":"id","key_id":"id","vigil_kid":"id","kid":"id"});
    assert_eq!(
        reach_secrets::broker::sanitize_response(&serde_json::to_vec(&public).unwrap()).unwrap(),
        public
    );
    for key in [
        "api_token",
        "Secret_Key",
        "bearer",
        "JWT",
        "session_id",
        "passwd",
        "credential",
        "auth_header",
        "access_key",
    ] {
        let mut c = bundle();
        c[1].evidence_bundle["nested"] = json!([{(key): "marker"}]);
        assert_eq!(
            verify_chain_and_reconstruct(&c, &keys()).unwrap_err(),
            EvidenceError::ForbiddenField
        );
    }
}
