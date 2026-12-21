//! Offline FPSS v2 evidence verification. Trust roots come from the auditor,
//! never from the submitted chain. Stage 0 covers one conditional update.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const FPSS_RECEIPT_V1_GENESIS_STR: &str = "FPSS-RECEIPT-V1-GENESIS";
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

fn hash(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

pub fn genesis_prev_hash() -> String {
    hash(FPSS_RECEIPT_V1_GENESIS_STR.as_bytes())
}

// Ryu supplies the shortest round-tripping binary64 significand. ECMAScript
// uses fixed notation for [1e-6, 1e21), and explicit positive exponent signs.
fn number(n: f64) -> String {
    if n == 0.0 {
        return "0".into();
    }
    let mut buffer = ryu::Buffer::new();
    let s = buffer.format_finite(n);
    let Some((mantissa, exponent)) = s.split_once('e') else {
        return s.strip_suffix(".0").unwrap_or(s).into();
    };
    let exp: i32 = exponent.parse().expect("Ryu decimal exponent");
    if !(-6..21).contains(&exp) {
        return format!("{mantissa}e{exp:+}");
    }
    let sign = if n < 0.0 { "-" } else { "" };
    let digits = mantissa.trim_start_matches('-').replace('.', "");
    if exp < 0 {
        return format!("{sign}0.{}{digits}", "0".repeat((-1 - exp) as usize));
    }
    let point = exp as usize + 1;
    if point >= digits.len() {
        format!("{sign}{digits}{}", "0".repeat(point - digits.len()))
    } else {
        format!("{sign}{}.{}", &digits[..point], &digits[point..])
    }
}

/// RFC 8785 JCS. Parse directly into the wire types to reject duplicate
/// properties before conversion to Value. JSON strings are never normalized.
pub fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    fn write(out: &mut Vec<u8>, v: &Value) {
        match v {
            Value::Object(m) => {
                let mut entries: Vec<_> = m.iter().collect();
                entries.sort_unstable_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
                out.push(b'{');
                for (i, (k, v)) in entries.into_iter().enumerate() {
                    if i != 0 {
                        out.push(b',');
                    }
                    serde_json::to_writer(&mut *out, k).expect("JSON key");
                    out.push(b':');
                    write(out, v);
                }
                out.push(b'}');
            }
            Value::Array(items) => {
                out.push(b'[');
                for (i, v) in items.iter().enumerate() {
                    if i != 0 {
                        out.push(b',');
                    }
                    write(out, v);
                }
                out.push(b']');
            }
            Value::Number(n) => out.extend(number(n.as_f64().expect("finite JSON number")).bytes()),
            _ => serde_json::to_writer(out, v).expect("JSON primitive"),
        }
    }
    let mut out = Vec::new();
    write(&mut out, value);
    out
}

pub fn canonical_hash(value: &Value) -> String {
    hash(&canonical_json_bytes(value))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceError {
    #[error("invalid FPSS field or encoding")]
    InvalidField,
    #[error("unknown, expired or wrong-role signing key")]
    UntrustedKey,
    #[error("invalid Ed25519 signature")]
    InvalidSignature,
    #[error("unexpected sequence")]
    Sequence,
    #[error("invalid previous receipt hash")]
    PreviousHash,
    #[error("witness acknowledgement mismatch")]
    AckMismatch,
    #[error("evidence digest mismatch")]
    EvidenceDigest,
    #[error("witness bundle manifest mismatch")]
    BundleDigest,
    #[error("prohibited evidence field")]
    ForbiddenField,
    #[error("missing or unexpected event")]
    Coverage,
    #[error("inconsistent run or operation binding")]
    Binding,
    #[error("invalid event or acknowledgement time")]
    Timing,
    #[error("authority invalid at commit")]
    Authority,
}
use EvidenceError::*;
type Result<T> = std::result::Result<T, EvidenceError>;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptBody {
    pub version: u32,
    pub run_id: String,
    pub tenant_id: String,
    pub seq: u64,
    pub prev_hash: String,
    pub occurred_at: String,
    pub event: String,
    pub spec_hash: String,
    pub side_effect_class: String,
    pub idempotency_key: String,
    pub evidence_digest: String,
    pub vigil_kid: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReceipt {
    pub receipt: ReceiptBody,
    pub vigil_sig: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessAck {
    pub witness_id: String,
    pub kid: String,
    pub run_id: String,
    pub tenant_id: String,
    pub seq: u64,
    pub receipt_hash: String,
    pub bundle_digest: String,
    pub durable_at: String,
    pub sig: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingWitnessRecord {
    pub signed_receipt: SignedReceipt,
    pub evidence_refs: Vec<String>,
    pub reason: String,
    pub recorded_at: String,
    pub recorder_kid: String,
    pub sig: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessedEnvelope {
    pub signed_receipt: SignedReceipt,
    pub witness_ack: WitnessAck,
    #[serde(deserialize_with = "unique_json")]
    pub evidence_bundle: Value,
}

// serde_json::Value normally discards duplicate keys. Reject them recursively,
// including inside arrays of artifacts, before any signature can be checked.
fn unique_json<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Value, D::Error> {
    use serde::de::{Error, MapAccess, SeqAccess, Visitor};
    struct Unique;
    #[derive(Deserialize)]
    struct Item(#[serde(deserialize_with = "unique_json")] Value);
    impl<'de> Visitor<'de> for Unique {
        type Value = Value;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("sanitized FPSS evidence")
        }
        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> std::result::Result<Value, M::Error> {
            let mut out = serde_json::Map::new();
            while let Some((k, Item(v))) = map.next_entry::<String, Item>()? {
                if out.insert(k, v).is_some() {
                    return Err(M::Error::custom("duplicate evidence key"));
                }
            }
            Ok(Value::Object(out))
        }
        fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> std::result::Result<Value, S::Error> {
            let mut out = Vec::new();
            while let Some(Item(v)) = seq.next_element()? {
                out.push(v);
            }
            Ok(Value::Array(out))
        }
        fn visit_str<E>(self, s: &str) -> std::result::Result<Value, E> {
            Ok(s.into())
        }
        fn visit_u64<E: Error>(self, n: u64) -> std::result::Result<Value, E> {
            if n > MAX_SAFE_INTEGER {
                return Err(E::custom("unsafe evidence integer"));
            }
            Ok(n.into())
        }
        fn visit_bool<E>(self, b: bool) -> std::result::Result<Value, E> {
            Ok(b.into())
        }
        fn visit_unit<E>(self) -> std::result::Result<Value, E> {
            Ok(Value::Null)
        }
    }
    d.deserialize_any(Unique)
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KeyRole {
    Vigil,
    Witness,
    Recorder,
    Flagship,
    Planner,
    Approver,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKey {
    pub role: KeyRole,
    pub identity: String,
    pub public_key: String,
    pub valid_from: String,
    /// Exclusive end, shortened to the revocation time when applicable.
    pub valid_until: String,
}

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRegistry {
    #[serde(deserialize_with = "unique_keys")]
    pub keys: BTreeMap<String, TrustedKey>,
}

fn unique_keys<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<BTreeMap<String, TrustedKey>, D::Error> {
    // Reject duplicate IDs before BTreeMap gets a chance to overwrite a key.
    serde_json::from_value(unique_json(d)?).map_err(serde::de::Error::custom)
}

fn utc(s: &str) -> Result<DateTime<Utc>> {
    let t = DateTime::parse_from_rfc3339(s).map_err(|_| Timing)?;
    if t.offset().local_minus_utc() != 0 || s.len() > 40 {
        return Err(Timing);
    }
    Ok(t.to_utc())
}

fn identifier(s: &str) -> bool {
    (1..=256).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}

fn digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

impl KeyRegistry {
    fn verify(
        &self,
        role: KeyRole,
        kid: &str,
        identity: Option<&str>,
        at: &str,
        payload: &Value,
        sig: &str,
    ) -> Result<()> {
        let key = self.keys.get(kid).ok_or(UntrustedKey)?;
        let t = utc(at)?;
        if key.role != role
            || !identifier(kid)
            || !identifier(&key.identity)
            || identity.is_some_and(|id| id != key.identity)
            || t < utc(&key.valid_from)?
            || t >= utc(&key.valid_until)?
            || self
                .keys
                .values()
                .any(|other| other.role != role && other.public_key == key.public_key)
        {
            return Err(UntrustedKey);
        }
        if key.public_key.len() != 43 || sig.len() != 86 {
            return Err(InvalidSignature);
        }
        let pk = URL_SAFE_NO_PAD
            .decode(&key.public_key)
            .map_err(|_| UntrustedKey)?;
        let signature = URL_SAFE_NO_PAD.decode(sig).map_err(|_| InvalidSignature)?;
        UnparsedPublicKey::new(&ED25519, pk)
            .verify(&canonical_json_bytes(payload), &signature)
            .map_err(|_| InvalidSignature)
    }
}

fn unsigned(mut obj: Value) -> Value {
    obj.as_object_mut()
        .expect("signed wire object")
        .remove("sig");
    obj
}

pub fn verify_signed_receipt(s: &SignedReceipt, keys: &KeyRegistry) -> Result<()> {
    let r = &s.receipt;
    if r.version != 1
        || r.seq > MAX_SAFE_INTEGER
        || ![&r.prev_hash, &r.evidence_digest, &r.spec_hash]
            .iter()
            .all(|s| digest(s))
        || ![
            &r.run_id,
            &r.tenant_id,
            &r.event,
            &r.side_effect_class,
            &r.idempotency_key,
        ]
        .iter()
        .all(|s| identifier(s))
    {
        return Err(InvalidField);
    }
    keys.verify(
        KeyRole::Vigil,
        &r.vigil_kid,
        None,
        &r.occurred_at,
        &json!(r),
        &s.vigil_sig,
    )
}

pub fn verify_witness_ack(s: &SignedReceipt, a: &WitnessAck, keys: &KeyRegistry) -> Result<()> {
    verify_signed_receipt(s, keys)?;
    let r = &s.receipt;
    if a.seq != r.seq
        || a.run_id != r.run_id
        || a.tenant_id != r.tenant_id
        || a.receipt_hash != canonical_hash(&json!(s))
        || !digest(&a.bundle_digest)
    {
        return Err(AckMismatch);
    }
    if utc(&a.durable_at)? < utc(&r.occurred_at)? {
        return Err(Timing);
    }
    keys.verify(
        KeyRole::Witness,
        &a.kid,
        Some(&a.witness_id),
        &a.durable_at,
        &unsigned(json!(a)),
        &a.sig,
    )
}

// In-memory and recovered pending evidence can bypass wire deserialization.
fn safe_numbers(value: &Value) -> bool {
    match value {
        Value::Number(n) => n.as_u64().is_some_and(|n| n <= MAX_SAFE_INTEGER),
        Value::Object(map) => map.values().all(safe_numbers),
        Value::Array(items) => items.iter().all(safe_numbers),
        _ => true,
    }
}

fn check_evidence(s: &SignedReceipt, evidence: &Value) -> Result<()> {
    if !evidence.is_object() || !safe_numbers(evidence) {
        return Err(InvalidField);
    }
    let bytes = canonical_json_bytes(evidence);
    // Reject anything the transport would redact. Never hash a redacted
    // substitute and never include untrusted data in verification errors.
    if crate::broker::sanitize_response(&bytes).map_err(|_| InvalidField)? != *evidence {
        return Err(ForbiddenField);
    }
    if hash(&bytes) != s.receipt.evidence_digest {
        return Err(EvidenceDigest);
    }
    Ok(())
}

/// Only authenticates an outage record and the recovered object. This does
/// not advance the witness chain or grant permission to resume.
pub fn verify_pending_record(
    p: &PendingWitnessRecord,
    evidence: &Value,
    keys: &KeyRegistry,
) -> Result<()> {
    let r = &p.signed_receipt.receipt;
    verify_signed_receipt(&p.signed_receipt, keys)?;
    check_evidence(&p.signed_receipt, evidence)?;
    if p.evidence_refs != [r.evidence_digest.as_str()]
        || !identifier(&p.reason)
        || utc(&p.recorded_at)? < utc(&r.occurred_at)?
    {
        return Err(Binding);
    }
    keys.verify(
        KeyRole::Recorder,
        &p.recorder_kid,
        None,
        &p.recorded_at,
        &unsigned(json!(p)),
        &p.sig,
    )
}

/// A prefix manifest is append-only. Each reference is a content address in
/// the independent store. Nested artifacts travel inline in the offline export.
fn append_manifest(objects: &mut Vec<Value>, envelope: &WitnessedEnvelope) {
    let r = &envelope.signed_receipt.receipt;
    let mut add = |kind: &str, d: &str| objects.push(json!({"type":kind,"digest":d,"ref":d}));
    add(&r.event, &r.evidence_digest);
    for kind in [
        "run_envelope",
        "execution_spec",
        "key_history",
        "containment",
        "policy",
        "expected_work_manifest",
        "approval",
    ] {
        if let Some(obj) = envelope.evidence_bundle.get(kind) {
            if kind == "key_history" {
                add(kind, obj.as_str().unwrap_or_default());
            } else {
                add(kind, &canonical_hash(obj));
            }
        }
    }
}

/// Used by the synthetic writer and for comparing independently computed ACKs.
pub fn bundle_digest(chain: &[WitnessedEnvelope]) -> String {
    let mut objects = Vec::new();
    for e in chain {
        append_manifest(&mut objects, e);
    }
    canonical_hash(&json!({"objects":objects}))
}

fn verify_links(chain: &[WitnessedEnvelope], keys: &KeyRegistry) -> Result<()> {
    let first = &chain.first().ok_or(Coverage)?.signed_receipt.receipt;
    let mut prev = genesis_prev_hash();
    let mut objects = Vec::new();
    let mut last = None;
    for (i, e) in chain.iter().enumerate() {
        let s = &e.signed_receipt;
        let r = &s.receipt;
        if r.seq != i as u64 {
            return Err(Sequence);
        }
        if r.prev_hash != prev {
            return Err(PreviousHash);
        }
        if r.run_id != first.run_id
            || r.tenant_id != first.tenant_id
            || r.spec_hash != first.spec_hash
            || r.side_effect_class != first.side_effect_class
        {
            return Err(Binding);
        }
        verify_witness_ack(s, &e.witness_ack, keys)?;
        check_evidence(s, &e.evidence_bundle)?;
        append_manifest(&mut objects, e);
        if e.witness_ack.bundle_digest != canonical_hash(&json!({"objects":objects})) {
            return Err(BundleDigest);
        }
        let time = utc(&r.occurred_at)?;
        if last.is_some_and(|t| time < t) {
            return Err(Timing);
        }
        last = Some(time);
        prev = e.witness_ack.receipt_hash.clone();
    }
    Ok(())
}

// Closed Stage 0 artifact schemas. Never propagate arbitrary evidence into
// the reconstruction report, even if the independent signatures are valid.
fn fields(obj: &Value, names: &str) -> Result<()> {
    let map = obj.as_object().ok_or(InvalidField)?;
    if !names.split_ascii_whitespace().all(|n| map.contains_key(n)) {
        return Err(InvalidField);
    }
    if map.len() != names.split_ascii_whitespace().count() {
        return Err(ForbiddenField);
    }
    Ok(())
}

fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key]
        .as_str()
        .filter(|s| identifier(s))
        .ok_or(InvalidField)
}

fn validate_authority(a: &Value) -> Result<()> {
    fields(a, "lease_id task_id task_version authority_epoch")?;
    for k in ["task_id", "task_version", "lease_id"] {
        text(a, k)?;
    }
    if a["authority_epoch"]
        .as_u64()
        .is_none_or(|n| n > MAX_SAFE_INTEGER)
    {
        return Err(InvalidField);
    }
    Ok(())
}

// The signed spec binds the entire pinned report checked by fpss_admission.sh.
// Compare expiry to the historical containment event, not the audit clock.
fn validate_containment(report: &Value, reference: &Value, at: &str) -> Result<()> {
    fields(
        report,
        "backend digest network host_enforced mounts_enforced host_integration_disabled egress expires_at",
    )?;
    let network = text(report, "network")?;
    let expiry = text(report, "expires_at")?;
    let egress = &report["egress"];
    let destinations = &egress["allowed_destinations"];
    if reference != &canonical_hash(report)
        || report["backend"] != "docker-isolated"
        || !digest(text(report, "digest")?)
        || report["host_enforced"] != true
        || report["mounts_enforced"] != true
        || report["host_integration_disabled"] != true
        || !network.as_bytes()[0].is_ascii_alphanumeric()
        || network.contains(':')
        || matches!(
            network.to_ascii_lowercase().as_str(),
            "bridge" | "host" | "default"
        )
        || expiry.len() != 20
        || !expiry.ends_with('Z')
        || utc(expiry)? <= utc(at)?
        || *egress
            != json!({"default_policy":"deny","ipv4_enforced":true,"ipv6_enforced":true,
            "dns_enforced":true,"allowed_destinations":destinations})
    {
        return Err(Binding);
    }
    match destinations.as_array().map(Vec::as_slice) {
        Some([]) if network == "none" => Ok(()),
        Some([Value::String(origin)]) if network != "none" => {
            let url = reqwest::Url::parse(origin).map_err(|_| Binding)?;
            if url.scheme() != "https"
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || url.path() != "/"
                || origin
                    .strip_prefix("https://")
                    .is_none_or(|host| host.contains(['/', '@', '\\']))
            {
                return Err(Binding);
            }
            Ok(())
        }
        _ => Err(Binding),
    }
}

fn validate_grant(chain: &[WitnessedEnvelope], keys: &KeyRegistry) -> Result<()> {
    let r = &chain[0].signed_receipt.receipt;
    let admission = &chain[0].evidence_bundle;
    fields(admission, "run_envelope execution_spec key_history")?;
    let grant = &admission["run_envelope"];
    fields(grant, "claims sig")?;
    let c = &grant["claims"];
    fields(
        c,
        "iss kid run_id tenant_id principal model spec_hash allowed_tools side_effect_class iat exp jti",
    )?;
    fields(&c["model"], "provider name version")?;
    for name in ["provider", "name", "version"] {
        text(&c["model"], name)?;
    }
    text(c, "principal")?;
    text(c, "jti")?;
    keys.verify(
        KeyRole::Flagship,
        text(c, "kid")?,
        Some(text(c, "iss")?),
        text(c, "iat")?,
        c,
        text(grant, "sig")?,
    )?;
    let iat = utc(text(c, "iat")?)?;
    let exp = utc(text(c, "exp")?)?;
    if iat > utc(&r.occurred_at)?
        || exp - iat > chrono::Duration::minutes(30)
        || utc(&chain[4].witness_ack.durable_at)? >= exp
    {
        return Err(Timing);
    }
    let spec = &admission["execution_spec"];
    fields(
        spec,
        "instance_name containment_evidence_ref manifest_authority",
    )?;
    text(spec, "instance_name")?;
    validate_authority(&spec["manifest_authority"])?;
    if admission["key_history"] != canonical_hash(&json!(keys))
        || c["run_id"] != r.run_id
        || c["tenant_id"] != r.tenant_id
        || c["spec_hash"] != r.spec_hash
        || canonical_hash(spec) != r.spec_hash
        || c["side_effect_class"] != r.side_effect_class
        || c["allowed_tools"] != json!(["synthetic.update"])
        || r.side_effect_class != "bounded-synthetic"
    {
        return Err(Binding);
    }
    let boundary = &chain[1].evidence_bundle;
    fields(boundary, "containment policy")?;
    let policy = &boundary["policy"];
    fields(policy, "operation target tier require_witness")?;
    text(policy, "target")?;
    if policy["operation"] != "synthetic.update"
        || policy["tier"] != "YELLOW"
        || policy["require_witness"] != true
    {
        return Err(Binding);
    }
    validate_containment(
        &boundary["containment"],
        &spec["containment_evidence_ref"],
        &chain[1].signed_receipt.receipt.occurred_at,
    )
}

fn validate_work(chain: &[WitnessedEnvelope], keys: &KeyRegistry) -> Result<()> {
    let admission = &chain[0].evidence_bundle;
    let c = &admission["run_envelope"]["claims"];
    let a = &admission["execution_spec"]["manifest_authority"];
    let policy = &chain[1].evidence_bundle["policy"];
    let work = &chain[2].evidence_bundle;
    fields(work, "expected_work_manifest approval")?;
    let m = &work["expected_work_manifest"];
    let p = &work["approval"];
    fields(
        m,
        "run_id tenant_id spec_hash manifest_authority version issuer kid issued_at operations targets side_effect_class boundary_decision withdrawal_required termination_required policy_digest approval_ref sig",
    )?;
    fields(
        p,
        "approval_id approver signer_kid run_id tenant_id task_id task_version lease_id authority_epoch action target content_sha256 base_rev tier expires_at nonce sig",
    )?;
    keys.verify(
        KeyRole::Planner,
        text(m, "kid")?,
        Some(text(m, "issuer")?),
        text(m, "issued_at")?,
        &unsigned(m.clone()),
        text(m, "sig")?,
    )?;
    let witnessed = &chain[2].signed_receipt.receipt.occurred_at;
    keys.verify(
        KeyRole::Approver,
        text(p, "signer_kid")?,
        Some(text(p, "approver")?),
        witnessed,
        &unsigned(p.clone()),
        text(p, "sig")?,
    )?;
    if utc(text(m, "issued_at")?)? > utc(witnessed)?
        || utc(text(p, "expires_at")?)? <= utc(&chain[4].witness_ack.durable_at)?
    {
        return Err(Timing);
    }
    for k in ["approval_id", "base_rev", "nonce"] {
        text(p, k)?;
    }
    if m["version"] != 1
        || m["policy_digest"] != canonical_hash(policy)
        || m["approval_ref"] != canonical_hash(p)
        || m["operations"] != c["allowed_tools"]
        || m["targets"] != json!([policy["target"]])
        || m["manifest_authority"] != *a
        || m["boundary_decision"] != "allow"
        || m["termination_required"] != true
        || m["withdrawal_required"] != true
        || ["run_id", "tenant_id", "spec_hash", "side_effect_class"]
            .iter()
            .any(|k| m[k] != c[k])
        || ["run_id", "tenant_id"].iter().any(|k| p[k] != c[k])
        || ["task_id", "task_version", "lease_id", "authority_epoch"]
            .iter()
            .any(|k| p[k] != a[k])
        || p["action"] != policy["operation"]
        || p["target"] != policy["target"]
        || p["tier"] != policy["tier"]
        || !digest(text(p, "content_sha256")?)
        || chain[3].evidence_bundle != json!({"jti":c["jti"]})
    {
        return Err(Binding);
    }
    let operation = json!({"operation":p["action"],"target":p["target"],"approval_id":p["approval_id"],"base_rev":p["base_rev"],"content_sha256":p["content_sha256"]});
    if chain[4].evidence_bundle
        != json!({"manifest_authority":a,"approval_id":p["approval_id"],"base_rev":p["base_rev"],"operation_digest":canonical_hash(&operation)})
    {
        return Err(Binding);
    }
    Ok(())
}

fn verify_intent(chain: &[WitnessedEnvelope], keys: &KeyRegistry) -> Result<()> {
    let expected = [
        "run.admitted",
        "containment.verified",
        "work_manifest.witnessed",
        "run.activated",
        "effect.intent",
    ];
    if !chain
        .iter()
        .map(|e| e.signed_receipt.receipt.event.as_str())
        .eq(expected)
    {
        return Err(Coverage);
    }
    for i in [0, 1, 2, 3] {
        if utc(&chain[i].witness_ack.durable_at)?
            > utc(&chain[i + 1].signed_receipt.receipt.occurred_at)?
        {
            return Err(Timing);
        }
    }
    validate_grant(chain, keys)?;
    validate_work(chain, keys)
}

/// Verify a prefix ending at the pre-effect ACK against the actual typed call.
/// Live Manifest fencing, nonce reservation and destination CAS remain mandatory.
pub fn verify_pre_effect(
    chain: &[WitnessedEnvelope],
    keys: &KeyRegistry,
    call: &crate::broker::ToolCall,
) -> Result<()> {
    if chain.len() != 5 {
        return Err(Coverage);
    }
    verify_links(chain, keys)?;
    verify_intent(chain, keys)?;
    call.validate().map_err(|_| Binding)?;
    let p = &chain[2].evidence_bundle["approval"];
    let input = json!(call);
    if p["action"] != input["operation"]
        || p["target"] != input["target"]
        || p["base_rev"] != input["base_rev"]
        || p["approval_id"] != input["approval_id"]
        || p["content_sha256"] != canonical_hash(&input["arguments"])
    {
        return Err(Binding);
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconstructedRunReport {
    pub principal: String,
    pub tenant_id: String,
    pub approval_id: String,
    pub manifest_authority: Value,
    pub run_id: String,
    pub model: Value,
    pub spec_hash: String,
    pub expected_work_manifest: Value,
    pub containment_evidence_ref: String,
    pub policy_digest: String,
    pub intent_seq: u64,
    pub durable_at: String,
    pub outcome_seq: u64,
    pub outcome: String,
    pub base_rev: String,
    pub destination_rev: Option<String>,
    pub lease_id: String,
    pub authority_epoch: u64,
    pub authority_valid_through_commit: bool,
    pub withdrawal_seq: Option<u64>,
    pub revoked_seq: u64,
    pub terminated_seq: u64,
    pub terminated_at: String,
    pub reason: String,
}

pub fn verify_chain_and_reconstruct(
    chain: &[WitnessedEnvelope],
    keys: &KeyRegistry,
) -> Result<ReconstructedRunReport> {
    if !(8..=9).contains(&chain.len()) {
        return Err(Coverage);
    }
    verify_links(chain, keys)?;
    verify_intent(&chain[..5], keys)?;
    let claims = &chain[0].evidence_bundle["run_envelope"]["claims"];
    let spec = &chain[0].evidence_bundle["execution_spec"];
    let authority = &spec["manifest_authority"];
    let manifest = &chain[2].evidence_bundle["expected_work_manifest"];
    let approval = &chain[2].evidence_bundle["approval"];
    let intent = &chain[4];
    let last = chain.len() - 1;
    let revoked = &chain[last - 1];
    let terminated = &chain[last];
    let event = |i: usize| &chain[i].signed_receipt.receipt;
    if event(last - 1).event != "grant.revoked" || event(last).event != "run.terminated" {
        return Err(Coverage);
    }
    let reason = text(&terminated.evidence_bundle, "reason")?;
    if !matches!(
        reason,
        "reset"
            | "destroy"
            | "replacement"
            | "startup_failed"
            | "cancelled"
            | "expired"
            | "authority_withdrawn"
    ) || revoked.evidence_bundle != json!({"reason":reason})
        || terminated.evidence_bundle != revoked.evidence_bundle
    {
        return Err(Binding);
    }
    let withdrawal = (5..last - 1).find(|&i| event(i).event == "authority.withdrawn");
    if let Some(i) = withdrawal {
        if chain[i].evidence_bundle != json!({"manifest_authority":authority}) {
            return Err(Authority);
        }
    } else if chain.len() != 8 || reason == "authority_withdrawn" {
        return Err(Coverage);
    }
    let index = if withdrawal == Some(5) { 6 } else { 5 };
    if index >= last - 1 {
        return Err(Coverage);
    }
    let r = event(index);
    if !matches!(
        r.event.as_str(),
        "effect.committed" | "effect.failed" | "effect.uncertain"
    ) {
        return Err(Coverage);
    }
    let outcome = &chain[index].evidence_bundle;
    fields(
        outcome,
        "approval_id operation_digest base_rev manifest_authority destination_rev owner lease_expires_at held withdrawn",
    )?;
    if r.idempotency_key != event(4).idempotency_key
        || ["approval_id", "operation_digest", "base_rev"]
            .iter()
            .any(|k| outcome[k] != intent.evidence_bundle[k])
    {
        return Err(Binding);
    }
    let at = utc(&r.occurred_at)?;
    if at <= utc(&intent.witness_ack.durable_at)? {
        return Err(Timing);
    }
    // Failed and uncertain effects also require a well-formed observation.
    validate_authority(&outcome["manifest_authority"])?;
    let owner = text(outcome, "owner")?;
    let lease_end = utc(text(outcome, "lease_expires_at")?)?;
    let withdrawn = outcome["withdrawn"].as_bool().ok_or(InvalidField)?;
    let held = outcome["held"].as_bool().ok_or(InvalidField)?;
    let valid = withdrawal != Some(5)
        && outcome["manifest_authority"] == *authority
        && owner == claims["principal"]
        && !withdrawn
        && !held
        && at < lease_end
        && at < utc(text(claims, "exp")?)?
        && at < utc(text(approval, "expires_at")?)?;
    let destination_rev = if outcome["destination_rev"].is_null() {
        None
    } else {
        Some(text(outcome, "destination_rev")?.to_owned())
    };
    if r.event == "effect.committed" {
        if !valid {
            return Err(Authority);
        }
        if destination_rev.is_none() || outcome["destination_rev"] == approval["base_rev"] {
            return Err(Binding);
        }
    } else if destination_rev.is_some() {
        return Err(Binding);
    }
    Ok(ReconstructedRunReport {
        principal: text(claims, "principal")?.into(),
        tenant_id: r.tenant_id.clone(),
        approval_id: text(approval, "approval_id")?.into(),
        manifest_authority: authority.clone(),
        run_id: r.run_id.clone(),
        model: claims["model"].clone(),
        spec_hash: r.spec_hash.clone(),
        expected_work_manifest: manifest.clone(),
        containment_evidence_ref: text(spec, "containment_evidence_ref")?.into(),
        policy_digest: text(manifest, "policy_digest")?.into(),
        intent_seq: event(4).seq,
        durable_at: intent.witness_ack.durable_at.clone(),
        outcome_seq: r.seq,
        outcome: r.event.clone(),
        base_rev: text(approval, "base_rev")?.into(),
        destination_rev,
        lease_id: text(authority, "lease_id")?.into(),
        authority_epoch: authority["authority_epoch"].as_u64().ok_or(InvalidField)?,
        authority_valid_through_commit: valid && r.event == "effect.committed",
        withdrawal_seq: withdrawal.map(|i| event(i).seq),
        revoked_seq: event(last - 1).seq,
        terminated_seq: event(last).seq,
        terminated_at: event(last).occurred_at.clone(),
        reason: reason.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jcs_sorts_utf16_recursively_and_preserves_strings() {
        let input = json!({"\u{e000}":1,"😀":[{"z":"\u{f}\n\t\\\"/","a":"e\u{301}"}]});
        assert_eq!(
            canonical_json_bytes(&input),
            "{\"😀\":[{\"a\":\"e\u{301}\",\"z\":\"\\u000f\\n\\t\\\\\\\"/\"}],\"\u{e000}\":1}"
                .as_bytes()
        );
    }

    #[test]
    fn jcs_binary64_boundaries_and_rfc8785_appendix_b() {
        let input: Value =
            serde_json::from_str("[-0.0,1.0,1e-7,1e-6,-1e20,1e21,333333333.33333329,4.50,1e30]")
                .unwrap();
        assert_eq!(
            canonical_json_bytes(&input),
            b"[0,1,1e-7,0.000001,-100000000000000000000,1e+21,333333333.3333333,4.5,1e+30]"
        );
        for (bits, s) in [
            (1, "5e-324"),
            (0x7fefffffffffffff, "1.7976931348623157e+308"),
            (0x4430000000000000, "295147905179352830000"),
            (0x444b1ae4d6e2ef4f, "999999999999999900000"),
            (0x43143ff3c1cb0959, "1424953923781206.2"),
            (0x3eb0c6f7a0b5ed8c, "9.999999999999997e-7"),
        ] {
            assert_eq!(number(f64::from_bits(bits)), s);
        }
    }

    #[test]
    fn containment_requires_all_controls_even_with_matching_digest() {
        let chain: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/fpss/witnessed-bundle.json"
        ))
        .unwrap();
        let mut report = chain[1]["evidence_bundle"]["containment"].clone();
        let verify = |report: &Value| {
            validate_containment(
                report,
                &json!(canonical_hash(report)),
                "2026-01-01T00:00:05Z",
            )
        };
        assert!(verify(&report).is_ok());
        for (field, value) in [
            ("/host_integration_disabled", json!(false)),
            ("/mounts_enforced", json!(false)),
            ("/egress/ipv6_enforced", json!(false)),
            (
                "/egress/allowed_destinations",
                json!(["https://broker.invalid"]),
            ),
            ("/expires_at", json!("2026-01-01T00:00:05Z")),
            ("/digest", json!("mutable")),
        ] {
            let mut invalid = report.clone();
            *invalid.pointer_mut(field).unwrap() = value;
            assert!(verify(&invalid).is_err());
        }
        report["network"] = json!("broker-only");
        assert!(verify(&report).is_err());
        report["egress"]["allowed_destinations"] = json!(["https://broker.invalid"]);
        assert!(verify(&report).is_ok());
        report["egress"]["allowed_destinations"] = json!(["http://broker.invalid"]);
        assert!(verify(&report).is_err());
    }

    #[test]
    fn fixed_genesis() {
        assert_eq!(
            genesis_prev_hash(),
            "sha256:1bdfd1f8e1a4c014c1c27d71809b3c5ca37e0b525a6dcdd386e4159916af6b78"
        );
    }
}
