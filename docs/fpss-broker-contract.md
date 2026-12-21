# Reach ↔ Go witness-broker · Stage 0 wire contract

FPSS Phase 4 design v2 uses HTTP version 1 and receipt version 1. This
profile covers one synthetic conditional update. The [fixtures](../tests/fixtures/fpss/)
are interoperable test vectors. The loopback test models the Phase 5 services.
A passing drill conveys no deployment, credential enrollment or pilot approval.

## Trust boundaries and configuration

Flagship issues run identity. An independent planner signs expected work.
Manifest owns live authority. Reach admits a stopped instance, verifies
containment and binds its immutable identity to a per-run transport. The
Tier 1 broker alone resolves credentials. Vigil signs ordered receipts.
The witness verifies, durably stores and signs acknowledgements under
separate custody. The guest is untrusted. Neither the guest nor a
correlation header selects a tenant, principal, provider or credential.

Use an enrolled tailnet service with mutually authenticated TLS. Even if
packaged together, broker and witness have distinct service identities,
signing keys, permissions, SQLite databases and audit logs. A serialized
writer enforces unique (tenant, run, seq), previous hash and durable
transactions before ACK. Identical repeats return the stored ACK. Conflicting
repeats fail. Retain append-only recoverable copies, historical public keys
and a separately administered outage spool outside the CT 112 failure
domain. Verify independence, restore and rollback protection before admission.

| Scope | Variable | Meaning |
|---|---|---|
| Host | `REACH_EXECUTION_PROFILE` | `legacy` or `fpss-tier1` |
| Host | `REACH_FPSS_BROKER_URL` | Enrolled HTTPS origin |
| Host | `REACH_FPSS_CA_FILE`, `REACH_FPSS_CERT_FILE`, `REACH_FPSS_KEY_FILE` | Trusted service CA, client certificate and protected mTLS key paths |
| Host | `REACH_FPSS_RUN_ENVELOPE_FILE` | Signed Flagship grant |
| Host | `REACH_FPSS_WORK_MANIFEST_FILE` | Host work reference resolved to the signed plan and ACK |
| Host | `REACH_FPSS_POLICY_FILE`, `REACH_FPSS_EGRESS_EVIDENCE` | Boundary policy and pinned host report |
| Host | `REACH_FPSS_STATE_DIR` | Private durable lifecycle registry |
| Host | `REACH_FPSS_HOST_ADAPTER` | Trusted bridge for lifecycle operations |
| Guest | `REACH_RUN_ID` | Non-secret correlation ID |
| Guest | `REACH_BROKER_SOCKET` | Authenticated local transport endpoint |

Bootstrap the short-lived opaque handle through protected ephemeral IPC.
Bind it to this instance and run, with expiry no later than grant expiry.
Never put it in environment, argv, labels, storage, receipts or logs. Keep
OAuth material, signing keys, host credentials, vaults and client data out
of the guest, responses, evidence and diagnostics.

## HTTP v1

Send `Content-Type: application/json`, `Accept: application/json`,
`X-FPSS-Version: 1`, `X-Request-ID: <uuid>`, `Idempotency-Key: <uuid>`
and `X-Reach-Run-ID: <run_id>` on Reach requests. Only tool calls add
`Authorization: Bearer <ephemeral-handle>`. Authenticate service callers by
mTLS and enforce run and tenant binding at every route. The plaintext loopback
constructor is available only in unit tests or with the explicit
`test-loopback` feature.

Generate a fresh request ID per attempt. For Reach requests, use the first
16 bytes of SHA-256 over JCS of `["fpss-v1",run_id,path,scope]` with the
UUIDv8 version and RFC variant bits set as the idempotency key. The path
includes the run ID where shown below. Scope is the complete typed call
(including any approval and base revision) for tool calls, the reason string
for revocation, and JSON null otherwise. Retries reuse the key even if the
request time changes. Reject conflicting payloads under a reused key.

| Method and path | Caller | Body → success |
|---|---|---|
| POST /v1/runs | Reach host | Registration → 201 pending run |
| POST /v1/runs/{run_id}/activate | Reach host | `{}` → 204 after containment and expected-work ACKs |
| POST /v1/tool-calls | Bound workload transport | Typed request → 200 witnessed result |
| POST /v1/runs/{run_id}/revoke | Reach host or Flagship | Revocation → 204 confirmed |
| GET /v1/runs/{run_id}/status | Reach host | No body → 200 authoritative run |
| POST /v1/witness/append | Vigil or authenticated broker | `{signed_receipt,evidence_bundle}` → 200 WitnessAck |
| GET /v1/witness/runs/{run_id}/bundle | Authorized auditor | No body → 200 ordered array of WitnessedEnvelope |

Run replies contain `{run_id,state}`. Use 401 for authentication, 403 for
denied authority, scope, policy or approval, 409 for conflicts, stale
revisions or unresolved effects, 422 for invalid input, 429 for limits and
503 for unavailable dependencies. Errors carry no provider payloads. No
automatic redirects or retries. No Tier 2 fallback.

### Encoding and registration

Use closed JSON objects with every listed field required unless specified.
Reject duplicate and unknown keys before canonicalization, including
duplicate key IDs in the trusted registry. Evidence numbers must be unsigned
integers no larger than 9,007,199,254,740,991. Use UTF-8
[RFC 8785 JCS](https://www.rfc-editor.org/rfc/rfc8785.html) including
recursive UTF-16 key ordering and ECMAScript binary64 number serialization.
`H(x)` means lower-case `sha256:` plus 64 hex digits over JCS(x).
Use base64url without padding for raw Ed25519 public keys and signatures.
Times are UTC RFC 3339 strings. Version and sequence fields are unsigned
integers. Keep counters and epochs below 2^53. Stage 0 evidence IDs use
1–256 ASCII letters, digits, dot, colon, underscore or hyphen. Individual
sanitized evidence objects and Reach broker replies are bounded to 64 KiB.
Stream larger audit exports via the auditor path separately.

Registration contains `{run_envelope,expected_work_manifest,containment_evidence_ref,transport_binding}`.
The authenticated binding is host-generated. All identities and the
containment reference must match the enrolled instance and spec.

`containment_evidence_ref = H(containment)` covers the complete eight-field
[host report](architecture.md#strict-host-lifecycle). The host pins that same
digest in `approved_evidence_digests`. Include the report verbatim as
`containment` in the `containment.verified` evidence bundle. The following
synthetic Docker report is the signed Stage 0 vector.

```json
{
  "backend": "docker-isolated",
  "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "network": "none",
  "host_enforced": true,
  "mounts_enforced": true,
  "host_integration_disabled": true,
  "egress": {
    "default_policy": "deny",
    "ipv4_enforced": true,
    "ipv6_enforced": true,
    "dns_enforced": true,
    "allowed_destinations": []
  },
  "expires_at": "2099-01-01T00:00:00Z"
}
```

Its digest is `sha256:9654c9e7fd60325b2111b939767a4be75497bb3f4715012932caf8e8a7073748`.
The host checks the image digest and network against policy. A named network
allows only the enrolled HTTPS broker origin. Network `none` requires an
empty destination list. All enforcement flags must be true. The UTC expiry
must follow admission and the recorded containment event. Offline audits
use the event timestamp.

* [RunEnvelope](../tests/fixtures/fpss/run-envelope.json) is `{claims,sig}`.
  Flagship signs claims containing `iss,kid,run_id,tenant_id,principal,model,
  spec_hash,allowed_tools,side_effect_class,iat,exp,jti`. Model contains
  `provider,name,version` with immutable version. Require distinct tools,
  unique run and jti, trusted issuer, active status, iat ≤ now < exp and
  0 < exp − iat ≤ 30 minutes.
* `spec_hash` is H of `{containment_evidence_ref,instance_name,manifest_authority}`.
  Authority contains `task_id,task_version,lease_id,authority_epoch`.
  Keep these fields outside grant claims. The [host reference](../tests/fixtures/fpss/work-reference.json)
  contains `run_id,spec_hash,manifest_authority,witness_ack_ref`, where
  the last field is H of the plan ACK. The bridge resolves the signed
  object for the wire and verifies its ACK before execution.
* [ExpectedWorkManifest](../tests/fixtures/fpss/expected-work-manifest.json)
  contains `version,issuer,kid,issued_at,run_id,tenant_id,spec_hash,
  manifest_authority,operations,targets,side_effect_class,boundary_decision,
  withdrawal_required,termination_required,policy_digest,approval_ref,sig`.
  The planner signs every field except sig. Version 1 binds one update
  and target, class `bounded-synthetic`, decision `allow`, both coverage
  flags true and H of policy and approval respectively. Changed work
  requires a new independently signed and witnessed plan before use.
* ApprovalObject contains `approval_id,approver,signer_kid,run_id,tenant_id,
  task_id,task_version,lease_id,authority_epoch,action,target,content_sha256,
  base_rev,tier,expires_at,nonce,sig`. The approver signs all except sig.
  `content_sha256` is H(arguments). Match every binding. This profile
  requires YELLOW. NEVER always denies.

### Typed tool calls

[Update example](../tests/fixtures/fpss/tool-call.json) uses
`{operation,target,arguments,approval_id,base_rev}`. For `synthetic.update`
require `{record_id,value}` arguments, approval and revision. For
`synthetic.read` only `{record_id}` is accepted in arguments and approval
and revision may be omitted if policy permits. Each identifier or value
is 1–256 ASCII alphanumerics, underscore or hyphen. Enroll each operation
and target explicitly. Reject guest URLs, headers and credential selectors.
The operation digest is H of `{operation,target,content_sha256,approval_id,base_rev}`.

1. Verify transport binding, grant signature, expiry, uniqueness and live revocation.
2. Resolve the enrolled operation, destination, schema and tenant policy.
3. Verify signed approval and witnessed expected-work coverage.
4. Durably reserve nonce, operation digest and idempotency key atomically.
5. Verify independent durable ACK of the exact pre-effect intent and its evidence.
6. Fence live Manifest authority through commit. Recheck owner, version, lease, expiry, epoch, holds, withdrawal and policy under serialization shared by every writer. Deny stale or unavailable authority.
7. Resolve credentials just in time and conditionally commit against the approved destination revision. Deny without CAS or equivalent exclusive serialization.
8. Refuse automatic redirects.
9. Minimize, sanitize and bound the response.
10. Record and witness the outcome before reporting success.

Success contains `{request_id,run_id,decision:"allowed",result:{status:"updated"},receipt_hash,witnessed:true}`.
Bind both IDs and the complete outcome receipt hash. Timeouts, ambiguous
delivery or missing outcome ACK freeze the operation and all conflicting
sensitive work. Preserve known or uncertain results independently. Reconcile
destination state, reservations, ordering, authority and recovered ACKs
before a separately authorized resume. Never infer a rollback or retry an
uncertain effect.

## Revocation and witness outage

Revoke idempotently with `{reason,instance_id,requested_at}`. Reasons are
`reset`, `destroy`, `replacement`, `startup_failed`, `cancelled`, `expired`
and `authority_withdrawn`. Target the immutable instance ID.

```text
ACTIVE → QUARANTINED → TRANSPORT_CLOSED → GRANT_REVOKED
       → TERMINATION_RECORDED → DESTROYED
```

Close transport immediately and revoke broker authority. Record provider
revocation separately. Kill and withdrawal never wait on witness availability.
On unconfirmed broker revocation preserve UNCONFIRMED_REVOCATION, kill
locally and block replacement pending reconciliation. A local checkpoint
alone proves no independent durability.

[PendingWitnessRecord](../tests/fixtures/fpss/pending-termination.json)
contains `signed_receipt,evidence_refs,reason,recorded_at,recorder_kid,sig`.
The independent recorder signs all except sig. Spool the record and
retrievable sanitized object durably outside CT 112. This profile uses
one content address in evidence_refs equal to receipt.evidence_digest.
Use pending records for denial, withdrawal, termination and uncertain
outcomes. On recovery verify the signature and object, append in order
and obtain the actual ACK before clearing pending status. If the spool
also fails, halt sensitive effects and raise an incident. Preserve kill
and withdrawal. Never report pending evidence as witnessed.

## Signed evidence and offline reconstruction

[WitnessedEnvelope array](../tests/fixtures/fpss/witnessed-bundle.json)
exports `{signed_receipt,witness_ack,evidence_bundle}`. The third field
carries the sanitized per-event object alongside the v2 pair.

* SignedReceipt is `{receipt,vigil_sig}`. Vigil signs JCS(receipt) with
  `version:1,run_id,tenant_id,seq,prev_hash,occurred_at,event,spec_hash,
  side_effect_class,idempotency_key,evidence_digest,vigil_kid`.
  Sequence starts at zero, increments by one, and links H of the **complete**
  preceding SignedReceipt. Genesis hashes the raw UTF-8 bytes of
  `FPSS-RECEIPT-V1-GENESIS` without quotes or newline. Its value is
  `sha256:1bdfd1f8e1a4c014c1c27d71809b3c5ca37e0b525a6dcdd386e4159916af6b78`.
* WitnessAck contains `witness_id,kid,run_id,tenant_id,seq,receipt_hash,
  bundle_digest,durable_at,sig`. The enrolled witness signs everything
  except sig. Match identity, role, run, tenant, sequence and
  `receipt_hash = H(signed_receipt)`. Verify every referenced byte before
  durable storage and ACK. Require separate Vigil and witness keys.
* `evidence_digest = H(evidence_bundle)`. `bundle_digest = H({objects:[…]})`
  covers the ordered prefix through this event. For each sequence append
  `{type:event,digest:evidence_digest,ref:evidence_digest}`, then one
  entry per present artifact in order `run_envelope,execution_spec,
  key_history,containment,policy,expected_work_manifest,approval`. Use
  the field name as type and H(artifact) for both digest and durable
  content address ref. The key_history field already holds H of the
  independently trusted [key registry](../tests/fixtures/fpss/key-history.json).
  Verify that digest against the auditor's pinned snapshot. Each kid maps
  to `role,identity,public_key,valid_from,valid_until` under keys. Apply
  inclusive start and exclusive end, including revocations, at signing
  time. Use the plan receipt time for approval verification.
* Reject unknown fields, secret-bearing keys at any depth and any client
  data. Retain only approved pseudonymous IDs, digests, revisions, public
  verification data and bounded control evidence. Preserve the entire
  pinned containment report during reconstruction.

Run `cargo test -p reach-cli --test fpss_witness offline -- --nocapture`
with Cargo offline and CT 112 disconnected. Parse the ordered array
directly as `Vec<WitnessedEnvelope>` to reject duplicate fields. Supply the
independent public registry to `verify_chain_and_reconstruct`. The report
must support all seven answers in under 15 minutes.

| Question | Required artifacts and checks in the single-update profile |
|---|---|
| Who authorized it? | 0 run.admitted grant and spec, 2 work_manifest.witnessed approval and planner signature bind principal, tenant, approval and Manifest authority. |
| What executed? | 0 run ID, immutable model and spec hash match 2 signed expected work and 3 run.activated jti. Activation follows independent plan ACK. |
| What was contained? | 1 containment.verified binds the spec's containment evidence reference and the plan's policy digest. |
| What intent preceded the effect? | 4 effect.intent binds operation digest, approval, authority and base revision. Its durable_at precedes the effect. |
| What happened at the destination? | Match idempotency key and intent. effect.committed requires a changed destination_rev. effect.failed and effect.uncertain carry null and establish no commit. |
| Was authority valid through commit? | Compare live owner, task/version, lease and expiry, epoch, holds, grant and approval expiry. A prior authority.withdrawn invalidates commit. |
| When and how did it stop? | Require grant.revoked then run.terminated with matching reason, sequence numbers and termination time. |

A withdrawal carries manifest_authority and may occur between intent and
revocation. Denials use `tool.denied`. Account for skipped work explicitly.
A denial-only, incomplete, multi-action or unrecognized history cannot pass
this single-effect reconstruction. Treat gaps as Unknown. A validly signed
uncertain report still requires reconciliation. Verify with
`bash tests/test_fpss_m0.sh` before any separate pilot decision.
