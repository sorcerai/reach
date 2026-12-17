# SYNTHETIC TEST KEY ONLY

All six Ed25519 keypairs are public test vectors. For each key ID in
`key-history.json`, the 32-byte seed is SHA-256 of the UTF-8 bytes of
`SYNTHETIC TEST KEY ONLY/` followed by the ID, without a newline.
The integration tests derive the signing keys from this public recipe
and check their public halves. Never enroll these keys outside tests.

The fixed run uses a historical clock on 2026-01-01. The signed planner
object and the smaller host work reference are distinct. The pending
record is an alternate outage path for the last event. Its recovered
object is the last envelope's evidence_bundle. Run the offline drill with
`cargo test -p reach-cli --test fpss_witness offline -- --nocapture`.
