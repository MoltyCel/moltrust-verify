# Changelog

## Unreleased

### Breaking

- A JWS whose protected header has no `alg`, or an `alg` other than `EdDSA`,
  `Ed25519` or `ES256`, is now rejected (deny by default). Before, such a JWS
  was verified as Ed25519 regardless of its header. MolTrust-issued JWS carry
  `alg: EdDSA` and are not affected; third-party JWS without `alg` are. The
  next release is therefore a major version.

### Added

- `verifyJwsWithPublicKey(jws, pubKeyHex)` verifies ES256 (P-256) next to
  EdDSA. The key type must match `alg`; ES256 signatures must be raw r||s
  (64 bytes), DER is rejected. `verifyCredentialWithKey` uses it.

### Unchanged

- The on-chain key format (`resolvePublicKeyFromChain`) stays Ed25519-only.

## 1.1.0

- `verifyOutput`, `resolvePublicKey`, `verifyCredentialWithKey`.
