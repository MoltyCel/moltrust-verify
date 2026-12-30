# Changelog

## 1.2.1

### Changed

- `isExpired`, `verifyCredential` and `verifyCredentialWithKey` read the
  validity period from `validFrom` and `validUntil` (W3C VCDM v2). The v1 names
  `issuanceDate` and `expirationDate` are read when the v2 name is absent.
- A date that is present and cannot be read fails the check. This includes
  `null` and the empty string. A credential without an end date does not
  expire, as before; one without a start date is not valid, as before.
- Dates are read as ISO 8601 only. Other text that `Date.parse` accepts, such
  as `1/1/2099`, now fails the check. A time without a time zone is read as
  UTC; 1.2.0 read it as the host's local time. A day that does not exist,
  such as February 31, fails the check; 1.2.0 read it as a day in March.
- Type `VerifiableCredential`: `validFrom` and `validUntil` added.
  `issuanceDate` stays a `string`, so code written for 1.2.0 still compiles. A
  VCDM v2 credential may not have it at runtime.
- `verifyCredential`: the entry in `limitations` about the signature names
  `verifyCredentialWithKey` and `POST /credentials/verify`; the API path named
  before does not exist. `valid` and `checks` do not change through this.
- README opening, npm description and keywords rewritten.

## 1.2.0

### Security

- `verifyOutput` no longer returns `verified: true` for a record the anchored
  leaf does not commit to. Up to 1.1.0 it replayed the caller-supplied leaf to
  a root found in the anchor TX calldata, but never compared `agentDid` and
  `outputHash` with that leaf and accepted an anchor TX from any wallet. Any
  anchored proof therefore verified any DID/output claim. Upgrade if you call
  `verifyOutput`.
- `verifyCredentialWithKey` and `resolvePublicKey` no longer accept a key
  that any wallet anchored. Up to 1.1.0 the key was read from the calldata of
  whatever TX the caller passed, without checking its sender, and the JWS
  payload was never compared with the credential. A self-send with
  `MolTrust/DID/v1/<identifier>/<own key>` made any credential for that DID
  verify, with `method: 'onchain'` and no limitation. An anchor TX without a
  resolvable key returned `valid: true` (`partial-onchain`). Upgrade if you
  call `verifyCredentialWithKey` or `resolvePublicKey`.
- `verifyCredential` no longer reports `hashAnchored: true` for a TX that does
  not carry the credential's hash. Up to 1.1.0, when the calldata did not
  match, it fell back to `verifyDIDAnchor`, which only checks that the TX is
  mined, so any mined TX gave `hashAnchored: true` and `valid: true`. A pending
  TX carrying the hash also counted. Upgrade if you call `verifyCredential`
  with an anchor TX.
- `computeVCHash` (`MolTrustVerifier.computeHash`) now covers nested fields.
  Up to 1.1.0 it passed the top-level key list to `JSON.stringify` as a
  replacer, which also filters every nested object: claims in
  `credentialSubject` and fields of an `issuer` object other than `id` were
  not hashed. Two credentials differing only in, say, `trustScore` had the
  same hash, so an anchor of one also anchored the other.

### Changed

- `computeVCHash` is SHA-256 over the credential without `proof` as JSON with
  object keys sorted at every level (no whitespace, `undefined` fields
  omitted). **Hashes differ from 1.1.0 for every credential**; a hash anchored
  with 1.1.0 no longer matches. MolTrust's own credential anchors
  (`MolTrust/VC/v1/<merkle root>`) never used this hash and are not affected.
- `verifyCredential` sets `hashAnchored` from the calldata check alone:
  `true` only for a mined TX whose calldata carries `computeVCHash(vc)`,
  otherwise `false` with a limitation. The anchor sender is not checked; a
  matching anchor shows that the hash was published at that block, not who
  issued the credential, and the result says so in `limitations`.
- `verifyTxCalldata` and `verifySkillAnchor` return `verified: false` for a
  pending TX and for empty expected content.

- `verifyOutput` recomputes the leaf as
  `sha256(outputHash|agentDid|producedAt|confidence)`, the rule the MolTrust
  API uses, and requires it to equal `merkleProof.leaf`.
- New options `producedAt` (string, as the API returns it) and `confidence`
  (number, serialized like a Python float, or a string used verbatim).
  Without them the result is `verified: false`. Callers that pass only
  `agentDid`, `outputHash` and `merkleProof` still compile but no longer
  verify.
- The anchor TX must be a self-send from a MolTrust IPR anchor signer
  (`IPR_ANCHOR_SIGNERS`; the legacy signer `0x3802…38F5` only before block
  52527148) and its calldata must be exactly `MolTrust/IPR/v1/<root>`.
  Override with the `anchorSigners` option.
- `resolvePublicKey` returns a key only from a mined self-send by a DID-key
  anchor signer (`DID_KEY_ANCHOR_SIGNERS`, same wallets and block limit as
  the IPR signers), with calldata exactly
  `MolTrust/DID/v1/<identifier>/<64 lowercase hex>`, for a `did:moltrust` DID.
  `VerifierOptions.anchorWallet` (declared before, never read) or the new
  `anchorSigners` override the list.
- `verifyCredentialWithKey` is `valid` only if, in addition, the JWS header
  is plain `EdDSA`, the JWS payload is the credential without `proof`
  (directly or as the `vc` claim, `sub` equal to `credentialSubject.id`), and
  `issuer` is `credentialSubject.id`. New checks `payloadBound` and
  `issuerIsKeyHolder`. An unresolvable key now gives `valid: false`.

### Added

- Exports `computeIprLeaf`, `IPR_ANCHOR_SIGNERS`, `DID_KEY_ANCHOR_SIGNERS`,
  type `IprAnchorSigner`.

## 1.1.0

- `verifyOutput`, `resolvePublicKey`, `verifyCredentialWithKey`.
