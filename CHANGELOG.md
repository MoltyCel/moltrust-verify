# Changelog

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

### Changed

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
