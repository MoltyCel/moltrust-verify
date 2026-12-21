# Changelog

## 1.2.0

### Security

- `verifyOutput` no longer returns `verified: true` for a record the anchored
  leaf does not commit to. Up to 1.1.0 it replayed the caller-supplied leaf to
  a root found in the anchor TX calldata, but never compared `agentDid` and
  `outputHash` with that leaf and accepted an anchor TX from any wallet. Any
  anchored proof therefore verified any DID/output claim. Upgrade if you call
  `verifyOutput`.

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

### Added

- Exports `computeIprLeaf` and `IPR_ANCHOR_SIGNERS`, type `IprAnchorSigner`.

## 1.1.0

- `verifyOutput`, `resolvePublicKey`, `verifyCredentialWithKey`.
