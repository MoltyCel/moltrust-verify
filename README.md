# @moltrust/verify: check an agent's credential without trusting our server

Check a W3C Verifiable Credential of an AI agent against the Base blockchain from your own process, with no call to the MolTrust API.

```bash
npm install @moltrust/verify
```

```js
const { MolTrustVerifier } = require('@moltrust/verify');

(async () => {
  const verifier = new MolTrustVerifier();
  const vc = { issuer: 'did:moltrust:example', credentialSubject: { id: 'did:moltrust:agent' },
               issuanceDate: '2026-01-01T00:00:00Z', expirationDate: '2026-06-01T00:00:00Z' };
  console.log('expired:', verifier.isExpired(vc));
  console.log('hash:', verifier.computeHash(vc));
  console.log(await verifier.resolveERC8004(33553)); // reads Base mainnet
})();
```

The hash is what an anchor transaction on Base carries; pass its transaction id to `verifyCredential` to compare the two. Full signature verification needs the issuer key, see the table of checks below.

## Usage

```typescript
import { MolTrustVerifier } from '@moltrust/verify';

const verifier = new MolTrustVerifier({
  rpcUrl: 'https://mainnet.base.org', // no MolTrust API call
});

// Verify a credential with no MolTrust API call (reads Base)
const result = await verifier.verifyCredential(vc, '0xanchorTxHash...');
// { valid: true, method: 'onchain', checks: {...}, limitations: [...] }

// Check ERC-8004 agent existence on Base
const agent = await verifier.resolveERC8004(33553);
// { exists: true, owner: '0x...', tokenURI: '...', agentId: 33553 }

// Verify a skill VC anchor TX
const anchor = await verifier.verifySkillAnchor('0xtxhash', 'sha256:abc...');
// { verified: true, blockNumber: 43748469n }

// Pure offline checks (no RPC needed)
verifier.isExpired(vc);      // boolean
verifier.computeHash(vc);    // SHA-256 hex, keys sorted at every level, proof excluded
verifier.extractDID(vc);     // 'did:moltrust:...'
```

## What is verified on-chain

| Check | Status | Method |
|---|---|---|
| Validity period | Always offline | Date comparison: `validFrom` / `validUntil`, else `issuanceDate` / `expirationDate`. ISO 8601 only; no time zone means UTC |
| VC hash integrity | On-chain | Mined TX whose calldata carries `computeHash(vc)`; sender not checked |
| ERC-8004 agent existence | On-chain | IdentityRegistry.ownerOf() |
| DID anchor TX existence (`verifyDIDAnchor`) | On-chain | Base L2 TX lookup; existence only, not bound to the DID |
| Skill VC anchor | On-chain | Calldata: `MolTrust/SkillVC/1 SHA256:<hash>` |
| Ed25519 signature (`verifyCredential`) | Not yet | Public key not on-chain (Protocol v0.5) |
| Ed25519 signature (`verifyCredentialWithKey`) | On-chain key | Key from a MolTrust DID-key anchor TX (self-send by a MolTrust signer); JWS over the credential; issuer = subject |
| Revocation status | Not yet | Not on-chain (Protocol v0.5) |
| Trust score | By design not | Behavioral data stays off-chain |

## Honest limitations (Protocol v0.5)

An agent's Ed25519 public key is on Base only if MolTrust has anchored it there.
`verifyCredential` does not check a signature; use the MolTrust API (`POST /credentials/verify`) for that.
`verifyCredentialWithKey` checks it without the API when the key is anchored and the issuer is the subject.

What works without the MolTrust API (the chain checks read Base over RPC):
- VC validity period checks
- VC hash integrity against on-chain anchor TX calldata (who sent the anchor is not checked)
- ERC-8004 agent existence on Base IdentityRegistry
- Anchor TX existence on Base L2 (`verifyDIDAnchor`; does not bind the TX to a DID)

> The current version verifies part of a credential without the API and says which part needs it.

## AAE verdict records: use moltrust-verify (Python)

This package does not verify AAE verdict records (AER receipts from
`moltrust-enforce` or the MolTrust enforce API). Recompute those offline with the
`moltrust-verify` command from the Python package `moltrust-enforce`:

```bash
pip install moltrust-enforce
moltrust-verify --input receipt.json --trust-list trust-list.json
```

It checks integrity, evidence signatures against your trust list, freshness and
recomputes the verdict (V1 to V4). The two tools share a name prefix and no code.
A JavaScript verifier for AAE records is not available.

## API

### `new MolTrustVerifier(options?)`

| Option | Type | Default | Description |
|---|---|---|---|
| rpcUrl | string | https://mainnet.base.org | Base L2 RPC endpoint |
| identityRegistry | 0x... | 0x8004...a432 | ERC-8004 IdentityRegistry |

### `verifier.verifyCredential(vc, anchorTxHash?)`

Returns `VerificationResult`:
```typescript
{
  valid: boolean;
  did: string;
  method: 'onchain' | 'partial-onchain';
  checks: {
    notExpired: boolean;
    hashAnchored: boolean | null;      // null = no anchor TX given; true only if the TX carries computeHash(vc)
    erc8004Exists: boolean | null;
    jwsPresent: boolean;
    signatureVerified: boolean | null; // null = not possible offline
  };
  limitations: string[];
  checkedAt: string;
}
```

### `verifier.resolveERC8004(agentId)`
### `verifier.verifySkillAnchor(txHash, skillHash)`
### `verifier.verifyDIDAnchor(txHash, did)`
### `verifier.isExpired(vc)` — no RPC needed
### `verifier.computeHash(vc)` — no RPC needed
### `verifier.extractDID(vc)` — no RPC needed
