import { createHash, verify as cryptoVerify, createPublicKey } from 'node:crypto';

import type { VerifiableCredential, VerificationResult } from './types.js';
import { verifyTxCalldata, resolveERC8004Agent, resolvePublicKeyFromChain } from './chain.js';
import type { IprAnchorSigner } from './ipr.js';

// ISO 8601 date or date-time; group 1 is the time, group 2 the time zone.
const ISO_DATE = /^\d{4}-\d{2}-\d{2}([Tt ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?([Zz]|[+-]\d{2}:?\d{2})?)?$/;

/**
 * Milliseconds since epoch, or NaN (every comparison false) if unreadable.
 * Only ISO 8601 is read. A time without a zone is UTC: Date.parse would take
 * the host's local time, and the verdict would differ from host to host.
 * A day that does not exist is unreadable: Date.parse turns February 31 into
 * March 3.
 */
function readDate(value: unknown): number {
  if (typeof value !== 'string') return NaN;
  const match = ISO_DATE.exec(value);
  if (!match) return NaN;
  const iso = value.replace(' ', 'T').toUpperCase();
  const ms = Date.parse(match[1] && !match[2] ? `${iso}Z` : iso);
  if (Number.isNaN(ms)) return NaN;
  const day = iso.slice(0, 10);
  return new Date(`${day}T00:00:00Z`).toISOString().slice(0, 10) === day ? ms : NaN;
}

/**
 * True if the VC has not expired. The end is validUntil (VCDM v2) or, if that
 * is absent, expirationDate (v1). No end date = does not expire. An end date
 * that is present and cannot be read fails the check.
 */
export function checkExpiry(vc: VerifiableCredential): boolean {
  const end: unknown = vc.validUntil !== undefined ? vc.validUntil : vc.expirationDate;
  if (end === undefined) return true;
  return readDate(end) > Date.now();
}

/**
 * True if the VC's validity has begun. The start is validFrom (VCDM v2) or, if
 * that is absent, issuanceDate (v1). A missing or unreadable start fails.
 */
export function checkIssuanceDate(vc: VerifiableCredential): boolean {
  const start: unknown = vc.validFrom !== undefined ? vc.validFrom : vc.issuanceDate;
  return readDate(start) <= Date.now();
}

/**
 * SHA-256 (hex) of the credential without its proof, over JSON with object
 * keys sorted at every level (canonicalJson). Every field counts, nested ones
 * included; key order does not.
 *
 * Up to 1.1.0 the top-level key list was passed to JSON.stringify as a
 * replacer, which filters nested objects by the same list: claims in
 * credentialSubject and fields of an issuer object other than `id` were not
 * hashed. Hashes computed by 1.1.0 differ from these.
 */
export function computeVCHash(vc: VerifiableCredential): string {
  const { proof: _proof, ...vcWithoutProof } = vc;
  return createHash('sha256').update(canonicalJson(vcWithoutProof)).digest('hex');
}

/** Extract DID from credential subject */
export function extractDID(vc: VerifiableCredential): string {
  return vc.credentialSubject.id || '';
}

/** JSON with object keys sorted at every level (for structural comparison). */
export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    return `{${Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value) ?? 'null';
}

function decodeJsonSegment(segment: string): any {
  if (!/^[A-Za-z0-9_-]*$/.test(segment)) throw new Error('not base64url');
  return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
}

/**
 * True if the JWS payload is the credential without its proof, either as the
 * payload itself or as its `vc` claim (VC-JWT shape). In the VC-JWT shape a
 * `sub`, if present, must equal credentialSubject.id.
 */
function payloadBindsCredential(payload: any, vc: VerifiableCredential, did: string): boolean {
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) return false;
  const { proof: _proof, ...unsigned } = vc;
  const expected = canonicalJson(unsigned);
  if (canonicalJson(payload) === expected) return true;
  if (payload.vc !== undefined && canonicalJson(payload.vc) === expected) {
    return payload.sub === undefined || payload.sub === did;
  }
  return false;
}

/**
 * Verify a VC's Ed25519 signature using a public key resolved from Base L2.
 * This is the full offline verification path — no MolTrust API needed.
 *
 * valid is true only if all of the following hold:
 * 1. The credential is not expired and not issued in the future.
 * 2. The anchor TX is a self-send from a DID-key anchor signer whose calldata
 *    carries a key for credentialSubject.id (resolvePublicKeyFromChain).
 * 3. proof.jws is a compact EdDSA JWS that verifies under that key.
 * 4. The JWS payload is this credential without its proof (payloadBound).
 * 5. issuer is credentialSubject.id: the anchored key is the subject's own,
 *    it cannot sign on behalf of another issuer (issuerIsKeyHolder).
 *
 * Up to 1.1.0, (2) accepted a TX from any sender, (4) was not checked, and
 * an unresolvable key returned valid: true (method partial-onchain).
 */
export async function verifyCredentialWithKey(
  vc: VerifiableCredential,
  anchorTx: `0x${string}`,
  client: any,
  signers?: readonly IprAnchorSigner[],
): Promise<VerificationResult> {
  const did = extractDID(vc);
  const limitations: string[] = [
    'Key rotation and DID revocation are not on-chain — a key anchored earlier still verifies offline',
  ];

  // 1. Expiry check
  const notExpired = checkExpiry(vc) && checkIssuanceDate(vc);

  // 2. JWS presence
  const jwsPresent = !!(vc.proof?.jws && vc.proof.jws.length > 0);

  // 3. Resolve public key from chain
  const pubKeyHex = await resolvePublicKeyFromChain(client, did, anchorTx, signers);

  if (!pubKeyHex) {
    // No key, no signature check: never valid (no fallback on the permissive side).
    limitations.push('Public key not resolvable from provided anchor TX (not a MolTrust DID-key anchor for this DID)');
    return {
      valid: false,
      did,
      method: 'partial-onchain',
      checks: {
        notExpired,
        hashAnchored: null,
        erc8004Exists: null,
        jwsPresent,
        signatureVerified: null,
        payloadBound: null,
        issuerIsKeyHolder: null,
      },
      limitations,
      checkedAt: new Date().toISOString(),
    };
  }

  // 4. Verify Ed25519 signature, then bind the payload to this credential
  let signatureVerified: boolean | null = null;
  let payloadBound: boolean | null = null;
  if (jwsPresent && vc.proof?.jws) {
    try {
      const jws = vc.proof.jws;
      const parts = jws.split('.');
      if (parts.length !== 3) throw new Error('not a compact JWS');
      const header = decodeJsonSegment(parts[0]);
      if (header === null || typeof header !== 'object' || header.alg !== 'EdDSA' ||
          header.b64 === false || header.crit !== undefined) {
        throw new Error('unsupported JWS header');
      }
      const signingInput = `${parts[0]}.${parts[1]}`;
      const signature = Buffer.from(parts[2], 'base64url');
      const pubKeyBytes = Buffer.from(pubKeyHex, 'hex');

      // Build Ed25519 public key in DER format for Node crypto
      // Ed25519 public key DER prefix: 302a300506032b6570032100
      const derPrefix = Buffer.from('302a300506032b6570032100', 'hex');
      const derKey = Buffer.concat([derPrefix, pubKeyBytes]);
      const publicKey = createPublicKey({ key: derKey, format: 'der', type: 'spki' });

      signatureVerified = cryptoVerify(
        null,
        Buffer.from(signingInput),
        publicKey,
        signature,
      );
      if (signatureVerified) {
        payloadBound = payloadBindsCredential(decodeJsonSegment(parts[1]), vc, did);
        if (!payloadBound) {
          limitations.push('JWS payload is not this credential — the signature does not cover its claims');
        }
      }
    } catch {
      signatureVerified = false;
    }
  }

  // 5. The key is the subject's, so the subject is the only issuer it can sign for.
  const issuerId = typeof vc.issuer === 'string' ? vc.issuer : vc.issuer?.id;
  const issuerIsKeyHolder = issuerId === did;
  if (!issuerIsKeyHolder) {
    limitations.push('issuer is not credentialSubject.id — the anchored key can only sign for its own DID');
  }

  const valid = notExpired && signatureVerified === true && payloadBound === true && issuerIsKeyHolder;

  return {
    valid,
    did,
    method: 'onchain',
    checks: {
      notExpired,
      hashAnchored: null,
      erc8004Exists: null,
      jwsPresent,
      signatureVerified,
      payloadBound,
      issuerIsKeyHolder,
    },
    limitations,
    checkedAt: new Date().toISOString(),
  };
}

/** Extract ERC-8004 agent ID from DID if present */
export function extractERC8004AgentId(vc: VerifiableCredential): number | null {
  const subject = vc.credentialSubject;
  if (subject.erc8004Registered && subject.erc8004AgentId) {
    return Number(subject.erc8004AgentId);
  }
  // Check if the credential itself references an agent ID
  if (typeof subject.agentId === 'number') return subject.agentId;
  return null;
}

/**
 * Verify a VC with maximum offline capability.
 *
 * What can be verified on-chain (without MolTrust API):
 * - VC hash integrity: a mined anchor TX whose calldata carries
 *   computeVCHash(vc) (checks.hashAnchored); any other TX gives false
 * - Expiry and issuance date
 * - ERC-8004 agent existence on Base IdentityRegistry
 *
 * Up to 1.1.0 any mined TX gave hashAnchored: true (DID-anchor fallback),
 * and computeVCHash ignored nested fields.
 *
 * What this function does not verify:
 * - Ed25519 signature (see verifyCredentialWithKey)
 * - Revocation status (not on-chain)
 * - Trust score (behavioral data, by design not on-chain)
 */
export async function verifyCredential(
  vc: VerifiableCredential,
  client: any,
  anchorTxHash?: `0x${string}`,
  identityRegistry?: `0x${string}`
): Promise<VerificationResult> {
  const did = extractDID(vc);
  const limitations: string[] = [];

  // 1. Expiry check (always offline)
  const notExpired = checkExpiry(vc) && checkIssuanceDate(vc);

  // 2. JWS presence check
  const jwsPresent = !!(vc.proof?.jws && vc.proof.jws.length > 0);

  // 3. Signature: not checked here, see verifyCredentialWithKey
  const signatureVerified = null;
  limitations.push(
    'Signature not checked by verifyCredential — use verifyCredentialWithKey with the anchor TX of the DID key, or the MolTrust API (POST /credentials/verify)'
  );

  // 4. Hash anchor check (if TX hash provided). Only a mined TX whose calldata
  //    carries this credential's hash anchors it. A TX that merely exists
  //    (up to 1.1.0 the DID-anchor fallback) says nothing about the credential.
  let hashAnchored: boolean | null = null;
  if (anchorTxHash) {
    const vcHash = computeVCHash(vc);
    const anchorResult = await verifyTxCalldata(client, anchorTxHash, vcHash);
    hashAnchored = anchorResult.verified;
    if (hashAnchored) {
      limitations.push(
        'Anchor sender not checked — the anchor shows that this hash was published at that block, not who issued the credential'
      );
    } else {
      limitations.push('Anchor TX is not mined or its calldata does not carry this credential\'s hash');
    }
  } else {
    hashAnchored = null;
    limitations.push('No anchor TX hash provided — on-chain hash integrity not checked');
  }

  // 5. ERC-8004 existence check
  let erc8004Exists: boolean | null = null;
  const agentId = extractERC8004AgentId(vc);
  if (agentId !== null) {
    const agentInfo = await resolveERC8004Agent(client, agentId, identityRegistry);
    erc8004Exists = agentInfo.exists;
  } else {
    erc8004Exists = null;
  }

  // Determine overall validity
  // Valid = not expired + (hash anchored if provided) + (ERC-8004 exists if applicable)
  const anchorOk = hashAnchored === null || hashAnchored === true;
  const erc8004Ok = erc8004Exists === null || erc8004Exists === true;
  const valid = notExpired && anchorOk && erc8004Ok;

  return {
    valid,
    did,
    method: anchorTxHash ? 'onchain' : 'partial-onchain',
    checks: {
      notExpired,
      hashAnchored,
      erc8004Exists,
      jwsPresent,
      signatureVerified,
    },
    limitations,
    checkedAt: new Date().toISOString(),
  };
}
