/**
 * verifyCredentialWithKey() must only return valid: true for a credential
 * whose JWS was made with a key MolTrust anchored for the subject DID, over
 * the credential itself.
 *
 * Offline: the chain client is a stub, nothing goes to Base. The test only
 * uses the verifyCredentialWithKey(vc, anchorTx, client) call shape, so it
 * runs against 1.1.0 and against the fix alike.
 */
import { test, describe } from 'node:test';
import assert from 'node:assert';
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { verifyCredentialWithKey } from './verifier.js';
import type { VerifiableCredential } from './types.js';

const DID = 'did:moltrust:d34ed796a4dc4698';
const ID = 'd34ed796a4dc4698';
const LEGACY = '0x380238347e58435f40B4da1F1A045A271D5838F5';
const CURRENT = '0xD63f988201A0Bd184deaB7D4e97b1717B25a5800';
const STRANGER = '0x000000000000000000000000000000000c0a77ac';

interface Tx { from: string; to: string; blockNumber: bigint; input: string }

function keypair(): { raw: string; privateKey: KeyObject } {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('hex');
  return { raw, privateKey };
}

function b64u(v: unknown): string {
  return Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url');
}

function jws(privateKey: KeyObject, payload: unknown): string {
  const input = `${b64u({ alg: 'EdDSA' })}.${b64u(payload)}`;
  return `${input}.${sign(null, Buffer.from(input), privateKey).toString('base64url')}`;
}

function credential(type: string, claims: Record<string, unknown>): VerifiableCredential {
  const now = Date.now();
  return {
    '@context': ['https://www.w3.org/2018/credentials/v1'],
    type: ['VerifiableCredential', type],
    issuer: DID,
    issuanceDate: new Date(now - 60_000).toISOString(),
    expirationDate: new Date(now + 7 * 86_400_000).toISOString(),
    credentialSubject: { id: DID, ...claims },
  };
}

function withProof(vc: VerifiableCredential, token: string): VerifiableCredential {
  return {
    ...vc,
    proof: {
      type: 'JsonWebSignature2020',
      created: new Date().toISOString(),
      verificationMethod: `${DID}#key-1`,
      proofPurpose: 'assertionMethod',
      jws: token,
    },
  };
}

function chain(txs: Record<string, Tx>) {
  return {
    getTransaction: async ({ hash }: { hash: string }) => {
      const tx = txs[hash];
      if (!tx) throw new Error('not found');
      return { hash, ...tx };
    },
  };
}

function anchorTx(from: string, block: number, key: string, to = from): Tx {
  return {
    from, to, blockNumber: BigInt(block),
    input: '0x' + Buffer.from(`MolTrust/DID/v1/${ID}/${key}`).toString('hex'),
  };
}

const holder = keypair();
const attacker = keypair();
const H = (n: number) => ('0x' + n.toString(16).padStart(64, '0')) as `0x${string}`;
const client = chain({
  [H(1)]: anchorTx(LEGACY, 43992036, holder.raw),
  [H(2)]: anchorTx(CURRENT, 60000000, holder.raw),
  [H(3)]: anchorTx(STRANGER, 72000000, attacker.raw),
  [H(4)]: anchorTx(LEGACY, 52527148, attacker.raw),
  [H(5)]: anchorTx(CURRENT, 60000001, attacker.raw, STRANGER),
  [H(6)]: { from: STRANGER, to: STRANGER, blockNumber: 72000001n, input: '0x' + Buffer.from('hello').toString('hex') },
});

const trust = credential('AgentTrustCredential', { trustScore: 85 });
const buyer = credential('BuyerAgentCredential', { spendLimit: 1000000, currency: 'USDC' });
const unrelated = { msg: 'unrelated payload', nonce: 42 };

describe('verifyCredentialWithKey binds key provenance and payload', () => {
  test('silence probe: holder key anchored by a MolTrust signer, JWS over the credential', async () => {
    for (const tx of [H(1), H(2)]) {
      const r = await verifyCredentialWithKey(withProof(trust, jws(holder.privateKey, trust)), tx, client);
      assert.strictEqual(r.valid, true, `anchor ${tx}`);
      assert.strictEqual(r.checks.signatureVerified, true);
    }
  });

  test('report: key from a self-send by any wallet is not the DID key', async () => {
    const r = await verifyCredentialWithKey(withProof(buyer, jws(attacker.privateKey, unrelated)), H(3), client);
    assert.strictEqual(r.valid, false);
  });

  test('an anchor TX without a resolvable key is not valid', async () => {
    const r = await verifyCredentialWithKey(withProof(buyer, jws(attacker.privateKey, unrelated)), H(6), client);
    assert.strictEqual(r.valid, false);
  });

  test('a genuine signature over another payload does not cover these claims', async () => {
    const r = await verifyCredentialWithKey(withProof(buyer, jws(holder.privateKey, trust)), H(1), client);
    assert.strictEqual(r.valid, false);
  });

  test('legacy signer after its rotation block and non-self-sends are refused', async () => {
    for (const tx of [H(4), H(5)]) {
      const r = await verifyCredentialWithKey(withProof(buyer, jws(attacker.privateKey, buyer)), tx, client);
      assert.strictEqual(r.valid, false, `anchor ${tx}`);
    }
  });
});
