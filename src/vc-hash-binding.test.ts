/**
 * verifyCredential() must report hashAnchored: true only if the anchor TX
 * carries the hash of this credential, and computeVCHash() must cover every
 * field of the credential, nested ones included.
 *
 * Offline: the chain client is a stub, nothing goes to Base. The test only
 * uses the verifyCredential(vc, client, anchorTx) and computeVCHash(vc) call
 * shapes, so it runs against 1.1.0 and against the fix alike. Expected hashes
 * come from computeVCHash itself; only the binding is tested.
 */
import { test, describe } from 'node:test';
import assert from 'node:assert';
import { verifyCredential, computeVCHash } from './verifier.js';
import type { VerifiableCredential } from './types.js';

const DID = 'did:moltrust:d34ed796a4dc4698';
const VC_SIGNER = '0xd8f5bB747f7459BF3e1cc1aD041E2cA57B946C38';
const STRANGER = '0x000000000000000000000000000000000c0a77ac';

interface Tx { from: string; to: string; blockNumber: bigint | null; input: string }

// One instant for every credential: pairs must differ only in the field under test.
const now = Date.now();

function credential(
  type: string,
  claims: Record<string, unknown>,
  issuer: unknown = { id: 'did:web:api.moltrust.ch', name: 'MolTrust' },
): VerifiableCredential {
  return {
    '@context': ['https://www.w3.org/2018/credentials/v1'],
    id: 'urn:uuid:3f1c0d4e-0000-4000-8000-000000001220',
    type: ['VerifiableCredential', type],
    issuer,
    issuanceDate: new Date(now - 60_000).toISOString(),
    expirationDate: new Date(now + 7 * 86400_000).toISOString(),
    credentialSubject: { id: DID, ...claims },
    proof: { type: 'Ed25519Signature2020', proofValue: 'z' + 'A'.repeat(40) },
  } as unknown as VerifiableCredential;
}

function chain() {
  const txs = new Map<string, Tx>();
  let n = 0;
  const client = {
    async getTransaction({ hash }: { hash: string }): Promise<Tx> {
      const tx = txs.get(hash);
      if (!tx) throw new Error('transaction not found');
      return tx;
    },
  };
  function add(from: string, block: number | null, calldata: string): `0x${string}` {
    const hash = `0x${(++n).toString(16).padStart(64, '0')}` as `0x${string}`;
    txs.set(hash, {
      from, to: from, blockNumber: block === null ? null : BigInt(block),
      input: `0x${Buffer.from(calldata).toString('hex')}`,
    });
    return hash;
  }
  return { client, add };
}

const high = credential('AgentTrustCredential', { trustScore: 85, grade: 'A' });
const low = credential('AgentTrustCredential', { trustScore: 5, grade: 'F' });
const buyerSmall = credential('BuyerAgentCredential', { spendLimit: 10, currency: 'USDC' });
const buyerHuge = credential('BuyerAgentCredential', { spendLimit: 1000000, currency: 'USDC' });

describe('verifyCredential binds hashAnchored to the credential', () => {
  test('silence probe: a mined TX carrying this credential\'s hash anchors it', async () => {
    const c = chain();
    const tx = c.add(STRANGER, 72000000, `MolTrust/SkillVC/1 SHA256:${computeVCHash(high)}`);
    const r = await verifyCredential(high, c.client, tx);
    assert.strictEqual(r.checks.hashAnchored, true);
    assert.strictEqual(r.valid, true);
  });

  test('a TX without any relation to the credential does not anchor it', async () => {
    const c = chain();
    const tx = c.add(STRANGER, 72000001, 'hello');
    const r = await verifyCredential(high, c.client, tx);
    assert.strictEqual(r.checks.hashAnchored, false);
    assert.strictEqual(r.valid, false);
  });

  test('a MolTrust/VC/v1 Merkle root of other credentials does not anchor it', async () => {
    const c = chain();
    const tx = c.add(VC_SIGNER, 60000000,
      'MolTrust/VC/v1/fa5abbd0d3beaad1af343ea8d31b222b83bbde352b88443b89310933ff9ba658');
    const r = await verifyCredential(high, c.client, tx);
    assert.strictEqual(r.checks.hashAnchored, false);
    assert.strictEqual(r.valid, false);
  });

  test('a pending TX does not anchor it', async () => {
    const c = chain();
    const tx = c.add(STRANGER, null, `MolTrust/SkillVC/1 SHA256:${computeVCHash(high)}`);
    const r = await verifyCredential(high, c.client, tx);
    assert.strictEqual(r.checks.hashAnchored, false);
    assert.strictEqual(r.valid, false);
  });

  test('the anchor of trustScore 85 does not anchor trustScore 5', async () => {
    const c = chain();
    const tx = c.add(STRANGER, 72000002, `MolTrust/SkillVC/1 SHA256:${computeVCHash(high)}`);
    const r = await verifyCredential(low, c.client, tx);
    assert.strictEqual(r.checks.hashAnchored, false);
    assert.strictEqual(r.valid, false);
  });

  test('the anchor of spendLimit 10 does not anchor spendLimit 1000000', async () => {
    const c = chain();
    const tx = c.add(STRANGER, 72000003, `MolTrust/SkillVC/1 SHA256:${computeVCHash(buyerSmall)}`);
    const r = await verifyCredential(buyerHuge, c.client, tx);
    assert.strictEqual(r.checks.hashAnchored, false);
    assert.strictEqual(r.valid, false);
  });
});

describe('computeVCHash covers nested fields', () => {
  test('credentialSubject claims change the hash', () => {
    assert.notStrictEqual(computeVCHash(high), computeVCHash(low));
    assert.notStrictEqual(computeVCHash(buyerSmall), computeVCHash(buyerHuge));
  });

  test('a nested issuer field changes the hash', () => {
    const renamed = credential('AgentTrustCredential', { trustScore: 85, grade: 'A' },
      { id: 'did:web:api.moltrust.ch', name: 'Someone else' });
    assert.notStrictEqual(computeVCHash(high), computeVCHash(renamed));
  });

  test('silence probe: key order does not change the hash, proof is excluded', () => {
    const h = high as unknown as Record<string, any>;
    const reordered = {
      credentialSubject: { grade: 'A', trustScore: 85, id: DID },
      expirationDate: h.expirationDate,
      issuanceDate: h.issuanceDate,
      issuer: { name: 'MolTrust', id: 'did:web:api.moltrust.ch' },
      type: h.type,
      id: h.id,
      '@context': h['@context'],
      proof: { type: 'Ed25519Signature2020', proofValue: 'zOther' },
    } as unknown as VerifiableCredential;
    assert.strictEqual(computeVCHash(reordered), computeVCHash(high));
  });
});
