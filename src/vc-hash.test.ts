/**
 * computeVCHash() form and verifyCredential()/verifyTxCalldata() anchor rules
 * of 1.2.0. Offline, stub chain client.
 */
import { test, describe } from 'node:test';
import assert from 'node:assert';
import { createHash } from 'node:crypto';
import { verifyCredential, computeVCHash } from './verifier.js';
import { verifyTxCalldata, verifySkillAnchor } from './chain.js';
import type { VerifiableCredential } from './types.js';

const DID = 'did:moltrust:d34ed796a4dc4698';

const fixed = {
  '@context': ['https://www.w3.org/2018/credentials/v1'],
  type: ['VerifiableCredential', 'AgentTrustCredential'],
  issuer: { name: 'MolTrust', id: 'did:web:api.moltrust.ch' },
  issuanceDate: '2026-12-21T00:00:00Z',
  credentialSubject: { trustScore: 85, id: DID, tags: [{ b: 2, a: 1 }] },
  proof: { type: 'Ed25519Signature2020', proofValue: 'zX' },
} as unknown as VerifiableCredential;

function stub(txs: Record<string, { blockNumber: bigint | null; input: string }>) {
  return {
    async getTransaction({ hash }: { hash: string }) {
      if (!txs[hash]) throw new Error('transaction not found');
      return { from: '0x01', to: '0x01', ...txs[hash] };
    },
  };
}
const hex = (s: string) => `0x${Buffer.from(s).toString('hex')}`;
const H = (n: number) => `0x${String(n).padStart(64, '0')}` as `0x${string}`;

describe('computeVCHash', () => {
  test('is SHA-256 over keys sorted at every level, proof excluded', () => {
    const canonical =
      '{"@context":["https://www.w3.org/2018/credentials/v1"],' +
      '"credentialSubject":{"id":"did:moltrust:d34ed796a4dc4698","tags":[{"a":1,"b":2}],"trustScore":85},' +
      '"issuanceDate":"2026-12-21T00:00:00Z",' +
      '"issuer":{"id":"did:web:api.moltrust.ch","name":"MolTrust"},' +
      '"type":["VerifiableCredential","AgentTrustCredential"]}';
    assert.strictEqual(computeVCHash(fixed), createHash('sha256').update(canonical).digest('hex'));
  });

  test('objects inside arrays are covered', () => {
    const other = JSON.parse(JSON.stringify(fixed));
    other.credentialSubject.tags[0].a = 9;
    assert.notStrictEqual(computeVCHash(other), computeVCHash(fixed));
  });

  test('undefined fields are ignored as in JSON', () => {
    const withUndefined = { ...fixed, expirationDate: undefined } as unknown as VerifiableCredential;
    assert.strictEqual(computeVCHash(withUndefined), computeVCHash(fixed));
  });
});

describe('verifyTxCalldata', () => {
  test('mined TX with the content verifies', async () => {
    const c = stub({ [H(1)]: { blockNumber: 5n, input: hex('x abc y') } });
    assert.deepStrictEqual(await verifyTxCalldata(c, H(1), 'abc'), { verified: true, blockNumber: 5n });
  });

  test('pending TX, unknown TX and empty expected content do not verify', async () => {
    const c = stub({ [H(1)]: { blockNumber: null, input: hex('abc') }, [H(2)]: { blockNumber: 5n, input: hex('abc') } });
    assert.strictEqual((await verifyTxCalldata(c, H(1), 'abc')).verified, false);
    assert.strictEqual((await verifyTxCalldata(c, H(3), 'abc')).verified, false);
    assert.strictEqual((await verifyTxCalldata(c, H(2), '')).verified, false);
  });

  test('verifySkillAnchor refuses a pending TX', async () => {
    const c = stub({ [H(1)]: { blockNumber: null, input: hex('MolTrust/SkillVC/1 SHA256:abc') } });
    assert.strictEqual((await verifySkillAnchor(c, H(1), 'sha256:abc')).verified, false);
  });
});

describe('verifyCredential anchor result', () => {
  const vc = { ...fixed, expirationDate: new Date(Date.now() + 86400_000).toISOString() } as unknown as VerifiableCredential;

  test('matching anchor: hashAnchored true, sender limitation stated', async () => {
    const c = stub({ [H(1)]: { blockNumber: 5n, input: hex(`MolTrust/SkillVC/1 SHA256:${computeVCHash(vc)}`) } });
    const r = await verifyCredential(vc, c, H(1));
    assert.strictEqual(r.checks.hashAnchored, true);
    assert.strictEqual(r.valid, true);
    assert.strictEqual(r.method, 'onchain');
    assert.ok(r.limitations.some((l) => l.startsWith('Anchor sender not checked')));
  });

  test('hash anchored by 1.1.0 (nested fields dropped) no longer matches', async () => {
    const { proof: _p, ...rest } = vc as unknown as Record<string, unknown>;
    const legacy = createHash('sha256').update(JSON.stringify(rest, Object.keys(rest).sort())).digest('hex');
    const c = stub({ [H(1)]: { blockNumber: 5n, input: hex(`MolTrust/SkillVC/1 SHA256:${legacy}`) } });
    const r = await verifyCredential(vc, c, H(1));
    assert.strictEqual(r.checks.hashAnchored, false);
    assert.strictEqual(r.valid, false);
  });

  test('TX that exists but does not carry the hash: false with reason', async () => {
    const c = stub({ [H(1)]: { blockNumber: 5n, input: hex('a1b2') } });
    const r = await verifyCredential(vc, c, H(1));
    assert.strictEqual(r.checks.hashAnchored, false);
    assert.strictEqual(r.valid, false);
    assert.ok(r.limitations.some((l) => l.includes('does not carry this credential\'s hash')));
  });

  test('RPC failure: false, never true', async () => {
    const c = { async getTransaction() { throw new Error('rpc down'); } };
    const r = await verifyCredential(vc, c, H(1));
    assert.strictEqual(r.checks.hashAnchored, false);
    assert.strictEqual(r.valid, false);
  });
});
