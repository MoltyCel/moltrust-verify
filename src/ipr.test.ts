import { test, describe } from 'node:test';
import assert from 'node:assert';
import { createHash } from 'node:crypto';
import { verifyOutput, computeIprLeaf, pythonFloatRepr, IPR_ANCHOR_SIGNERS } from './ipr.js';
import type { MerkleProof, VerifyOutputOptions } from './ipr.js';
import { MolTrustVerifier } from './index.js';

// Public IPR record c1f54fd0-1db6-4224-896c-5459f855ac6c
// (GET https://api.moltrust.ch/vc/ipr/agent/did:moltrust:d34ed796a4dc4698),
// anchored by the legacy signer in block 44262559.
const REC = {
  agentDid: 'did:moltrust:d34ed796a4dc4698',
  outputHash: 'sha256:' + 'b'.repeat(64),
  producedAt: '2026-03-29T08:30:00+00:00',
  confidence: 0.7,
};
const REC_PROOF: MerkleProof = {
  leaf: '1d187ff6641842988209e0d60d58f05617371fbd9adc4f6d9f61e613acdc7f25',
  root: '6449fd23c934ab2716ef57e5a34fc69c6ec55f761d1dca03fb06bf7b23d1a063',
  leaf_index: 1,
  proof: [
    'cf0cd51c08975182709abee74481cc9ffd25c7fffe095dc7db9a4eb1cc9ecdae',
    '914d7736e91e1ab3e92747eebbfd0332cc7dac6060d4a64e98c5948f8b92651a',
    'bbff2d0ac36633661e60ab938675b8b74bcc75db7d4894ab45b89d3b6fa42d5a',
    '6c0ed58c89e0f08a4a1c070b6fb0d05396a2a2f3e45e0a4cf217c2e61dd64f04',
    '576cbaf84e9f5697de50debcc6d7a182ba1de2ffcdbaf873942f87f1be8c9dbc',
    '00185c35cd2d45efd529f5fb57557eb9b08673160bd7e0514cf36d48b37810b5',
    'f49c06c80a00daee6a7f6de7cf5eaf6070e34ac16baaab75963f15a836686cd7',
  ],
  anchorTx: '0x5563c1088fce897da15f997f833b4f63dd90bf565d89e38976f17439da996e92',
};
const LEGACY = '0x380238347e58435f40b4da1f1a045a271d5838f5';
const CURRENT = '0xd63f988201a0bd184deab7d4e97b1717b25a5800';
const STRANGER = '0x1111111111111111111111111111111111111111';

function hexUtf8(s: string): `0x${string}` {
  return `0x${Buffer.from(s, 'utf8').toString('hex')}`;
}

/** Mock chain client that returns one transaction. */
function mockClient(tx: { from: string; to?: string; input: string; blockNumber: number | bigint; hash?: string }) {
  return {
    async getTransaction({ hash }: { hash: string }) {
      return { to: tx.from, hash: tx.hash ?? hash, ...tx, blockNumber: BigInt(tx.blockNumber) };
    },
  };
}

const recClient = () =>
  mockClient({ from: LEGACY, input: hexUtf8(`MolTrust/IPR/v1/${REC_PROOF.root}`), blockNumber: 44262559 });

const opts = (patch: Partial<VerifyOutputOptions> = {}): VerifyOutputOptions => ({
  ...REC,
  merkleProof: REC_PROOF,
  ...patch,
});

describe('IPR leaf rule', () => {
  test('pythonFloatRepr matches Python repr(float)', () => {
    const cases: [number, string][] = [
      [0.7, '0.7'], [0.85, '0.85'], [1, '1.0'], [0, '0.0'], [-0, '-0.0'], [0.1 + 0.2, '0.30000000000000004'],
      [0.0001, '0.0001'], [0.00001, '1e-05'], [1.5e-7, '1.5e-07'], [123.0, '123.0'],
      [1e16, '1e+16'], [1234567890123456.0, '1234567890123456.0'], [-0.5, '-0.5'],
    ];
    for (const [n, want] of cases) assert.strictEqual(pythonFloatRepr(n), want, `repr(${n})`);
    assert.strictEqual(pythonFloatRepr(NaN), null);
    assert.strictEqual(pythonFloatRepr(Infinity), null);
  });

  test('computeIprLeaf reproduces the leaf of a public record', () => {
    assert.strictEqual(
      computeIprLeaf(REC.outputHash, REC.agentDid, REC.producedAt, REC.confidence),
      REC_PROOF.leaf,
    );
    assert.strictEqual(computeIprLeaf(REC.outputHash, REC.agentDid, REC.producedAt, '0.7'), REC_PROOF.leaf);
  });
});

describe('verifyOutput binds the claimed record to the anchored leaf', () => {
  test('genuine record verifies', async () => {
    const r = await verifyOutput(opts(), recClient());
    assert.strictEqual(r.verified, true, r.reason);
    assert.strictEqual(r.anchorBlock, 44262559);
  });

  const forged: [string, Partial<VerifyOutputOptions>][] = [
    ['foreign agentDid', { agentDid: 'did:moltrust:deadbeefdeadbeef' }],
    ['foreign outputHash', { outputHash: 'sha256:' + 'c'.repeat(64) }],
    ['foreign agentDid and outputHash', { agentDid: 'did:moltrust:deadbeefdeadbeef', outputHash: 'sha256:' + 'c'.repeat(64) }],
    ['other producedAt', { producedAt: '2020-01-01T00:00:00+00:00' }],
    ['other confidence', { confidence: 0.99 }],
    ['confidence as integer string', { confidence: '1' }],
    ['producedAt missing', { producedAt: undefined }],
    ['confidence missing', { confidence: undefined }],
    ['confidence NaN', { confidence: NaN }],
  ];
  for (const [label, patch] of forged) {
    test(`rejects ${label} with the genuine proof`, async () => {
      const r = await verifyOutput(opts(patch), recClient());
      assert.strictEqual(r.verified, false);
      assert.ok(r.reason);
    });
  }
});

describe('verifyOutput binds the anchor to a MolTrust IPR signer', () => {
  // A record the caller builds for any DID, as a one-leaf tree, anchored by themselves.
  const fake = { agentDid: 'did:moltrust:deadbeefdeadbeef', outputHash: 'sha256:' + 'c'.repeat(64), producedAt: '2026-12-19T00:00:00+00:00', confidence: 0.9 };
  const fakeLeaf = computeIprLeaf(fake.outputHash, fake.agentDid, fake.producedAt, fake.confidence)!;
  const fakeProof: MerkleProof = { leaf: fakeLeaf, root: fakeLeaf, proof: [], leaf_index: 0, anchorTx: `0x${'ee'.repeat(32)}` };
  const anchored = (from: string, block: number, extra: Partial<{ to: string; input: string }> = {}) =>
    mockClient({ from, input: hexUtf8(`MolTrust/IPR/v1/${fakeLeaf}`), blockNumber: block, ...extra });

  test('self-anchored root from an unknown wallet is rejected', async () => {
    const r = await verifyOutput({ ...fake, merkleProof: fakeProof }, anchored(STRANGER, 60000000));
    assert.strictEqual(r.verified, false);
    assert.match(r.reason!, /signer/);
  });

  test('current signer is accepted', async () => {
    const r = await verifyOutput({ ...fake, merkleProof: fakeProof }, anchored(CURRENT, 60000000));
    assert.strictEqual(r.verified, true, r.reason);
  });

  test('legacy signer is accepted before the rotation block only', async () => {
    const before = await verifyOutput({ ...fake, merkleProof: fakeProof }, anchored(LEGACY, 52527147));
    assert.strictEqual(before.verified, true, before.reason);
    const after = await verifyOutput({ ...fake, merkleProof: fakeProof }, anchored(LEGACY, 52527148));
    assert.strictEqual(after.verified, false);
  });

  test('signer list can be overridden', async () => {
    const r = await verifyOutput(
      { ...fake, merkleProof: fakeProof, anchorSigners: [{ address: STRANGER as `0x${string}` }] },
      anchored(STRANGER, 60000000),
    );
    assert.strictEqual(r.verified, true, r.reason);
    assert.ok(IPR_ANCHOR_SIGNERS.length >= 2);
  });

  test('non-self-send is rejected', async () => {
    const r = await verifyOutput({ ...fake, merkleProof: fakeProof }, anchored(CURRENT, 60000000, { to: STRANGER }));
    assert.strictEqual(r.verified, false);
  });

  test('calldata that only contains the root is rejected', async () => {
    for (const input of [
      hexUtf8(`MolTrust/VC/v1/${fakeLeaf}`),
      hexUtf8(`x MolTrust/IPR/v1/${fakeLeaf}`),
      hexUtf8(`MolTrust/IPR/v1/${fakeLeaf}00`),
      hexUtf8(fakeLeaf),
    ]) {
      const r = await verifyOutput({ ...fake, merkleProof: fakeProof }, anchored(CURRENT, 60000000, { input }));
      assert.strictEqual(r.verified, false, input);
    }
  });

  test('unmined TX is rejected', async () => {
    const client = { async getTransaction() { return { from: CURRENT, to: CURRENT, input: hexUtf8(`MolTrust/IPR/v1/${fakeLeaf}`), blockNumber: null, hash: '0x' }; } };
    const r = await verifyOutput({ ...fake, merkleProof: fakeProof }, client);
    assert.strictEqual(r.verified, false);
  });
});

describe('verifyOutput against Base mainnet (live)', { skip: process.env.MOLTRUST_OFFLINE === '1' }, () => {
  const verifier = new MolTrustVerifier({ rpcUrl: 'https://mainnet.base.org' });

  test('public record verifies, forged DID and output hash on its proof do not', async () => {
    const ok = await verifier.verifyOutput(opts());
    assert.strictEqual(ok.verified, true, ok.reason);
    assert.strictEqual(ok.anchorBlock, 44262559);
    const forged = await verifier.verifyOutput(
      opts({ agentDid: 'did:moltrust:deadbeefdeadbeef', outputHash: 'sha256:' + 'c'.repeat(64) }),
    );
    assert.strictEqual(forged.verified, false);
  });

  test('leaf rule matches sha256 of the pipe-joined preimage', () => {
    const pre = `${REC.outputHash}|${REC.agentDid}|${REC.producedAt}|0.7`;
    assert.strictEqual(createHash('sha256').update(pre).digest('hex'), REC_PROOF.leaf);
  });
});
