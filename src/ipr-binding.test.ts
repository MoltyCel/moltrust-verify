// verifyOutput must bind the claimed record to the anchored leaf and the
// anchor to a MolTrust IPR signer. Offline: the chain client is a stub.
//
// This file only uses the verifyOutput(options, client) call shape, so it
// compiles against every version of the package and fails on behaviour,
// not on missing exports.
import { test, describe } from 'node:test';
import assert from 'node:assert';
import { createHash } from 'node:crypto';
import { verifyOutput } from './ipr.js';

// Public IPR record c1f54fd0-1db6-4224-896c-5459f855ac6c
// (GET https://api.moltrust.ch/vc/ipr/agent/did:moltrust:d34ed796a4dc4698),
// anchored by the legacy signer in block 44262559.
const REC = {
  agentDid: 'did:moltrust:d34ed796a4dc4698',
  outputHash: 'sha256:' + 'b'.repeat(64),
  producedAt: '2026-03-29T08:30:00+00:00',
  confidence: 0.7,
};
const PROOF = {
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
  anchorTx: '0x5563c1088fce897da15f997f833b4f63dd90bf565d89e38976f17439da996e92' as `0x${string}`,
};
const LEGACY = '0x380238347e58435f40b4da1f1a045a271d5838f5';
const STRANGER = '0x1111111111111111111111111111111111111111';
const ROTATION_BLOCK = 52527148;

const hexUtf8 = (s: string) => `0x${Buffer.from(s, 'utf8').toString('hex')}`;
const leafOf = (r: typeof REC) =>
  createHash('sha256').update(`${r.outputHash}|${r.agentDid}|${r.producedAt}|${r.confidence}`).digest('hex');

/** Stub chain client: one self-send carrying MolTrust/IPR/v1/<root>. */
const chain = (from: string, root: string, block: number) => ({
  async getTransaction({ hash }: { hash: string }) {
    return { hash, from, to: from, input: hexUtf8(`MolTrust/IPR/v1/${root}`), blockNumber: BigInt(block) };
  },
});

// Extra fields go through `any` so the file also compiles where the
// options type does not know them yet.
const call = (opts: Record<string, unknown>, client: unknown) => verifyOutput(opts as any, client);

describe('verifyOutput binding (behaviour)', () => {
  test('silence probe: the public record verifies', async () => {
    assert.strictEqual(leafOf(REC), PROOF.leaf, 'leaf rule');
    const r = await call({ ...REC, merkleProof: PROOF }, chain(LEGACY, PROOF.root, 44262559));
    assert.strictEqual(r.verified, true, r.reason);
  });

  test('foreign agentDid and outputHash on the genuine proof are refused', async () => {
    const r = await call(
      { ...REC, agentDid: 'did:moltrust:deadbeefdeadbeef', outputHash: 'sha256:' + 'c'.repeat(64), merkleProof: PROOF },
      chain(LEGACY, PROOF.root, 44262559),
    );
    assert.strictEqual(r.verified, false);
  });

  test('a one-leaf root anchored by a wallet that is not an IPR signer is refused', async () => {
    const fake = { ...REC, agentDid: 'did:moltrust:deadbeefdeadbeef', producedAt: '2026-12-19T00:00:00+00:00' };
    const leaf = leafOf(fake);
    const proof = { leaf, root: leaf, proof: [], leaf_index: 0, anchorTx: `0x${'ee'.repeat(32)}` };
    const r = await call({ ...fake, merkleProof: proof }, chain(STRANGER, leaf, 60000000));
    assert.strictEqual(r.verified, false);
  });

  test('the legacy signer at or after its rotation block is refused', async () => {
    const fake = { ...REC, agentDid: 'did:moltrust:deadbeefdeadbeef', producedAt: '2026-12-19T00:00:00+00:00' };
    const leaf = leafOf(fake);
    const proof = { leaf, root: leaf, proof: [], leaf_index: 0, anchorTx: `0x${'ef'.repeat(32)}` };
    const r = await call({ ...fake, merkleProof: proof }, chain(LEGACY, leaf, ROTATION_BLOCK));
    assert.strictEqual(r.verified, false);
  });
});
