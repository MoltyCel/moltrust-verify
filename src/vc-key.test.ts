/**
 * Details of the DID-key anchor and JWS binding rules in
 * resolvePublicKeyFromChain() and verifyCredentialWithKey(). Offline.
 */
import { test, describe } from 'node:test';
import assert from 'node:assert';
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { resolvePublicKeyFromChain, DID_KEY_ANCHOR_SIGNERS } from './chain.js';
import { verifyCredentialWithKey, canonicalJson } from './verifier.js';
import type { VerifiableCredential } from './types.js';

const DID = 'did:moltrust:d34ed796a4dc4698';
const ID = 'd34ed796a4dc4698';
const LEGACY = '0x380238347e58435f40B4da1F1A045A271D5838F5';
const CURRENT = '0xD63f988201A0Bd184deaB7D4e97b1717B25a5800';
const STRANGER = '0x000000000000000000000000000000000c0a77ac' as const;

const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const KEY = publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('hex');

const b64u = (v: unknown) => Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url');
function jws(payload: unknown, header: unknown = { alg: 'EdDSA' }, key: KeyObject = privateKey): string {
  const input = `${b64u(header)}.${b64u(payload)}`;
  return `${input}.${sign(null, Buffer.from(input), key).toString('base64url')}`;
}

let n = 0;
const txs = new Map<string, any>();
function tx(fields: { from?: string; to?: string; block?: number | null; calldata?: string }): `0x${string}` {
  const hash = ('0x' + (++n).toString(16).padStart(64, '0')) as `0x${string}`;
  const from = fields.from ?? CURRENT;
  txs.set(hash, {
    hash, from, to: fields.to ?? from,
    blockNumber: fields.block === null ? null : BigInt(fields.block ?? 60000000),
    input: '0x' + Buffer.from(fields.calldata ?? `MolTrust/DID/v1/${ID}/${KEY}`).toString('hex'),
  });
  return hash;
}
const client = {
  getTransaction: async ({ hash }: { hash: string }) => {
    if (!txs.has(hash)) throw new Error('not found');
    return txs.get(hash);
  },
};

function vc(overrides: Partial<VerifiableCredential> = {}): VerifiableCredential {
  return {
    '@context': ['https://www.w3.org/2018/credentials/v1'],
    type: ['VerifiableCredential', 'AgentTrustCredential'],
    issuer: DID,
    issuanceDate: new Date(Date.now() - 60_000).toISOString(),
    expirationDate: new Date(Date.now() + 86_400_000).toISOString(),
    credentialSubject: { id: DID, trustScore: 85 },
    ...overrides,
  };
}
function signed(cred: VerifiableCredential, token?: string): VerifiableCredential {
  const { proof: _p, ...unsigned } = cred;
  return {
    ...unsigned,
    proof: {
      type: 'JsonWebSignature2020', created: new Date().toISOString(),
      verificationMethod: `${DID}#key-1`, proofPurpose: 'assertionMethod',
      jws: token ?? jws(unsigned),
    },
  };
}

describe('resolvePublicKeyFromChain', () => {
  test('signer list is the IPR anchor signer list', () => {
    assert.deepStrictEqual(DID_KEY_ANCHOR_SIGNERS.map((s) => s.address.toLowerCase()),
      [CURRENT.toLowerCase(), LEGACY.toLowerCase()]);
  });

  test('current signer and legacy signer before 52527148 resolve', async () => {
    assert.strictEqual(await resolvePublicKeyFromChain(client, DID, tx({})), KEY);
    assert.strictEqual(await resolvePublicKeyFromChain(client, DID, tx({ from: LEGACY, block: 43992036 })), KEY);
    assert.strictEqual(await resolvePublicKeyFromChain(client, DID, tx({ from: LEGACY.toLowerCase(), block: 52527147 })), KEY);
  });

  test('refused: other sender, legacy at 52527148, non-self-send, unmined', async () => {
    for (const h of [
      tx({ from: STRANGER }),
      tx({ from: LEGACY, block: 52527148 }),
      tx({ to: STRANGER }),
      tx({ block: null }),
    ]) {
      assert.strictEqual(await resolvePublicKeyFromChain(client, DID, h), null, h);
    }
  });

  test('refused: calldata not exactly MolTrust/DID/v1/<id>/<64 lowercase hex>', async () => {
    for (const calldata of [
      `MolTrust/DID/v1/${ID}/${KEY.toUpperCase()}`,
      `MolTrust/DID/v1/${ID}/${KEY} `,
      `MolTrust/DID/v1/${ID}/${KEY}00`,
      `MolTrust/DID/v1/${ID}/${'z'.repeat(64)}`,
      `x MolTrust/DID/v1/${ID}/${KEY}`,
      `MolTrust/DID/v1/other/${KEY}`,
    ]) {
      assert.strictEqual(await resolvePublicKeyFromChain(client, DID, tx({ calldata })), null, calldata);
    }
  });

  test('refused: DID that is not did:moltrust:<id>', async () => {
    const h = tx({});
    for (const did of [`did:web:evil:${ID}`, `did:moltrust:x:${ID}`, ID, '']) {
      assert.strictEqual(await resolvePublicKeyFromChain(client, did, h), null, did);
    }
  });

  test('signer list can be overridden', async () => {
    const h = tx({ from: STRANGER });
    assert.strictEqual(await resolvePublicKeyFromChain(client, DID, h, [{ address: STRANGER }]), KEY);
    assert.strictEqual(await resolvePublicKeyFromChain(client, DID, tx({}), [{ address: STRANGER }]), null);
  });
});

describe('verifyCredentialWithKey', () => {
  const anchor = tx({});

  test('credential signed as JWS payload verifies, key order does not matter', async () => {
    const r = await verifyCredentialWithKey(signed(vc()), anchor, client);
    assert.strictEqual(r.valid, true);
    assert.strictEqual(r.method, 'onchain');
    assert.strictEqual(r.checks.payloadBound, true);
    assert.strictEqual(r.checks.issuerIsKeyHolder, true);
    const base = vc();
    const reordered = JSON.parse(canonicalJson(base));
    assert.strictEqual((await verifyCredentialWithKey(signed(base, jws(reordered)), anchor, client)).valid, true);
  });

  test('VC-JWT shape: vc claim verifies, sub must be the subject', async () => {
    const base = vc(); // one instance: vc() stamps the current time
    assert.strictEqual((await verifyCredentialWithKey(signed(base, jws({ vc: base, sub: DID })), anchor, client)).valid, true);
    assert.strictEqual((await verifyCredentialWithKey(signed(base, jws({ vc: base })), anchor, client)).valid, true);
    assert.strictEqual((await verifyCredentialWithKey(signed(base, jws({ vc: base, sub: 'did:moltrust:other' })), anchor, client)).valid, false);
  });

  test('claims changed after signing are refused', async () => {
    const good = signed(vc());
    const tampered = { ...good, credentialSubject: { ...good.credentialSubject, trustScore: 100 } };
    const r = await verifyCredentialWithKey(tampered, anchor, client);
    assert.strictEqual(r.valid, false);
    assert.strictEqual(r.checks.signatureVerified, true);
    assert.strictEqual(r.checks.payloadBound, false);
  });

  test('issuer other than the subject is refused even if signed', async () => {
    const r = await verifyCredentialWithKey(signed(vc({ issuer: 'did:web:api.moltrust.ch' })), anchor, client);
    assert.strictEqual(r.valid, false);
    assert.strictEqual(r.checks.issuerIsKeyHolder, false);
    assert.strictEqual((await verifyCredentialWithKey(signed(vc({ issuer: { id: DID } })), anchor, client)).valid, true);
  });

  test('headers other than plain EdDSA are refused', async () => {
    const base = vc();
    for (const header of [{ alg: 'none' }, { alg: 'ES256' }, { alg: 'EdDSA', b64: false }, { alg: 'EdDSA', crit: ['x'] }, 'x']) {
      const r = await verifyCredentialWithKey(signed(base, jws(base, header)), anchor, client);
      assert.strictEqual(r.valid, false, JSON.stringify(header));
    }
  });

  test('expired, missing JWS and unknown anchor are refused', async () => {
    const past = new Date(Date.now() - 1000).toISOString();
    assert.strictEqual((await verifyCredentialWithKey(signed(vc({ expirationDate: past })), anchor, client)).valid, false);
    const noJws = { ...vc(), proof: { ...signed(vc()).proof!, jws: '' } };
    assert.strictEqual((await verifyCredentialWithKey(noJws, anchor, client)).valid, false);
    const r = await verifyCredentialWithKey(signed(vc()), ('0x' + 'ee'.repeat(32)) as `0x${string}`, client);
    assert.strictEqual(r.valid, false);
    assert.strictEqual(r.method, 'partial-onchain');
  });
});
