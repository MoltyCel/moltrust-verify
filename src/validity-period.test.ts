/**
 * The validity period comes from validFrom / validUntil (W3C VCDM v2), with
 * issuanceDate / expirationDate (v1) as fallback. A date that is present and
 * cannot be read fails the check.
 *
 * Offline: verifyCredential is called without an anchor TX, so no chain call
 * is made.
 */
import { test, describe } from 'node:test';
import assert from 'node:assert';
import { MolTrustVerifier } from './index.js';
import type { VerifiableCredential } from './types.js';

const verifier = new MolTrustVerifier({ rpcUrl: 'http://127.0.0.1:9' });

const DAY = 86400_000;
const at = (ms: number) => new Date(Date.now() + ms).toISOString();
const PAST = at(-DAY);
const LONG_PAST = at(-30 * DAY);
const FUTURE = at(7 * DAY);

const V1 = 'https://www.w3.org/2018/credentials/v1';
const V2 = 'https://www.w3.org/ns/credentials/v2';

function credential(context: string, dates: Record<string, unknown>): VerifiableCredential {
  return {
    '@context': [context],
    type: ['VerifiableCredential', 'AgentTrustCredential'],
    issuer: 'did:web:api.moltrust.ch',
    credentialSubject: { id: 'did:moltrust:d34ed796a4dc4698', trustScore: 85 },
    ...dates,
  } as unknown as VerifiableCredential;
}

// [label, credential, expected isExpired, expected valid]
const cases: [string, VerifiableCredential, boolean, boolean][] = [
  ['v2, validUntil in the past', credential(V2, { validFrom: LONG_PAST, validUntil: PAST }), true, false],
  ['v2, current', credential(V2, { validFrom: PAST, validUntil: FUTURE }), false, true],
  ['v2, current, no validUntil', credential(V2, { validFrom: PAST }), false, true],
  ['v2, validFrom in the future', credential(V2, { validFrom: FUTURE }), false, false],
  ['v2, validUntil unreadable', credential(V2, { validFrom: PAST, validUntil: 'not a date' }), true, false],
  ['v2, validUntil null', credential(V2, { validFrom: PAST, validUntil: null }), true, false],
  ['v2, validUntil empty', credential(V2, { validFrom: PAST, validUntil: '' }), true, false],
  ['v2, validFrom unreadable', credential(V2, { validFrom: 'not a date', validUntil: FUTURE }), false, false],
  ['v2, validFrom null', credential(V2, { validFrom: null, validUntil: FUTURE }), false, false],
  ['issuanceDate with validUntil in the past', credential(V2, { issuanceDate: LONG_PAST, validUntil: PAST }), true, false],
  ['issuanceDate with validUntil unreadable', credential(V2, { issuanceDate: PAST, validUntil: 'not a date' }), true, false],
  ['validFrom in the future wins over issuanceDate', credential(V2, { issuanceDate: PAST, validFrom: FUTURE }), false, false],
  ['validUntil in the past wins over expirationDate', credential(V2, { issuanceDate: LONG_PAST, expirationDate: FUTURE, validUntil: PAST }), true, false],
  ['v1, expired', credential(V1, { issuanceDate: LONG_PAST, expirationDate: PAST }), true, false],
  ['v1, current', credential(V1, { issuanceDate: PAST, expirationDate: FUTURE }), false, true],
  ['v1, no expirationDate', credential(V1, { issuanceDate: PAST }), false, true],
  ['v1, issuanceDate in the future', credential(V1, { issuanceDate: FUTURE }), false, false],
  ['v1, expirationDate unreadable', credential(V1, { issuanceDate: PAST, expirationDate: 'not a date' }), true, false],
  ['no start date at all', credential(V2, { validUntil: FUTURE }), false, false],
];

describe('validity period (VCDM v2 names, v1 fallback)', () => {
  for (const [label, vc, expired, valid] of cases) {
    test(`${label}: isExpired ${expired}, valid ${valid}`, async () => {
      assert.strictEqual(verifier.isExpired(vc), expired);
      const result = await verifier.verifyCredential(vc);
      assert.strictEqual(result.valid, valid);
      assert.strictEqual(result.checks.notExpired, valid);
    });
  }
});
