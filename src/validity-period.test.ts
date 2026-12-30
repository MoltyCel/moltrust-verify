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
import { verifyCredentialWithKey } from './verifier.js';
import type { VerifiableCredential } from './types.js';

// A host far from UTC (+14h): a date without a time zone must not be read as local time.
process.env.TZ = 'Pacific/Kiritimati';

const verifier = new MolTrustVerifier({ rpcUrl: 'http://127.0.0.1:9' });

const DAY = 86400_000;
const at = (ms: number) => new Date(Date.now() + ms).toISOString();
const PAST = at(-DAY);
const LONG_PAST = at(-30 * DAY);
const FUTURE = at(7 * DAY);
const bare = (ms: number) => at(ms).slice(0, 19); // no time zone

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
  ['end in 3h without time zone is UTC', credential(V2, { validFrom: PAST, validUntil: bare(DAY / 8) }), false, true],
  ['end 3h ago without time zone is UTC', credential(V2, { validFrom: LONG_PAST, validUntil: bare(-DAY / 8) }), true, false],
  ['end with +0000 and a space', credential(V2, { validFrom: PAST, validUntil: at(DAY).replace('T', ' ').replace('Z', '+0000') }), false, true],
  ['end as date only', credential(V2, { validFrom: PAST, validUntil: at(7 * DAY).slice(0, 10) }), false, true],
  ['end "1/1/2099" is not a date', credential(V2, { validFrom: PAST, validUntil: '1/1/2099' }), true, false],
  ['end with leading text is not a date', credential(V2, { validFrom: PAST, validUntil: 'foo 2099-01-01' }), true, false],
  ['end as a year only', credential(V2, { validFrom: PAST, validUntil: '2099' }), true, false],
  ['end as a number', credential(V2, { validFrom: PAST, validUntil: Date.now() + DAY }), true, false],
  ['validUntil null does not fall back', credential(V2, { validFrom: PAST, validUntil: null, expirationDate: FUTURE }), true, false],
  // Date.parse turns February 31 into March 3. A day that does not exist is unreadable.
  ['end on February 31', credential(V2, { validFrom: PAST, validUntil: '2099-02-31T00:00:00Z' }), true, false],
  ['end on February 30, date only', credential(V2, { validFrom: PAST, validUntil: '2099-02-30' }), true, false],
  ['end on April 31 with an offset', credential(V2, { validFrom: PAST, validUntil: '2099-04-31T12:00:00+02:00' }), true, false],
  ['v1, end on February 29 outside a leap year', credential(V1, { issuanceDate: PAST, expirationDate: '2099-02-29T00:00:00Z' }), true, false],
  ['start on February 29 outside a leap year', credential(V2, { validFrom: '2025-02-29T00:00:00Z', validUntil: FUTURE }), false, false],
  ['v1, start on February 31', credential(V1, { issuanceDate: '2025-02-31T00:00:00Z' }), false, false],
  ['start and end on February 29 of a leap year', credential(V2, { validFrom: '2024-02-29T00:00:00Z', validUntil: '2096-02-29' }), false, true],
  ['end on the last of the month, next day in UTC', credential(V2, { validFrom: PAST, validUntil: '2099-02-28T23:30:00-05:00' }), false, true],
  // valid needs start <= now < end, so an end before the start is never valid.
  ['end before start, now between them', credential(V2, { validFrom: FUTURE, validUntil: PAST }), true, false],
  ['end before start, both past', credential(V2, { validFrom: PAST, validUntil: LONG_PAST }), true, false],
  ['end before start, both future', credential(V2, { validFrom: at(9 * DAY), validUntil: FUTURE }), false, false],
  ['validFrom in the past wins over issuanceDate', credential(V2, { issuanceDate: FUTURE, validFrom: PAST }), false, true],
  ['validUntil in the future wins over expirationDate', credential(V2, { issuanceDate: PAST, expirationDate: PAST, validUntil: FUTURE }), false, true],
  ['validFrom null does not fall back', credential(V2, { validFrom: null, issuanceDate: PAST }), false, false],
  ['v2, validFrom empty', credential(V2, { validFrom: '', validUntil: FUTURE }), false, false],
  ['start as a number', credential(V2, { validFrom: Date.now() - DAY }), false, false],
  ['v1, expirationDate null', credential(V1, { issuanceDate: PAST, expirationDate: null }), true, false],
  ['v1, expirationDate empty', credential(V1, { issuanceDate: PAST, expirationDate: '' }), true, false],
];

describe('validity period (VCDM v2 names, v1 fallback)', () => {
  for (const [label, vc, expired, valid] of cases) {
    test(`${label}: isExpired ${expired}, valid ${valid}`, async () => {
      assert.strictEqual(verifier.isExpired(vc), expired);
      const result = await verifier.verifyCredential(vc);
      assert.strictEqual(result.valid, valid);
      assert.strictEqual(result.checks.notExpired, valid);
      // The signature path applies the same period, with or without a resolvable key.
      const noTx = { getTransaction: async () => null };
      const signed = await verifyCredentialWithKey(vc, '0x00', noTx);
      assert.strictEqual(signed.checks.notExpired, valid);
    });
  }

  test('the start is inclusive, the end exclusive', async (t) => {
    const now = Date.parse('2026-06-15T12:00:00Z');
    t.mock.timers.enable({ apis: ['Date'], now });
    const iso = (ms: number) => new Date(ms).toISOString();
    const valid = async (from: number, until: number) =>
      (await verifier.verifyCredential(credential(V2, { validFrom: iso(from), validUntil: iso(until) }))).valid;
    assert.strictEqual(await valid(now, now + 1), true);
    assert.strictEqual(await valid(now + 1, now + 2), false);
    assert.strictEqual(await valid(now - 1, now), false);
    assert.strictEqual(verifier.isExpired(credential(V2, { validFrom: iso(now - 1), validUntil: iso(now) })), true);
  });

  test('the limitation names both ways to check the signature', async () => {
    const { limitations } = await verifier.verifyCredential(credential(V2, { validFrom: PAST }));
    assert.ok(limitations.some((l) => l.includes('verifyCredentialWithKey') && l.includes('/credentials/verify')));
  });
});
