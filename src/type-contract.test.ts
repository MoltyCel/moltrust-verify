/**
 * Type contract of 1.2.x: code that compiles against 1.2.0 still compiles.
 * The check is the build itself (tsc fails here if the type widens).
 */
import { test } from 'node:test';
import assert from 'node:assert';
import type { VerifiableCredential } from './types.js';

const issued = (vc: VerifiableCredential): string => vc.issuanceDate;

test('issuanceDate stays a string in the public type', () => {
  assert.strictEqual(issued({ issuanceDate: 'x' } as VerifiableCredential), 'x');
});
