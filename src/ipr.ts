/**
 * IPR (Interaction Proof Record) verification — offline via Merkle proof + Base L2.
 *
 * A record is verified only if all of the following hold:
 * 1. The leaf recomputed from the claimed fields equals the proof's leaf:
 *    sha256(`${outputHash}|${agentDid}|${producedAt}|${confidence}`), the same
 *    rule the MolTrust API uses (app/provenance/anchor.py compute_leaf).
 * 2. The Merkle proof replays from that leaf to the root.
 * 3. The anchor TX is a self-send from a MolTrust IPR anchor signer and its
 *    calldata is exactly `MolTrust/IPR/v1/<root>`.
 */
import { createHash } from 'node:crypto';

export interface MerkleProof {
  root: string;
  leaf: string;
  proof: string[];
  leaf_index: number;
  anchorTx: `0x${string}`;
}

/** An address allowed to sign IPR anchors, optionally limited to a block range. */
export interface IprAnchorSigner {
  address: `0x${string}`;
  /** First block (inclusive) at which anchors from this address are accepted. */
  fromBlock?: number;
  /** First block (exclusive) at which anchors from this address are no longer accepted. */
  untilBlock?: number;
}

/**
 * MolTrust IPR anchor signers.
 * - 0xD63f…5800: productive signer since the wallet rotation of 2026-10-12
 *   (first anchor in block 52527148).
 * - 0x3802…38F5: legacy signer, retired in that rotation. Its anchors are
 *   accepted only before block 52527148; it has sent no transaction since.
 */
export const IPR_ANCHOR_SIGNERS: readonly IprAnchorSigner[] = Object.freeze([
  { address: '0xD63f988201A0Bd184deaB7D4e97b1717B25a5800' },
  { address: '0x380238347e58435f40B4da1F1A045A271D5838F5', untilBlock: 52527148 },
]);

const IPR_CALLDATA_PREFIX = 'MolTrust/IPR/v1/';

export interface VerifyOutputOptions {
  agentDid: string;
  outputHash: string;
  /**
   * produced_at of the record, exactly as the API returns it
   * (e.g. "2026-03-29T08:30:00+00:00"). Required: without it the leaf cannot
   * be recomputed and the result is verified: false.
   */
  producedAt?: string;
  /**
   * confidence of the record. A number is serialized like a Python float
   * (0.7 -> "0.7", 1 -> "1.0"); a string is used verbatim. Required: without
   * it the leaf cannot be recomputed and the result is verified: false.
   */
  confidence?: number | string;
  merkleProof: MerkleProof;
  /** Override the accepted anchor signers. Defaults to IPR_ANCHOR_SIGNERS. */
  anchorSigners?: readonly IprAnchorSigner[];
}

export interface VerifyOutputResult {
  verified: boolean;
  agentDid: string;
  outputHash: string;
  anchorBlock?: number;
  anchorTx?: string;
  method: 'merkle-onchain' | 'not-found';
  checkedAt: string;
  reason?: string;
}

function sha256(data: Buffer | string): Buffer {
  return createHash('sha256').update(data).digest();
}

function normHex(hex: string): string {
  return String(hex).replace(/^0x/i, '').toLowerCase();
}

function bufFromHex(hex: string): Buffer {
  return Buffer.from(normHex(hex), 'hex');
}

const HEX32 = /^[0-9a-f]{64}$/;

/**
 * Serialize a number the way Python's repr(float) does, which is how the API
 * puts confidence into the leaf preimage. Returns null for non-finite input.
 */
export function pythonFloatRepr(n: number): string | null {
  if (typeof n !== 'number' || !Number.isFinite(n)) return null;
  if (n === 0) return Object.is(n, -0) ? '-0.0' : '0.0';
  // toExponential() without argument gives the shortest round-trip digits,
  // the same digits Python's repr uses.
  const [mant, expStr] = n.toExponential().split('e');
  const exp = parseInt(expStr, 10);
  const sign = mant.startsWith('-') ? '-' : '';
  const digits = mant.replace('-', '').replace('.', '');
  if (exp < -4 || exp >= 16) {
    const m = digits.length > 1 ? `${digits[0]}.${digits.slice(1)}` : digits;
    const e = `${exp < 0 ? '-' : '+'}${String(Math.abs(exp)).padStart(2, '0')}`;
    return `${sign}${m}e${e}`;
  }
  if (exp >= 0) {
    if (digits.length <= exp + 1) return `${sign}${digits.padEnd(exp + 1, '0')}.0`;
    return `${sign}${digits.slice(0, exp + 1)}.${digits.slice(exp + 1)}`;
  }
  return `${sign}0.${'0'.repeat(-exp - 1)}${digits}`;
}

/**
 * Recompute the IPR Merkle leaf from the record fields (hex, no 0x).
 * Returns null if confidence cannot be serialized.
 */
export function computeIprLeaf(
  outputHash: string,
  agentDid: string,
  producedAt: string,
  confidence: number | string,
): string | null {
  const conf = typeof confidence === 'string' ? confidence : pythonFloatRepr(confidence);
  if (conf === null) return null;
  return sha256(`${outputHash}|${agentDid}|${producedAt}|${conf}`).toString('hex');
}

/**
 * Verify a Merkle proof locally (no network).
 * Standard binary Merkle tree — hash pairs from leaf to root.
 */
function verifyMerkleProof(
  leaf: string,
  proof: string[],
  root: string,
  leafIndex: number,
): boolean {
  if (!Array.isArray(proof) || !Number.isInteger(leafIndex) || leafIndex < 0) return false;
  let hash = bufFromHex(leaf);
  let idx = leafIndex;

  for (const sibling of proof) {
    const sibBuf = bufFromHex(sibling);
    // Left or right based on index parity
    if (idx % 2 === 0) {
      hash = sha256(Buffer.concat([hash, sibBuf]));
    } else {
      hash = sha256(Buffer.concat([sibBuf, hash]));
    }
    idx = Math.floor(idx / 2);
  }

  return hash.toString('hex') === normHex(root);
}

/** True if `from` is one of `signers` and `block` lies in its accepted range. */
export function signerAccepts(
  signers: readonly IprAnchorSigner[],
  from: string | undefined,
  block: number,
): boolean {
  if (!from) return false;
  const f = from.toLowerCase();
  return signers.some(
    (s) =>
      s.address.toLowerCase() === f &&
      (s.fromBlock === undefined || block >= s.fromBlock) &&
      (s.untilBlock === undefined || block < s.untilBlock),
  );
}

/**
 * Verify an IPR output provenance via Merkle proof + on-chain root.
 *
 * Steps:
 * 1. Verify Merkle proof locally (leaf → root)
 * 2. Recompute the leaf from agentDid, outputHash, producedAt, confidence
 * 3. Fetch anchor TX from Base L2
 * 4. Check signer (self-send from an IPR anchor signer) and exact calldata
 */
export async function verifyOutput(
  options: VerifyOutputOptions,
  client: any,
): Promise<VerifyOutputResult> {
  const { agentDid, outputHash, producedAt, confidence, merkleProof } = options;
  const signers = options.anchorSigners ?? IPR_ANCHOR_SIGNERS;
  const now = new Date().toISOString();
  const fail = (reason: string, method: VerifyOutputResult['method'] = 'merkle-onchain'): VerifyOutputResult => ({
    verified: false,
    agentDid,
    outputHash,
    method,
    reason,
    checkedAt: now,
  });

  // 1. Verify Merkle proof locally
  const proofValid = verifyMerkleProof(
    merkleProof.leaf,
    merkleProof.proof,
    merkleProof.root,
    merkleProof.leaf_index,
  );

  if (!proofValid) {
    return fail('Merkle proof invalid — leaf does not hash to root');
  }

  // 2. Bind the claimed fields to the leaf
  if (typeof producedAt !== 'string' || producedAt === '' ||
      (typeof confidence !== 'number' && typeof confidence !== 'string')) {
    return fail('producedAt and confidence are required to recompute the leaf');
  }
  const leaf = computeIprLeaf(outputHash, agentDid, producedAt, confidence);
  if (leaf === null || leaf !== normHex(merkleProof.leaf)) {
    return fail('Leaf does not match agentDid/outputHash/producedAt/confidence');
  }

  const rootHex = normHex(merkleProof.root);
  if (!HEX32.test(rootHex)) {
    return fail('Merkle root is not 32 bytes of hex');
  }

  // 3. Fetch anchor TX from chain
  let tx: any;
  try {
    tx = await client.getTransaction({ hash: merkleProof.anchorTx });
  } catch {
    return fail('Anchor TX not found on chain', 'not-found');
  }

  // 4. Signer and calldata
  const block = tx?.blockNumber == null ? NaN : Number(tx.blockNumber);
  if (!Number.isSafeInteger(block) || block <= 0) {
    return fail('Anchor TX is not mined');
  }
  const from = typeof tx.from === 'string' ? tx.from : undefined;
  const to = typeof tx.to === 'string' ? tx.to : undefined;
  if (!from || !to || from.toLowerCase() !== to.toLowerCase() || !signerAccepts(signers, from, block)) {
    return fail('Anchor TX is not a self-send from a MolTrust IPR anchor signer');
  }

  const calldata = Buffer.from(
    String(tx.input ?? '').replace(/^0x/, ''),
    'hex',
  ).toString('utf8');

  if (calldata !== `${IPR_CALLDATA_PREFIX}${rootHex}`) {
    return fail('Anchor TX calldata is not MolTrust/IPR/v1/<root>');
  }

  return {
    verified: true,
    agentDid,
    outputHash,
    anchorBlock: block,
    anchorTx: tx.hash,
    method: 'merkle-onchain',
    checkedAt: now,
  };
}
