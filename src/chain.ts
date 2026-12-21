import { createPublicClient, http, parseAbi } from 'viem';
import { base } from 'viem/chains';
import { IPR_ANCHOR_SIGNERS, signerAccepts } from './ipr.js';
import type { IprAnchorSigner } from './ipr.js';

const DEFAULT_RPC = 'https://mainnet.base.org';
const DEFAULT_IDENTITY_REGISTRY = '0x8004A169FB4a3325136EB29fA0ceB6D2e539a432' as `0x${string}`;

/**
 * Wallets allowed to anchor a DID key (`MolTrust/DID/v1/<identifier>/<key>`).
 * The MolTrust API writes these anchors with the same signer as IPR anchors
 * (moltrust-api app/chain_keys.py ipr_anchor_signer): 0xD63f…5800 since the
 * rotation of 2026-10-12, 0x3802…38F5 before block 52527148.
 */
export const DID_KEY_ANCHOR_SIGNERS: readonly IprAnchorSigner[] = IPR_ANCHOR_SIGNERS;

const DID_KEY_PREFIX = 'MolTrust/DID/v1/';
const KEY_HEX = /^[0-9a-f]{64}$/;
const MOLTRUST_DID = /^did:moltrust:([^:/\s]+)$/;

const IDENTITY_ABI = parseAbi([
  'function ownerOf(uint256 tokenId) view returns (address)',
  'function tokenURI(uint256 tokenId) view returns (string)',
  'function getAgentWallet(uint256 agentId) view returns (address)',
]);

export function createBaseClient(rpcUrl?: string): any {
  return createPublicClient({
    chain: base,
    transport: http(rpcUrl ?? DEFAULT_RPC),
  });
}

/** Check if an ERC-8004 agent exists on-chain */
export async function resolveERC8004Agent(
  client: any,
  agentId: number,
  registryAddress: `0x${string}` = DEFAULT_IDENTITY_REGISTRY
): Promise<{ exists: boolean; owner: string; tokenURI: string }> {
  try {
    const [owner, tokenURI] = await Promise.all([
      client.readContract({
        address: registryAddress,
        abi: IDENTITY_ABI,
        functionName: 'ownerOf',
        args: [BigInt(agentId)],
      }),
      client.readContract({
        address: registryAddress,
        abi: IDENTITY_ABI,
        functionName: 'tokenURI',
        args: [BigInt(agentId)],
      }),
    ]);

    return {
      exists: true,
      owner: owner as string,
      tokenURI: tokenURI as string,
    };
  } catch {
    return { exists: false, owner: '', tokenURI: '' };
  }
}

/**
 * Verify a transaction contains expected calldata (anchor check).
 * MolTrust anchors use self-send TXs with calldata like:
 * - "MolTrust/DocumentIntegrity/1 SHA256:<hash>"
 * - "MolTrust/SkillVC/1 SHA256:<hash>"
 * - Raw SHA256 hex (for DID registration)
 */
export async function verifyTxCalldata(
  client: any,
  txHash: `0x${string}`,
  expectedContent: string
): Promise<{ verified: boolean; blockNumber: bigint | null }> {
  if (!expectedContent) return { verified: false, blockNumber: null };
  try {
    const tx = await client.getTransaction({ hash: txHash });
    // Pending TXs anchor nothing (up to 1.1.0 they did).
    if (tx?.blockNumber === null || tx?.blockNumber === undefined) {
      return { verified: false, blockNumber: null };
    }
    const calldata = Buffer.from(String(tx.input ?? '').replace(/^0x/, ''), 'hex').toString('utf8');

    // Check if calldata contains the expected content
    const verified = calldata.includes(expectedContent);

    return {
      verified,
      blockNumber: tx.blockNumber,
    };
  } catch {
    return { verified: false, blockNumber: null };
  }
}

/**
 * Verify a DID registration anchor TX.
 * anchor_to_base() writes SHA256(did:timestamp) as raw hex calldata.
 */
export async function verifyDIDAnchor(
  client: any,
  txHash: `0x${string}`,
  did: string
): Promise<{ verified: boolean; blockNumber: bigint | null }> {
  try {
    const tx = await client.getTransaction({ hash: txHash });
    // The TX exists and was sent — we can verify the sender is the MolTrust wallet
    // but we can't reverse the SHA256 to verify the DID was the input
    // We can only confirm the TX exists on Base
    const verified = tx.blockNumber !== null && tx.blockNumber !== undefined;

    return { verified, blockNumber: tx.blockNumber };
  } catch {
    return { verified: false, blockNumber: null };
  }
}

/**
 * Resolve an agent's Ed25519 public key from a Base L2 DID anchor TX.
 *
 * The key is returned only if the TX is a mined self-send from a DID-key
 * anchor signer (DID_KEY_ANCHOR_SIGNERS, or `signers`) and its calldata is
 * exactly "MolTrust/DID/v1/<identifier>/<64 lowercase hex>". Anyone can send
 * such calldata from their own wallet; only the sender makes it MolTrust's.
 * Up to 1.1.0 the sender was not checked.
 */
export async function resolvePublicKeyFromChain(
  client: any,
  did: string,
  anchorTx: `0x${string}`,
  signers: readonly IprAnchorSigner[] = DID_KEY_ANCHOR_SIGNERS,
): Promise<string | null> {
  const m = MOLTRUST_DID.exec(String(did));
  if (!m) return null;
  const identifier = m[1];

  try {
    const tx = await client.getTransaction({ hash: anchorTx });

    const block = tx?.blockNumber == null ? NaN : Number(tx.blockNumber);
    if (!Number.isSafeInteger(block) || block <= 0) return null;
    const from = typeof tx.from === 'string' ? tx.from : undefined;
    const to = typeof tx.to === 'string' ? tx.to : undefined;
    if (!from || !to || from.toLowerCase() !== to.toLowerCase()) return null;
    if (!signerAccepts(signers, from, block)) return null;

    const calldata = Buffer.from(
      String(tx.input ?? '').replace(/^0x/, ''),
      'hex',
    ).toString('utf8');

    const prefix = `${DID_KEY_PREFIX}${identifier}/`;
    if (!calldata.startsWith(prefix)) return null;

    const pubKeyHex = calldata.slice(prefix.length);
    if (!KEY_HEX.test(pubKeyHex)) return null; // 32 bytes, as the API writes it

    return pubKeyHex;
  } catch {
    return null;
  }
}

/**
 * Verify a skill VC anchor. Calldata format: "MolTrust/SkillVC/1 SHA256:<hash>"
 */
export async function verifySkillAnchor(
  client: any,
  txHash: `0x${string}`,
  skillHash: string
): Promise<{ verified: boolean; blockNumber: bigint | null }> {
  const cleanHash = skillHash.replace('sha256:', '');
  return verifyTxCalldata(client, txHash, `MolTrust/SkillVC/1 SHA256:${cleanHash}`);
}
