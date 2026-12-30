import type {
  VerifiableCredential,
  VerificationResult,
  VerifierOptions,
  ERC8004AgentInfo,
} from './types.js';
import { createBaseClient, resolveERC8004Agent, verifySkillAnchor, verifyDIDAnchor, resolvePublicKeyFromChain } from './chain.js';
import type { IprAnchorSigner } from './ipr.js';
import { verifyCredential, verifyCredentialWithKey, checkExpiry, computeVCHash, extractDID } from './verifier.js';
import { verifyOutput } from './ipr.js';
import type { VerifyOutputOptions, VerifyOutputResult, MerkleProof } from './ipr.js';

export class MolTrustVerifier {
  private client: any;
  private identityRegistry?: `0x${string}`;
  private keyAnchorSigners?: readonly IprAnchorSigner[];

  constructor(options: VerifierOptions = {}) {
    this.client = createBaseClient(options.rpcUrl);
    this.identityRegistry = options.identityRegistry;
    // undefined -> DID_KEY_ANCHOR_SIGNERS (chain.ts)
    this.keyAnchorSigners = options.anchorSigners
      ?? (options.anchorWallet ? [{ address: options.anchorWallet }] : undefined);
  }

  /**
   * Verify a W3C Verifiable Credential against Base L2 — no MolTrust API required.
   */
  async verifyCredential(
    vc: VerifiableCredential,
    anchorTxHash?: `0x${string}`
  ): Promise<VerificationResult> {
    return verifyCredential(vc, this.client, anchorTxHash, this.identityRegistry);
  }

  /**
   * Verify a VC with full Ed25519 signature check using on-chain public key.
   * Requires the DID anchor TX that contains the public key; it must be a
   * self-send from a MolTrust DID-key anchor signer. The JWS must be made
   * over this credential (without proof), and issuer must be the subject DID.
   */
  async verifyCredentialWithKey(
    vc: VerifiableCredential,
    anchorTx: `0x${string}`,
  ): Promise<VerificationResult> {
    return verifyCredentialWithKey(vc, anchorTx, this.client, this.keyAnchorSigners);
  }

  /**
   * Verify an IPR output provenance via Merkle proof + on-chain root.
   * No MolTrust API needed, only a Base L2 RPC.
   */
  async verifyOutput(options: VerifyOutputOptions): Promise<VerifyOutputResult> {
    return verifyOutput(options, this.client);
  }

  /**
   * Resolve an agent's Ed25519 public key from a Base L2 DID anchor TX.
   * Returns 64-char hex string, or null unless the TX is a self-send from a
   * MolTrust DID-key anchor signer carrying a key for this DID.
   */
  async resolvePublicKey(
    did: string,
    anchorTx: `0x${string}`,
  ): Promise<string | null> {
    return resolvePublicKeyFromChain(this.client, did, anchorTx, this.keyAnchorSigners);
  }

  /**
   * Resolve an ERC-8004 agent from the Base IdentityRegistry.
   */
  async resolveERC8004(agentId: number): Promise<ERC8004AgentInfo> {
    const result = await resolveERC8004Agent(this.client, agentId, this.identityRegistry);
    return { agentId, ...result };
  }

  /**
   * Verify a skill VC anchor on Base L2.
   */
  async verifySkillAnchor(txHash: `0x${string}`, skillHash: string) {
    return verifySkillAnchor(this.client, txHash, skillHash);
  }

  /**
   * Verify a DID registration anchor TX exists on Base L2.
   */
  async verifyDIDAnchor(txHash: `0x${string}`, did: string) {
    return verifyDIDAnchor(this.client, txHash, did);
  }

  /**
   * Check if a VC has expired (offline, no chain call needed).
   */
  isExpired(vc: VerifiableCredential): boolean {
    return !checkExpiry(vc);
  }

  /**
   * Compute the SHA-256 hash of a credential (excluding proof).
   */
  computeHash(vc: VerifiableCredential): string {
    return computeVCHash(vc);
  }

  /**
   * Extract the DID from a credential's subject.
   */
  extractDID(vc: VerifiableCredential): string {
    return extractDID(vc);
  }
}

export type {
  VerifiableCredential,
  VerificationResult,
  VerifierOptions,
  ERC8004AgentInfo,
} from './types.js';

export type {
  VerifyOutputOptions,
  VerifyOutputResult,
  MerkleProof,
  IprAnchorSigner,
} from './ipr.js';

export { IPR_ANCHOR_SIGNERS, computeIprLeaf } from './ipr.js';
export { DID_KEY_ANCHOR_SIGNERS } from './chain.js';
