/** Minimal W3C Verifiable Credential shape */
export interface VerifiableCredential {
  '@context': string[];
  type: string[];
  issuer: string | { id: string; name?: string };
  /** Start of validity, VCDM v2. Takes precedence over issuanceDate. */
  validFrom?: string;
  /** End of validity, VCDM v2. Takes precedence over expirationDate. */
  validUntil?: string;
  /**
   * Start of validity, VCDM v1. Read if validFrom is absent. Typed as in 1.2.0;
   * a VCDM v2 credential carries validFrom and may not have it at runtime.
   */
  issuanceDate: string;
  /** End of validity, VCDM v1. Read if validUntil is absent. */
  expirationDate?: string;
  credentialSubject: Record<string, any>;
  proof?: {
    type: string;
    created: string;
    verificationMethod: string;
    proofPurpose: string;
    jws: string;
  };
}

export interface VerifierOptions {
  /** Base L2 RPC URL. Default: https://mainnet.base.org */
  rpcUrl?: string;
  /** ERC-8004 IdentityRegistry contract address */
  identityRegistry?: `0x${string}`;
  /**
   * Accept DID-key anchors (resolvePublicKey, verifyCredentialWithKey) only
   * from this one wallet instead of DID_KEY_ANCHOR_SIGNERS. Ignored if
   * anchorSigners is set.
   */
  anchorWallet?: `0x${string}`;
  /** Accepted DID-key anchor signers. Defaults to DID_KEY_ANCHOR_SIGNERS. */
  anchorSigners?: readonly { address: `0x${string}`; fromBlock?: number; untilBlock?: number }[];
}

export interface VerificationResult {
  valid: boolean;
  did: string;
  method: 'onchain' | 'partial-onchain';
  checks: {
    notExpired: boolean;
    hashAnchored: boolean | null;   // null = not checked (no anchor_tx provided)
    erc8004Exists: boolean | null;  // null = not an ERC-8004 DID
    jwsPresent: boolean;
    signatureVerified: boolean | null; // null = public key not on-chain (Fall C)
    /**
     * verifyCredentialWithKey only: the JWS payload is this credential
     * (without proof), directly or as the `vc` claim. null = not checked.
     */
    payloadBound?: boolean | null;
    /**
     * verifyCredentialWithKey only: issuer equals credentialSubject.id, the
     * DID whose anchored key signed. null = not checked.
     */
    issuerIsKeyHolder?: boolean | null;
  };
  limitations: string[];
  checkedAt: string;
}

export interface ERC8004AgentInfo {
  agentId: number;
  owner: string;
  tokenURI: string;
  exists: boolean;
}
