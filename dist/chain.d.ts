/**
 * TLS certificate-chain probe: walks the chain the server actually presents,
 * verifies each link against the next certificate's public key, and reports
 * where the chain stops being trustworthy instead of a single "invalid" flag.
 *
 * Certificates are inspected, never trusted implicitly: the handshake runs with
 * `rejectUnauthorized: false` so expired and self-signed chains can still be
 * diagnosed, and the trust verdict below is computed here from four separate
 * facts (link signatures, issuer/subject match, validity window, hostname, and
 * whether the final certificate is in Node's bundled root store).
 *
 * @module dsh-netdoctor/chain
 */
/** Hard cap on chain length, so a pathological server cannot spin the walk. */
export declare const MAX_CHAIN_DEPTH = 10;
/** A leaf inside this window is reported as expiring soon. */
export declare const EXPIRING_SOON_DAYS = 30;
export type ChainCertificate = {
    depth: number;
    subject: string;
    issuer: string;
    validFrom: string;
    validTo: string;
    daysRemaining: number;
    expired: boolean;
    notYetValid: boolean;
    selfIssued: boolean;
    isCA: boolean;
    signatureAlgorithm: string;
    serialNumber: string;
    fingerprint256: string;
    subjectAltName: string | undefined;
    /** Does the next certificate's subject match this certificate's issuer? Absent at the last depth. */
    issuedByNext: boolean | undefined;
    /** Does this certificate's signature verify under the next certificate's public key? Absent at the last depth. */
    signatureValid: boolean | undefined;
};
export type ChainFinding = {
    severity: 'error' | 'warning' | 'info';
    code: string;
    message: string;
};
export type TlsChainResult = {
    host: string;
    port: number;
    connected: boolean;
    protocol: string | undefined;
    cipher: string | undefined;
    /** Certificates as presented by the server, leaf first. */
    chain: ChainCertificate[];
    /** True when the last certificate is self-issued (a root was actually sent). */
    chainComplete: boolean | undefined;
    /** Is the final certificate in Node's bundled root store? Absent when the chain never reaches a root. */
    rootTrusted: boolean | undefined;
    /** Which store `rootTrusted` refers to. */
    trustStore: string;
    hostnameMatches: boolean | undefined;
    /** All four checks passed: complete chain, every link valid, valid dates, trusted root, matching hostname. */
    trusted: boolean;
    findings: ChainFinding[];
    detail: string | undefined;
    note: string | undefined;
};
/** Whole days until `validTo` (negative = expired). Mirrors the leaf probe's arithmetic. */
export declare function computeDaysRemaining(validTo: string, now: number): number;
/** Inspect the full TLS chain presented by host:port. */
export declare function checkTlsChain(hostInput: string, portInput: number, timeoutMs: number): Promise<TlsChainResult>;
//# sourceMappingURL=chain.d.ts.map