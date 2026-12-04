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

import { connect, checkServerIdentity, rootCertificates, type DetailedPeerCertificate } from 'node:tls'
import { X509Certificate } from 'node:crypto'
import { isIP } from 'node:net'
import { assertValidPort, assertValidTarget, round2 } from './util.ts'

/** Hard cap on chain length, so a pathological server cannot spin the walk. */
export const MAX_CHAIN_DEPTH = 10
/** A leaf inside this window is reported as expiring soon. */
export const EXPIRING_SOON_DAYS = 30

export type ChainCertificate = {
  depth: number
  subject: string
  issuer: string
  validFrom: string
  validTo: string
  daysRemaining: number
  expired: boolean
  notYetValid: boolean
  selfIssued: boolean
  isCA: boolean
  signatureAlgorithm: string
  serialNumber: string
  fingerprint256: string
  subjectAltName: string | undefined
  /** Does the next certificate's subject match this certificate's issuer? Absent at the last depth. */
  issuedByNext: boolean | undefined
  /** Does this certificate's signature verify under the next certificate's public key? Absent at the last depth. */
  signatureValid: boolean | undefined
}

export type ChainFinding = {
  severity: 'error' | 'warning' | 'info'
  code: string
  message: string
}

export type TlsChainResult = {
  host: string
  port: number
  connected: boolean
  protocol: string | undefined
  cipher: string | undefined
  /** Certificates as presented by the server, leaf first. */
  chain: ChainCertificate[]
  /** True when the last certificate is self-issued (a root was actually sent). */
  chainComplete: boolean | undefined
  /** Is the final certificate in Node's bundled root store? Absent when the chain never reaches a root. */
  rootTrusted: boolean | undefined
  /** Which store `rootTrusted` refers to. */
  trustStore: string
  hostnameMatches: boolean | undefined
  /** All four checks passed: complete chain, every link valid, valid dates, trusted root, matching hostname. */
  trusted: boolean
  findings: ChainFinding[]
  detail: string | undefined
  note: string | undefined
}

/** Whole days until `validTo` (negative = expired). Mirrors the leaf probe's arithmetic. */
export function computeDaysRemaining(validTo: string, now: number): number {
  const expiry = Date.parse(validTo)
  if (Number.isNaN(expiry)) return 0
  return round2((expiry - now) / 86_400_000)
}

let bundledRoots: Set<string> | undefined

/** Fingerprints of Node's bundled roots. Computed once; the store is process-static. */
function bundledRootFingerprints(): Set<string> {
  if (bundledRoots === undefined) {
    const set = new Set<string>()
    for (const pem of rootCertificates) {
      try {
        set.add(new X509Certificate(pem).fingerprint256)
      } catch {
        // A root Node itself cannot parse is a Node problem, not a chain problem.
      }
    }
    bundledRoots = set
  }
  return bundledRoots
}

/** Collapse a multi-line OpenSSL name (`C=US\nCN=x`) into one line. */
function oneLine(name: string): string {
  return name.split('\n').map((part) => part.trim()).filter((part) => part !== '').join(', ')
}

function safeVerify(child: X509Certificate, issuer: X509Certificate): boolean {
  try {
    return child.verify(issuer.publicKey)
  } catch {
    return false
  }
}

/** Walk `issuerCertificate` links, stopping at the first missing/self-referential link. */
function rawChain(leaf: DetailedPeerCertificate): Buffer[] {
  const raws: Buffer[] = []
  let current: DetailedPeerCertificate | undefined = leaf
  while (current !== undefined && raws.length < MAX_CHAIN_DEPTH) {
    const raw = current.raw
    if (!(raw instanceof Buffer) || raw.length === 0) break
    const previous = raws[raws.length - 1]
    if (previous !== undefined && previous.equals(raw)) break
    raws.push(raw)
    const next: DetailedPeerCertificate | undefined = current.issuerCertificate
    if (next === undefined || !(next.raw instanceof Buffer) || next.raw.length === 0) break
    current = next
  }
  return raws
}

function buildFindings(chain: ChainCertificate[], chainComplete: boolean | undefined, rootTrusted: boolean | undefined, hostnameMatches: boolean | undefined): ChainFinding[] {
  const findings: ChainFinding[] = []
  const leaf = chain[0]
  if (leaf === undefined) {
    findings.push({ severity: 'error', code: 'no-certificate', message: 'the server completed a handshake without presenting a certificate' })
    return findings
  }
  if (leaf.selfIssued) {
    findings.push({ severity: 'error', code: 'self-signed-leaf', message: `leaf certificate is self-signed (${leaf.subject}) — nobody can vouch for it` })
  }
  for (const cert of chain) {
    if (cert.expired) {
      findings.push({
        severity: 'error',
        code: cert.depth === 0 ? 'leaf-expired' : 'chain-cert-expired',
        message: `certificate at depth ${cert.depth} (${cert.subject}) expired ${String(-cert.daysRemaining)} day(s) ago (validTo ${cert.validTo})`,
      })
    } else if (cert.depth === 0 && cert.daysRemaining <= EXPIRING_SOON_DAYS) {
      findings.push({ severity: 'warning', code: 'expiring-soon', message: `leaf certificate expires in ${cert.daysRemaining} day(s) (validTo ${cert.validTo})` })
    }
    if (cert.notYetValid) {
      findings.push({ severity: 'error', code: 'not-yet-valid', message: `certificate at depth ${cert.depth} (${cert.subject}) is not valid before ${cert.validFrom}` })
    }
    if (cert.depth > 0 && !cert.isCA) {
      findings.push({ severity: 'warning', code: 'non-ca-in-chain', message: `certificate at depth ${cert.depth} (${cert.subject}) is presented as an issuer but does not carry CA:TRUE` })
    }
    if (cert.issuedByNext === false || cert.signatureValid === false) {
      findings.push({
        severity: 'error',
        code: cert.issuedByNext === false ? 'issuer-mismatch' : 'signature-invalid',
        message: cert.issuedByNext === false
          ? `certificate at depth ${cert.depth} (${cert.subject}) names issuer "${cert.issuer}", but the next certificate is "${chain[cert.depth + 1]?.subject ?? '(none)'}"`
          : `certificate at depth ${cert.depth} (${cert.subject}) is not signed by the next certificate's key`,
      })
    }
  }
  if (chainComplete === false) {
    const last = chain[chain.length - 1]
    findings.push({
      severity: 'error',
      code: 'incomplete-chain',
      message: `chain stops at depth ${last?.depth ?? 0} (${last?.subject ?? 'unknown'}), which is not self-issued — the server did not send a root (or an intermediate is missing)`,
    })
  }
  if (rootTrusted === false) {
    const last = chain[chain.length - 1]
    findings.push({
      severity: 'error',
      code: 'root-not-trusted',
      message: `the chain's root (${last?.subject ?? 'unknown'}) is not in Node's bundled trust store — this says nothing about the site's own validity when the chain is private, but no public client will accept it`,
    })
  }
  if (hostnameMatches === false) {
    findings.push({ severity: 'error', code: 'hostname-mismatch', message: 'the certificate does not cover the requested hostname' })
  }
  return findings
}

/** Inspect the full TLS chain presented by host:port. */
export async function checkTlsChain(hostInput: string, portInput: number, timeoutMs: number): Promise<TlsChainResult> {
  const host = assertValidTarget(hostInput)
  const port = assertValidPort(portInput)
  if (typeof timeoutMs !== 'number' || timeoutMs < 100 || timeoutMs > 60_000) {
    throw new Error('timeoutMs must be a number between 100 and 60000')
  }

  return new Promise((resolve) => {
    let settled = false
    const socket = connect({
      host,
      port,
      ...(isIP(host) ? {} : { servername: host }),
      rejectUnauthorized: false,
      timeout: timeoutMs,
    })

    const empty = (detail: string): TlsChainResult => ({
      host,
      port,
      connected: false,
      protocol: undefined,
      cipher: undefined,
      chain: [],
      chainComplete: undefined,
      rootTrusted: undefined,
      trustStore: 'node-bundled',
      hostnameMatches: undefined,
      trusted: false,
      findings: [],
      detail,
      note: undefined,
    })

    const finish = (result: Omit<TlsChainResult, 'host' | 'port'>): void => {
      if (settled) return
      settled = true
      socket.destroy()
      resolve({ host, port, ...result })
    }

    socket.setTimeout(timeoutMs, () => {
      finish(empty(`handshake did not complete within ${timeoutMs} ms`))
    })

    socket.once('secureConnect', () => {
      const peer = socket.getPeerCertificate(true)
      const protocol = socket.getProtocol() ?? undefined
      const cipherInfo = socket.getCipher()
      const cipher = cipherInfo !== null && cipherInfo.name !== undefined
        ? `${cipherInfo.name} ${String(cipherInfo.version ?? '')}`.trim()
        : undefined

      if (peer === null || typeof peer !== 'object' || Object.keys(peer).length === 0) {
        finish({ ...empty('the handshake completed but the server presented no certificate'), connected: true, protocol, cipher })
        return
      }

      const certs = rawChain(peer).map((raw) => new X509Certificate(raw))
      const now = Date.now()
      const names = certs.map((cert) => ({ subject: oneLine(cert.subject), issuer: oneLine(cert.issuer) }))
      const chain: ChainCertificate[] = certs.map((cert, depth) => {
        const validFrom = cert.validFromDate.toISOString()
        const validTo = cert.validToDate.toISOString()
        const nextName = names[depth + 1]
        const nextCert = certs[depth + 1]
        const self = names[depth]
        if (self === undefined) throw new Error('chain walk produced a gap')
        const { subject, issuer } = self
        return {
          depth,
          subject,
          issuer,
          validFrom,
          validTo,
          daysRemaining: computeDaysRemaining(validTo, now),
          expired: cert.validToDate.getTime() < now,
          notYetValid: cert.validFromDate.getTime() > now,
          selfIssued: subject === issuer,
          isCA: cert.ca,
          signatureAlgorithm: cert.signatureAlgorithm ?? 'unknown',
          serialNumber: cert.serialNumber,
          fingerprint256: cert.fingerprint256,
          subjectAltName: cert.subjectAltName === '' ? undefined : cert.subjectAltName,
          issuedByNext: nextName === undefined ? undefined : issuer === nextName.subject,
          signatureValid: nextName === undefined || nextCert === undefined ? undefined : safeVerify(cert, nextCert),
        }
      })

      const last = chain[chain.length - 1]
      const chainComplete = last === undefined ? undefined : last.selfIssued
      const rootTrusted = chainComplete === true && last !== undefined
        ? bundledRootFingerprints().has(last.fingerprint256)
        : undefined

      let hostnameMatches: boolean | undefined
      try {
        hostnameMatches = checkServerIdentity(isIP(host) ? host : host, peer) === undefined
      } catch {
        hostnameMatches = false
      }

      const findings = buildFindings(chain, chainComplete, rootTrusted, hostnameMatches)
      const linksOk = chain.every((cert) => cert.issuedByNext !== false && cert.signatureValid !== false)
      const datesOk = chain.every((cert) => !cert.expired && !cert.notYetValid)
      const trusted = chainComplete === true && linksOk && datesOk && rootTrusted === true && hostnameMatches === true

      finish({
        connected: true,
        protocol,
        cipher,
        chain,
        chainComplete,
        rootTrusted,
        trustStore: 'node-bundled',
        hostnameMatches,
        trusted,
        findings,
        detail: undefined,
        note: "trust is evaluated here, not by the handshake (rejectUnauthorized is off so broken chains can be inspected); 'node-bundled' means Node's own root list, not the operating system store",
      })
    })

    socket.once('error', (error: NodeJS.ErrnoException) => {
      const code = error.code ?? ''
      if (code === 'ECONNREFUSED') {
        finish(empty(`connection refused on port ${port}`))
      } else if (code === 'ECONNRESET') {
        finish(empty('connection reset during the TLS handshake (server may not speak TLS on this port)'))
      } else if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') {
        finish(empty(`host lookup failed: ${error.message}`))
      } else {
        finish(empty(error.message))
      }
    })
  })
}
