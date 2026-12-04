/**
 * Tests for the TLS chain probe: offline local TLS servers built from generated
 * fixture chains (private root → intermediate → leaf). Every case asserts on
 * the chain the server actually sent, not on a re-parsed copy of it.
 *
 * ORACLE: test/oracle/anchors.py
 */

import { readFileSync } from 'node:fs'
import { createServer as createTlsServer, type TlsOptions } from 'node:tls'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'
import type { AddressInfo } from 'node:net'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { checkTlsChain, EXPIRING_SOON_DAYS, MAX_CHAIN_DEPTH, type TlsChainResult } from '../src/chain.ts'

const fixtures = join(dirname(fileURLToPath(import.meta.url)), 'fixtures')
const chainDir = join(fixtures, 'chain')

type FixtureServer = { server: ReturnType<typeof createTlsServer>; port: number }

function startServer(certFile: string, keyFile: string): Promise<FixtureServer> {
  const options: TlsOptions = {
    cert: readFileSync(join(chainDir, certFile)),
    key: readFileSync(join(chainDir, keyFile)),
  }
  const server = createTlsServer(options, (socket) => {
    socket.end()
  })
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve({ server, port: (server.address() as AddressInfo).port })
    })
  })
}

function codes(result: TlsChainResult): string[] {
  return result.findings.map((finding) => finding.code)
}

describe('chain probe constants', () => {
  it('keeps the walk bounded and the expiry warning window explicit', () => {
    expect(MAX_CHAIN_DEPTH).toBe(10)
    expect(EXPIRING_SOON_DAYS).toBe(30)
  })
})

describe('checkTlsChain', () => {
  const servers: FixtureServer[] = []
  let withIntermediate: FixtureServer
  let withRoot: FixtureServer
  let leafOnly: FixtureServer
  let mismatch: FixtureServer
  let expired: FixtureServer

  beforeAll(async () => {
    withIntermediate = await startServer('chain.pem', 'leaf.key')
    withRoot = await startServer('fullchain.pem', 'leaf.key')
    leafOnly = await startServer('leaf.pem', 'leaf.key')
    mismatch = await startServer('mismatch-chain.pem', 'mismatch.key')
    expired = await startServer('expired-chain.pem', 'expired.key')
    servers.push(withIntermediate, withRoot, leafOnly, mismatch, expired)
  })

  afterAll(async () => {
    await Promise.all(servers.map(({ server }) => new Promise<void>((resolve) => server.close(() => resolve()))))
  })

  it('reports the leaf and intermediate as sent, and stops before the missing root', async () => {
    const result = await checkTlsChain('127.0.0.1', withIntermediate.port, 5_000)
    expect(result.connected).toBe(true)
    expect(result.chain).toHaveLength(2)
    expect(result.chain[0].subject).toBe('CN=chain.test.local')
    expect(result.chain[0].selfIssued).toBe(false)
    expect(result.chain[0].isCA).toBe(false)
    expect(result.chain[0].issuedByNext).toBe(true)
    expect(result.chain[0].signatureValid).toBe(true)
    expect(result.chain[1].subject).toBe('CN=Netdoctor Test Intermediate')
    expect(result.chain[1].isCA).toBe(true)
    expect(result.chain[1].issuedByNext).toBeUndefined()
    expect(result.chain[1].signatureValid).toBeUndefined()
    // The root was not sent, so "trusted root" is a question this chain cannot answer.
    expect(result.chainComplete).toBe(false)
    expect(result.rootTrusted).toBeUndefined()
    expect(result.trustStore).toBe('node-bundled')
    expect(codes(result)).toContain('incomplete-chain')
    expect(codes(result)).not.toContain('root-not-trusted')
    expect(result.hostnameMatches).toBe(true)
    expect(result.trusted).toBe(false)
  })

  it('walks a complete chain to its self-issued root and says the root is private', async () => {
    const result = await checkTlsChain('127.0.0.1', withRoot.port, 5_000)
    expect(result.connected).toBe(true)
    expect(result.chain).toHaveLength(3)
    expect(result.chain[2].subject).toBe('CN=Netdoctor Test Root')
    expect(result.chain[2].selfIssued).toBe(true)
    expect(result.chain[2].issuedByNext).toBeUndefined()
    expect(result.chainComplete).toBe(true)
    // A generated root is by construction absent from Node's bundled store.
    expect(result.rootTrusted).toBe(false)
    expect(codes(result)).toContain('root-not-trusted')
    expect(codes(result)).not.toContain('incomplete-chain')
    expect(result.trusted).toBe(false)
  })

  it('flags a leaf sent without its issuer', async () => {
    const result = await checkTlsChain('127.0.0.1', leafOnly.port, 5_000)
    expect(result.connected).toBe(true)
    expect(result.chain).toHaveLength(1)
    expect(result.chain[0].issuedByNext).toBeUndefined()
    expect(result.chain[0].selfIssued).toBe(false)
    expect(result.chainComplete).toBe(false)
    expect(codes(result)).toContain('incomplete-chain')
  })

  it('separates a hostname mismatch from chain problems', async () => {
    const result = await checkTlsChain('127.0.0.1', mismatch.port, 5_000)
    expect(result.connected).toBe(true)
    expect(result.hostnameMatches).toBe(false)
    expect(result.chain[0].subjectAltName).toContain('DNS:other.test.local')
    expect(codes(result)).toContain('hostname-mismatch')
    expect(result.trusted).toBe(false)
  })

  it('reports an expired leaf as expired with a negative day count', async () => {
    const result = await checkTlsChain('127.0.0.1', expired.port, 5_000)
    expect(result.connected).toBe(true)
    expect(result.chain[0].expired).toBe(true)
    expect(result.chain[0].daysRemaining).toBeLessThan(0)
    expect(codes(result)).toContain('leaf-expired')
    expect(result.trusted).toBe(false)
  })

  it('reports connection refused and input errors', async () => {
    const refused = await checkTlsChain('127.0.0.1', 1, 3_000)
    expect(refused.connected).toBe(false)
    expect(refused.detail).toContain('refused')
    expect(refused.chain).toHaveLength(0)

    await expect(checkTlsChain('bad host!!', 443, 3_000)).rejects.toThrow()
    await expect(checkTlsChain('127.0.0.1', 70_000, 3_000)).rejects.toThrow()
    await expect(checkTlsChain('127.0.0.1', 443, 50)).rejects.toThrow()
  })
})
