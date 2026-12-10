// Measures AAuth request header sizes per algorithm and what common servers do with them.
// Node 24+ (node:crypto has ML-DSA). No dependencies.
// Usage: node medir.mjs [label=url ...]   e.g. node medir.mjs nginx=http://127.0.0.1:8081/ apache=http://127.0.0.1:8082/
import crypto from 'node:crypto'
import http from 'node:http'
import http2 from 'node:http2'

const b64u = (b) => Buffer.from(b).toString('base64url')
const now = 1796800000

function keypair(alg) {
  const kp = alg === 'RS256'
    ? crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
    : crypto.generateKeyPairSync(alg === 'Ed25519' ? 'ed25519' : alg.toLowerCase())
  const jwk = kp.publicKey.export({ format: 'jwk' })
  jwk.alg = alg // AAuth: alg MUST be present (aauth-protocol-1_0.md:2254)
  return { ...kp, alg, jwk }
}
const sign = (k, data) => crypto.sign(k.alg === 'RS256' ? 'sha256' : null, Buffer.from(data), k.privateKey)

// Agent token per "Agent Token Structure" (aauth-protocol-1_0.md:549-569), realistic claim values.
function agentToken(issuerKey, issuerAlg, agentJwk) {
  const header = { alg: issuerAlg, typ: 'aa-agent+jwt', kid: '2026-11-30_190' }
  const payload = {
    iss: 'https://franciscocascalheira.github.io',
    dwk: 'aauth-agent.json',
    sub: 'aauth:local@franciscocascalheira.github.io',
    ps: 'https://person.hello.coop',
    jti: crypto.randomUUID(),
    iat: now,
    exp: now + 3600,
    cnf: { jwk: agentJwk },
  }
  const input = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}`
  return `${input}.${b64u(sign(issuerKey, input))}`
}

// Returns a signer: each call is a new request (new created, new signature), same token.
function signerFor({ issuerAlg, agentAlg, cached = false }) {
  const issuer = keypair(issuerAlg)
  const agent = keypair(agentAlg)
  const sigKey = cached
    ? 'sig=cached;cid="2f9c8a1e-a7b3-4c55-9d0e-7b1f3a6c2e81"'
    : `sig=jwt;jwt="${agentToken(issuer, issuerAlg, agent.jwk)}"`
  let created = now
  return () => {
    const sigInput = `sig=("@method" "@authority" "@path" "signature-key");created=${created++}`
    const base = `"@method": GET\n"@authority": api.example.com\n"@path": /data\n"signature-key": ${sigKey}\n"@signature-params": ${sigInput.slice(4)}`
    const sig = `sig=:${sign(agent, base).toString('base64')}:`
    return { 'signature-key': sigKey, 'signature-input': sigInput, signature: sig }
  }
}

// Every token algorithm against every request key. The request key is the token's cnf.jwk.
// aauth-dev/packages-js at cddec4a confirms an RS256 2048-bit key in every agent token
// (local-keys/src/agent-token.ts:14-26), so the RS256 rows are what those packages send.
const SCENARIOS = []
for (const issuerAlg of ['Ed25519', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'])
  for (const agentAlg of [...new Set(['Ed25519', 'RS256', issuerAlg])])
    SCENARIOS.push([`${issuerAlg} token, ${agentAlg} request key`, { issuerAlg, agentAlg }])
SCENARIOS.push(['cached scheme, RS256 request key', { issuerAlg: 'ML-DSA-65', agentAlg: 'RS256', cached: true }])
SCENARIOS.push(['cached scheme, ML-DSA-65 request key', { issuerAlg: 'ML-DSA-65', agentAlg: 'ML-DSA-65', cached: true }])

const lineLen = (n, v) => n.length + 2 + v.length // "Name: value" without CRLF
function send(url, headers) {
  return new Promise((resolve) => {
    const req = http.request(url, { method: 'GET', headers }, (res) => {
      let body = ''
      res.on('data', (c) => (body += c))
      res.on('end', () => {
        const reason = (body.match(/<title>([^<]*)/) || [, ''])[1]
        const why = res.statusCode >= 400 && reason ? ` (${reason})` : ''
        resolve(res.statusCode + why)
      })
    })
    req.on('error', (e) => resolve(e.code || e.message))
    req.end()
  })
}

// HPACK: bytes the client writes for two consecutive requests (same token, new signature) on one HTTP/2 connection.
async function h2bytes(next, headerTableSize) {
  const server = http2.createServer({ settings: { headerTableSize }, maxHeaderListSize: 1 << 20 })
  server.on('stream', (s) => { s.respond({ ':status': 200 }); s.end() })
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  const client = http2.connect(`http://127.0.0.1:${server.address().port}`, { maxHeaderListSize: 1 << 20, maxDeflateDynamicTableSize: headerTableSize })
  await new Promise((r) => client.once('remoteSettings', r))
  const sent = []
  for (let i = 0; i < 2; i++) {
    const before = client.socket.bytesWritten
    await new Promise((r) => {
      const s = client.request({ ':path': '/data', ':authority': 'api.example.com', ...next() })
      s.on('response', () => {}); s.resume(); s.on('end', r); s.end()
    })
    sent.push(client.socket.bytesWritten - before)
  }
  client.close(); server.close()
  return sent
}

// Local Node http server with its default limits, as one of the targets.
const nodeSrv = http.createServer((q, s) => s.end('ok\n'))
await new Promise((r) => nodeSrv.listen(0, '127.0.0.1', r))
const targets = [[`node ${process.version} default`, `http://127.0.0.1:${nodeSrv.address().port}/`],
  ...process.argv.slice(2).map((a) => (a.includes('=') ? a.split(/=(.*)/s).slice(0, 2) : [a, a]))]

console.log(`node ${process.version}, http.maxHeaderSize=${http.maxHeaderSize}\n`)
for (const [name, opts] of SCENARIOS) {
  const next = signerFor(opts)
  const h = next()
  const lines = Object.entries(h).map(([n, v]) => lineLen(n, v))
  console.log(name)
  console.log(`  Signature-Key ${lines[0]} B, Signature-Input ${lines[1]} B, Signature ${lines[2]} B; largest line ${Math.max(...lines)} B, sum ${lines.reduce((a, b) => a + b)} B`)
  for (const [tn, url] of targets) console.log(`  ${tn}: ${await send(url, { host: 'api.example.com', ...h })}`)
  const [d1, d2] = await h2bytes(next, 4096)
  const [b1, b2] = await h2bytes(next, 65536)
  console.log(`  HTTP/2 bytes sent, req1/req2: header table 4096 (default) ${d1}/${d2}; 65536 ${b1}/${b2}\n`)
}
nodeSrv.close()
