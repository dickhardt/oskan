// Generates fixtures for the RSA key size, GREASE `use`, and full OSKAN Key Set cases.
// Usage: node gen.mjs <outdir>
// Writes <outdir>/k2048, k3072, k4096. Each directory holds the JWK Sets (*.json and sets/*.json),
// tokens for each harness's claim profile, and py-fixtures.json for harness-py/scripts/run.py.
// Private keys are generated in memory and never written.
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'

const out = process.argv[2]
const b64u = (b) => Buffer.from(b).toString('base64url')
const G = 'urn:openid:params:oskan:grease:'

const rsa = (bits) => crypto.generateKeyPairSync('rsa', { modulusLength: bits })
const pubParts = (kp) => { const j = kp.publicKey.export({ format: 'jwk' }); return { n: j.n, e: j.e } }

// claim profiles used by the existing harnesses
const PROFILES = {
  go: { iss: 'https://issuer.example', aud: 'client-1' },          // harness-go, harness-jvm, harness-rs, harness-rb
  js: { iss: 'https://op.example', aud: 'client-1' },              // harness-js
  py: { iss: 'https://op.example.com', aud: 'client-123', at: 'at-abcdefghijklmnop' }, // harness-py
}
const NONCE = 'n-0S6_WzA2Mj'

function sign(kp, prof, kid) {
  const header = { alg: 'RS256', typ: 'JWT' }
  if (kid) header.kid = kid
  const now = Math.floor(Date.now() / 1000)
  const claims = { iss: prof.iss, sub: 'user-1', aud: prof.aud, iat: now, exp: now + 30 * 24 * 3600, nonce: NONCE }
  if (prof.at) claims.at_hash = b64u(crypto.createHash('sha256').update(prof.at).digest().subarray(0, 16))
  const si = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(claims))}`
  return `${si}.${b64u(crypto.sign('sha256', Buffer.from(si), kp.privateKey))}`
}

// GREASE entries (same shapes as S2, S3, S4 in the survey) plus the new `use` entry
const rn = crypto.randomBytes(256); rn[0] |= 0x80; rn[255] |= 0x01
const S2 = { kty: G + '4c7e', kid: 'grease-1', alg: G + 'a05d', x: 'q83vEjRWeJA' }
const S3 = { kty: 'RSA', kid: 'grease-2', alg: G + '77f1', n: b64u(rn), e: 'AQAB' }
const S4 = { kty: 'EC', kid: 'grease-3', crv: G + '19c3', x: b64u(crypto.randomBytes(32)), y: b64u(crypto.randomBytes(32)) }
// RSA key with an unregistered `use`; real 2048-bit modulus, private key discarded, no `alg`
const U = { kty: 'RSA', kid: 'grease-4', use: G + '5b21', ...pubParts(rsa(2048)) }
// ML-DSA-65 public key (RFC 9964 AKP), real key pair, private key discarded
const pq = crypto.generateKeyPairSync('ml-dsa-65').publicKey.export({ format: 'jwk' })
const PQ = { kty: 'AKP', alg: 'ML-DSA-65', kid: 'pq-1', use: 'sig', pub: pq.pub }
const R3K = { kty: 'RSA', kid: 'rsa-3k', alg: 'RS256', use: 'sig', ...pubParts(rsa(3072)) }

function writeDir(name, kp, sets) {
  const d = path.join(out, name)
  fs.mkdirSync(path.join(d, 'sets'), { recursive: true })
  const tk = { kid: sign(kp, PROFILES.go, 'rsa-1'), nokid: sign(kp, PROFILES.go, null) }
  fs.writeFileSync(path.join(d, 'id_token.jwt'), tk.kid)
  fs.writeFileSync(path.join(d, 'id_token_nokid.jwt'), tk.nokid)
  fs.writeFileSync(path.join(d, 'token-kid.jwt'), tk.kid)
  fs.writeFileSync(path.join(d, 'token-nokid.jwt'), tk.nokid)
  fs.writeFileSync(path.join(d, 'js-tokens.json'), JSON.stringify({ kid: sign(kp, PROFILES.js, 'rsa-1'), nokid: sign(kp, PROFILES.js, null) }))
  const py = { iss: PROFILES.py.iss, client_id: PROFILES.py.aud, nonce: NONCE, access_token: PROFILES.py.at,
    tokens: { kid: sign(kp, PROFILES.py, 'rsa-1'), nokid: sign(kp, PROFILES.py, null) }, cases: {} }
  for (const [s, keys] of Object.entries(sets)) {
    const body = JSON.stringify({ keys }, null, 2)
    fs.writeFileSync(path.join(d, s + '.json'), body)
    fs.writeFileSync(path.join(d, 'sets', s + '.json'), body)
    py.cases[s] = { token: 'kid', keys }
    py.cases[s + '-nokid'] = { token: 'nokid', keys }
  }
  fs.writeFileSync(path.join(d, 'py-fixtures.json'), JSON.stringify(py, null, 1))
}

for (const bits of [3072, 4096]) {
  const kp = rsa(bits)
  const RSA1 = { kty: 'RSA', kid: 'rsa-1', alg: 'RS256', use: 'sig', ...pubParts(kp) }
  writeDir(`k${bits}`, kp, { S0: [RSA1] })   // case 1a / 1b: rsa-1 alone
}
const kp = rsa(2048)
const RSA1 = { kty: 'RSA', kid: 'rsa-1', alg: 'RS256', use: 'sig', ...pubParts(kp) }
writeDir('k2048', kp, {
  S0: [RSA1],                                   // control
  'K3-3072-last': [RSA1, R3K],                  // case 1c
  'K3-3072-first': [R3K, RSA1],
  'U-use-first': [U, RSA1],                     // case 2
  'U-use-last': [RSA1, U],
  'O-oskan-rsa-first': [RSA1, S2, S3, S4, U, PQ], // case 3
  'O-oskan-rsa-last': [S2, PQ, S3, U, S4, RSA1],
})
console.log('ok')
