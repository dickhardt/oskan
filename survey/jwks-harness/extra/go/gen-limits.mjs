// Fixtures for RSA modulus limits beyond the requested cases (go-jose MaxRSAModulusBits = 4096).
// Usage: node gen-limits.mjs <fx-dir> <outdir>
// <fx-dir>/k2048 supplies rsa-1 (2048) and its tokens; writes <outdir>/k2048 (rsa-1 plus an 8192-bit key)
// and <outdir>/k8192 (an 8192-bit rsa-1 alone, with its own tokens). Private keys are never written.
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
const [fxDir, out] = process.argv.slice(2)
const b64u = (b) => Buffer.from(b).toString('base64url')
const pub = (kp) => { const j = kp.publicKey.export({ format: 'jwk' }); return { n: j.n, e: j.e } }
const big = crypto.generateKeyPairSync('rsa', { modulusLength: 8192 })
const RSA1 = JSON.parse(fs.readFileSync(path.join(fxDir, 'k2048/S0.json'))).keys[0]
const BIG = { kty: 'RSA', kid: 'rsa-8k', alg: 'RS256', use: 'sig', ...pub(big) }
const w = (d, name, keys) => { fs.mkdirSync(path.join(d, 'sets'), { recursive: true }); const b = JSON.stringify({ keys }, null, 2); fs.writeFileSync(path.join(d, name + '.json'), b); fs.writeFileSync(path.join(d, 'sets', name + '.json'), b) }
const d1 = path.join(out, 'k2048')
for (const f of ['id_token.jwt', 'id_token_nokid.jwt', 'token-kid.jwt', 'token-nokid.jwt']) { fs.mkdirSync(d1, { recursive: true }); fs.copyFileSync(path.join(fxDir, 'k2048', f), path.join(d1, f)) }
w(d1, 'S0', [RSA1]); w(d1, 'L-8192-last', [RSA1, BIG]); w(d1, 'L-8192-first', [BIG, RSA1])
const d2 = path.join(out, 'k8192')
const sign = (kid) => { const h = { alg: 'RS256', typ: 'JWT' }; if (kid) h.kid = kid; const now = Math.floor(Date.now() / 1000)
  const si = `${b64u(JSON.stringify(h))}.${b64u(JSON.stringify({ iss: 'https://issuer.example', sub: 'user-1', aud: 'client-1', iat: now, exp: now + 2592000, nonce: 'n-0S6_WzA2Mj' }))}`
  return `${si}.${b64u(crypto.sign('sha256', Buffer.from(si), big.privateKey))}` }
fs.mkdirSync(d2, { recursive: true })
const tk = sign('rsa-1'), tn = sign(null)
for (const [f, v] of [['id_token.jwt', tk], ['token-kid.jwt', tk], ['id_token_nokid.jwt', tn], ['token-nokid.jwt', tn]]) fs.writeFileSync(path.join(d2, f), v)
w(d2, 'S0', [{ ...BIG, kid: 'rsa-1' }])
console.log('ok')
