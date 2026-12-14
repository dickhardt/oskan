// Supplementary probe beyond the requested cases: rsa-1 with an 8192-bit modulus, alone in the set,
// to check the maximum sizes found in source. Same layout and claim profiles as gen.mjs.
// Usage: node gen-probe.mjs <outdir>
import crypto from 'node:crypto'; import fs from 'node:fs'; import path from 'node:path'
const out = process.argv[2]; const b64u = (b) => Buffer.from(b).toString('base64url'); const NONCE = 'n-0S6_WzA2Mj'
const P = { go: { iss: 'https://issuer.example', aud: 'client-1' }, js: { iss: 'https://op.example', aud: 'client-1' }, py: { iss: 'https://op.example.com', aud: 'client-123', at: 'at-abcdefghijklmnop' } }
const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 8192 })
const j = kp.publicKey.export({ format: 'jwk' })
const RSA1 = { kty: 'RSA', kid: 'rsa-1', alg: 'RS256', use: 'sig', n: j.n, e: j.e }
const sign = (p, kid) => { const h = { alg: 'RS256', typ: 'JWT' }; if (kid) h.kid = kid; const now = Math.floor(Date.now() / 1000)
  const c = { iss: p.iss, sub: 'user-1', aud: p.aud, iat: now, exp: now + 30 * 86400, nonce: NONCE }
  if (p.at) c.at_hash = b64u(crypto.createHash('sha256').update(p.at).digest().subarray(0, 16))
  const si = `${b64u(JSON.stringify(h))}.${b64u(JSON.stringify(c))}`; return `${si}.${b64u(crypto.sign('sha256', Buffer.from(si), kp.privateKey))}` }
const d = path.join(out, 'k8192'); fs.mkdirSync(path.join(d, 'sets'), { recursive: true })
const body = JSON.stringify({ keys: [RSA1] }, null, 2)
fs.writeFileSync(path.join(d, 'S0.json'), body); fs.writeFileSync(path.join(d, 'sets', 'S0.json'), body)
for (const f of ['id_token.jwt', 'token-kid.jwt']) fs.writeFileSync(path.join(d, f), sign(P.go, 'rsa-1'))
for (const f of ['id_token_nokid.jwt', 'token-nokid.jwt']) fs.writeFileSync(path.join(d, f), sign(P.go, null))
fs.writeFileSync(path.join(d, 'js-tokens.json'), JSON.stringify({ kid: sign(P.js, 'rsa-1'), nokid: sign(P.js, null) }))
fs.writeFileSync(path.join(d, 'py-fixtures.json'), JSON.stringify({ iss: P.py.iss, client_id: P.py.aud, nonce: NONCE, access_token: P.py.at,
  tokens: { kid: sign(P.py, 'rsa-1'), nokid: sign(P.py, null) }, cases: { S0: { token: 'kid', keys: [RSA1] } } }, null, 1))
