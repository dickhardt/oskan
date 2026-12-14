// ML-DSA-44 signed ID Token case. Key set: rsa-1 (RS256, 2048-bit, does not sign) + pq-44 (AKP ML-DSA-44).
// Tokens: alg ML-DSA-44, kid pq-44 (id_token.jwt), no kid (id_token_nokid.jwt), and a copy with one
// signature byte flipped (id_token_badsig.jwt), so a PASS can be told apart from acceptance without verification.
// Signature is ML-DSA.Sign(sk, signing input) with an empty context (Node crypto.sign(null, ...)).
// Usage: node gen-mldsa.mjs <outdir>
import crypto from 'node:crypto'; import fs from 'node:fs'; import path from 'node:path'
const out = path.join(process.argv[2], 'mldsa44'); const b64u = (b) => Buffer.from(b).toString('base64url'); const NONCE = 'n-0S6_WzA2Mj'
const P = { go: { iss: 'https://issuer.example', aud: 'client-1' }, js: { iss: 'https://op.example', aud: 'client-1' }, py: { iss: 'https://op.example.com', aud: 'client-123', at: 'at-abcdefghijklmnop' } }
const pq = crypto.generateKeyPairSync('ml-dsa-44')
const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'jwk' })
const RSA1 = { kty: 'RSA', kid: 'rsa-1', alg: 'RS256', use: 'sig', n: rsa.n, e: rsa.e }
const PQ = { kty: 'AKP', kid: 'pq-44', alg: 'ML-DSA-44', use: 'sig', pub: pq.publicKey.export({ format: 'jwk' }).pub }
const sign = (p, kid) => { const h = { alg: 'ML-DSA-44', typ: 'JWT' }; if (kid) h.kid = kid; const now = Math.floor(Date.now() / 1000)
  const c = { iss: p.iss, sub: 'user-1', aud: p.aud, iat: now, exp: now + 30 * 86400, nonce: NONCE }
  if (p.at) c.at_hash = b64u(crypto.createHash('sha256').update(p.at).digest().subarray(0, 16))
  const si = `${b64u(JSON.stringify(h))}.${b64u(JSON.stringify(c))}`; return `${si}.${b64u(crypto.sign(null, Buffer.from(si), pq.privateKey))}` }
const bad = (t) => { const [h, p, s] = t.split('.'); const b = Buffer.from(s, 'base64url'); b[10] ^= 0x01; return `${h}.${p}.${b64u(b)}` }
fs.mkdirSync(path.join(out, 'sets'), { recursive: true })
const sets = { 'M-rsa-first': [RSA1, PQ], 'M-pq-first': [PQ, RSA1] }
const py = { iss: P.py.iss, client_id: P.py.aud, nonce: NONCE, access_token: P.py.at, tokens: {}, cases: {} }
const tg = sign(P.go, 'pq-44'), tj = sign(P.js, 'pq-44'), tp = sign(P.py, 'pq-44')
for (const f of ['id_token.jwt', 'token-kid.jwt']) fs.writeFileSync(path.join(out, f), tg)
for (const f of ['id_token_nokid.jwt', 'token-nokid.jwt']) fs.writeFileSync(path.join(out, f), sign(P.go, null))
fs.writeFileSync(path.join(out, 'id_token_badsig.jwt'), bad(tg))
fs.writeFileSync(path.join(out, 'js-tokens.json'), JSON.stringify({ kid: tj, nokid: sign(P.js, null), badsig: bad(tj) }))
py.tokens = { kid: tp, nokid: sign(P.py, null), badsig: bad(tp) }
for (const [n, keys] of Object.entries(sets)) {
  const body = JSON.stringify({ keys }, null, 2)
  fs.writeFileSync(path.join(out, n + '.json'), body); fs.writeFileSync(path.join(out, 'sets', n + '.json'), body)
  py.cases[n] = { token: 'kid', keys }; py.cases[n + '-nokid'] = { token: 'nokid', keys }; py.cases[n + '-badsig'] = { token: 'badsig', keys }
}
fs.writeFileSync(path.join(out, 'py-fixtures.json'), JSON.stringify(py, null, 1))
// self-check: the token verifies with Node, the bad one does not
const v = (t) => { const [h, p, s] = t.split('.'); return crypto.verify(null, Buffer.from(`${h}.${p}`), pq.publicKey, Buffer.from(s, 'base64url')) }
console.log('self-check', v(tg), v(bad(tg)), 'sig bytes', Buffer.from(tg.split('.')[2], 'base64url').length)
