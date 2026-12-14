// Derives fx/k2048-members from fx/k2048: well-formed RSA keys that the OSKAN Verifier rules ignore
// because of their members. Reuses k2048's tokens. Usage: node derive-members.mjs fx/k2048 fx/k2048-members
//   A  no `alg`:            {kty,kid,use:sig,n,e}
//   K  `key_ops`, no `use`: {kty,kid,alg,key_ops:[verify],n,e}
//   B  `use` and `key_ops`: {kty,kid,alg,use:sig,key_ops:[verify],n,e}
//   O6 rsa-1, the four GREASE entries, A, K and the ML-DSA key;  O6B has B in place of K
import fs from 'node:fs'; import path from 'node:path'; import crypto from 'node:crypto'
const [src, dst] = process.argv.slice(2)
fs.mkdirSync(path.join(dst, 'sets'), { recursive: true })
for (const f of ['id_token.jwt', 'id_token_nokid.jwt', 'token-kid.jwt', 'token-nokid.jwt', 'js-tokens.json']) fs.copyFileSync(path.join(src, f), path.join(dst, f))
const pub = () => { const j = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'jwk' }); return { n: j.n, e: j.e } }
const [rsa1, g1, g2, g3, g4, pq] = JSON.parse(fs.readFileSync(path.join(src, 'O-oskan-rsa-first.json'))).keys
const A = { kty: 'RSA', kid: 'grease-5', use: 'sig', ...pub() }
const K = { kty: 'RSA', kid: 'grease-6', alg: 'RS256', key_ops: ['verify'], ...pub() }
const B = { ...K, use: 'sig' }
const sets = { S0: [rsa1],
  'A-noalg-first': [A, rsa1], 'A-noalg-last': [rsa1, A],
  'K-keyops-first': [K, rsa1], 'K-keyops-last': [rsa1, K],
  'B-both-first': [B, rsa1], 'B-both-last': [rsa1, B],
  'O6-first': [rsa1, g1, g2, g3, g4, A, K, pq], 'O6-last': [g1, pq, g2, K, g4, A, g3, rsa1],
  'O6B-first': [rsa1, g1, g2, g3, g4, A, B, pq], 'O6B-last': [g1, pq, g2, B, g4, A, g3, rsa1] }
const py = JSON.parse(fs.readFileSync(path.join(src, 'py-fixtures.json'))); py.cases = {}
for (const [n, keys] of Object.entries(sets)) {
  const body = JSON.stringify({ keys }, null, 2)
  fs.writeFileSync(path.join(dst, n + '.json'), body); fs.writeFileSync(path.join(dst, 'sets', n + '.json'), body)
  py.cases[n] = { token: 'kid', keys }
}
fs.writeFileSync(path.join(dst, 'py-fixtures.json'), JSON.stringify(py, null, 1))
