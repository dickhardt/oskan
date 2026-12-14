// Helper APIs from handwritten-survey.md (Node) against extra/gen.mjs fixture dirs.
// Each line: set, API, result. "verify" means the RS256 token with kid rsa-1 verified with the key the API produced.
// Usage: node node_extra.mjs <dir-with-node_modules> <fxdir>...
import { createRequire } from 'module'; import fs from 'fs'; import http from 'http'; import crypto from 'crypto'; import path from 'path'
const [,, modDir, ...dirs] = process.argv
const req = createRequire(path.resolve(modDir) + '/package.json')
const jwkToPem = req('jwk-to-pem'); const getPem = req('rsa-pem-from-mod-exp'); const nodeJose = req('node-jose'); const jwksRsa = req('jwks-rsa')
const r = async (f) => { try { const v = await f(); return 'OK' + (v ? ' ' + v : '') } catch (e) { return 'THROW ' + (e.message || e).toString().slice(0, 110) } }
const verifyPem = (tok, pem) => {
  const [h, p, s] = tok.split('.')
  if (!crypto.verify('sha256', Buffer.from(`${h}.${p}`), pem, Buffer.from(s, 'base64url'))) throw new Error('signature invalid')
  return 'verified'
}
for (const d of dirs) {
  const tok = fs.readFileSync(path.join(d, 'id_token.jwt'), 'utf8').trim()
  for (const f of fs.readdirSync(path.join(d, 'sets')).sort()) {
    const set = JSON.parse(fs.readFileSync(path.join(d, 'sets', f)))
    const n = `${path.basename(d)}/${f.replace('.json', '')}`
    const out = (api, res) => console.log(`${n}\t${api}\t${res}`)
    out('jwk-to-pem loop over keys, then rsa-1', await r(() => { const m = {}; set.keys.forEach((k) => { m[k.kid] = jwkToPem(k) }); return verifyPem(tok, m['rsa-1']) }))
    out('jwk-to-pem({kty,n,e}) loop (AWS form)', await r(() => { const m = {}; set.keys.forEach((k) => { m[k.kid] = jwkToPem({ kty: k.kty, n: k.n, e: k.e }) }); return verifyPem(tok, m['rsa-1']) }))
    out('jwk-to-pem(keys[0])', await r(() => verifyPem(tok, jwkToPem(set.keys[0]))))
    out('jwk-to-pem on kid match only', await r(() => verifyPem(tok, jwkToPem(set.keys.find((k) => k.kid === 'rsa-1')))))
    out('rsa-pem-from-mod-exp loop', await r(() => { const m = {}; set.keys.forEach((k) => { m[k.kid] = getPem(k.n, k.e) }); return verifyPem(tok, m['rsa-1']) }))
    out('node-jose JWK.asKeyStore + JWS verify', await r(async () => { const ks = await nodeJose.JWK.asKeyStore(set); await nodeJose.JWS.createVerify(ks).verify(tok); return `verified (${ks.all().length} keys)` }))
    const srv = http.createServer((q, s) => { s.setHeader('content-type', 'application/json'); s.end(JSON.stringify(set)) })
    await new Promise((ok) => srv.listen(0, '127.0.0.1', ok))
    const c = new jwksRsa.JwksClient({ jwksUri: `http://127.0.0.1:${srv.address().port}/`, cache: false })
    out('jwks-rsa getSigningKey(rsa-1)', await r(async () => verifyPem(tok, (await c.getSigningKey('rsa-1')).getPublicKey())))
    out('jwks-rsa getSigningKeys', await r(async () => (await c.getSigningKeys()).map((k) => k.kid).join(',')))
    srv.close()
  }
}
