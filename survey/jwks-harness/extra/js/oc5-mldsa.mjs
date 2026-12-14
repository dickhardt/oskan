// openid-client 5.7.1 with id_token_signed_response_alg ML-DSA-44. Usage: node oc5-mldsa.mjs <harness-js> <fx/mldsa44>
import fs from 'node:fs'; import path from 'node:path'; import http from 'node:http'; import { createRequire } from 'node:module'
const [hdir, d] = process.argv.slice(2); const require = createRequire(path.resolve(hdir, 'package.json'))
const { Issuer } = require('openid-client5'); const tok = JSON.parse(fs.readFileSync(path.join(d, 'js-tokens.json')))
let body; const srv = http.createServer((q, s) => { s.setHeader('content-type', 'application/json'); s.end(body) }); await new Promise((r) => srv.listen(0, '127.0.0.1', r))
for (const set of ['M-rsa-first', 'M-pq-first']) for (const t of ['kid', 'badsig']) {
  body = fs.readFileSync(path.join(d, set + '.json'))
  const issuer = new Issuer({ issuer: 'https://op.example', jwks_uri: `http://127.0.0.1:${srv.address().port}/jwks`, authorization_endpoint: 'https://op.example/auth' })
  let r; try {
    const client = new issuer.Client({ client_id: 'client-1', response_types: ['id_token'], redirect_uris: ['https://rp.example/cb'], token_endpoint_auth_method: 'none', id_token_signed_response_alg: 'ML-DSA-44' })
    await client.callback('https://rp.example/cb', { id_token: tok[t], state: 's1' }, { response_type: 'id_token', nonce: 'n-0S6_WzA2Mj', state: 's1' }); r = 'PASS'
  } catch (e) { r = `FAIL ${e.constructor.name}: ${e.message.slice(0, 150)}` }
  console.log(`configured-for-ML-DSA-44\t${set}\t${t}\topenid-client@5.7.1 id_token_signed_response_alg ML-DSA-44\t${r}`)
}
srv.close()
