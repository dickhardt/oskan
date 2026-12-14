// ML-DSA-44 signed ID Token against harness-js adapters (as configured in the survey, RS256 expected)
// and against variants configured to accept ML-DSA-44 where the library has a setting for it.
// Each is run with the good token and with id_token_badsig (one signature byte flipped).
// Usage: node run-mldsa.mjs <path-to-harness-js> <fx/mldsa44>
import fs from 'node:fs'; import path from 'node:path'; import { pathToFileURL } from 'node:url'; import { createRequire } from 'node:module'
const [hdir, d] = process.argv.slice(2)
const { adapters, close } = await import(pathToFileURL(path.resolve(hdir, 'adapters.mjs')))
const require = createRequire(path.resolve(hdir, 'package.json'))
const ISS = 'https://op.example', AUD = 'client-1', NONCE = 'n-0S6_WzA2Mj'
const jsonFetch = (jwks) => async () => new Response(JSON.stringify(jwks), { status: 200, headers: { 'content-type': 'application/json' } })
const tok = JSON.parse(fs.readFileSync(path.join(d, 'js-tokens.json'), 'utf8'))
const configured = {
  async 'jose@6.3.1 algorithms [ML-DSA-44]'(t, jwks) { const jose = await import(require.resolve('jose6')); await jose.jwtVerify(t, jose.createLocalJWKSet(jwks), { algorithms: ['ML-DSA-44'] }) },
  async 'jose@6.3.1 no algorithms option'(t, jwks) { const jose = await import(require.resolve('jose6')); await jose.jwtVerify(t, jose.createLocalJWKSet(jwks)) },
  async 'jose@4.15.9 algorithms [ML-DSA-44]'(t, jwks) { const jose = await import(require.resolve('jose4')); await jose.jwtVerify(t, jose.createLocalJWKSet(jwks), { algorithms: ['ML-DSA-44'] }) },
  async 'openid-client@6.9.1 id_token_signed_response_alg ML-DSA-44'(t, jwks) {
    const client = await import(require.resolve('openid-client6'))
    const config = new client.Configuration({ issuer: ISS, jwks_uri: `${ISS}/jwks`, authorization_endpoint: `${ISS}/auth` }, AUD, { id_token_signed_response_alg: 'ML-DSA-44' })
    client.useIdTokenResponseType(config); config[client.customFetch] = jsonFetch(jwks)
    await client.implicitAuthentication(config, new URL(`https://rp.example/cb#id_token=${t}&state=s1`), NONCE, { expectedState: 's1' })
  },
  async 'oauth4webapi@3.8.9 id_token_signed_response_alg ML-DSA-44'(t, jwks) {
    const oauth = await import(require.resolve('oauth4webapi'))
    const as = { issuer: ISS, jwks_uri: `${ISS}/jwks` }, c = { client_id: AUD, id_token_signed_response_alg: 'ML-DSA-44' }
    const resp = new Response(JSON.stringify({ access_token: 'x', token_type: 'bearer', id_token: t }), { headers: { 'content-type': 'application/json' } })
    await oauth.processAuthorizationCodeResponse(as, c, resp, { expectedNonce: NONCE })
    await oauth.validateApplicationLevelSignature(as, resp, { [oauth.customFetch]: jsonFetch(jwks) })
  },
  async 'jwks-rsa@4.1.0 getSigningKey(pq-44) + jsonwebtoken algorithms [ML-DSA-44]'(t, jwks) {
    const { JwksClient } = require('jwks-rsa'); const jwt = require('jsonwebtoken')
    const c = new JwksClient({ jwksUri: 'https://op.example/jwks', cache: false, fetcher: async () => jwks })
    const key = await c.getSigningKey('pq-44'); jwt.verify(t, key.getPublicKey(), { algorithms: ['ML-DSA-44'] })
  },
}
for (const [group, set] of [['as-configured', adapters], ['configured-for-ML-DSA-44', configured]]) {
  for (const [name, fn] of Object.entries(set)) {
    for (const s of ['M-rsa-first', 'M-pq-first']) {
      for (const t of ['kid', 'badsig', 'nokid']) {
        const jwks = JSON.parse(fs.readFileSync(path.join(d, s + '.json'), 'utf8'))
        let r
        try { await fn(tok[t], jwks); r = 'PASS' } catch (e) { r = `FAIL ${e?.code ? `[${e.code}] ` : ''}${e?.constructor?.name ?? typeof e}: ${(e?.message ?? String(e)).slice(0, 160)}` }
        console.log(`${group}\t${s}\t${t}\t${name}\t${r}`)
      }
    }
  }
}
close()
