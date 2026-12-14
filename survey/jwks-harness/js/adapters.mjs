import http from 'node:http'
import { createRequire } from 'node:module'
import { ISS, AUD, NONCE } from './cases.mjs'
const require = createRequire(import.meta.url)

const decodeHeader = (t) => JSON.parse(Buffer.from(t.split('.')[0], 'base64url').toString())

// ---- local HTTP server for openid-client v5 (needs a real jwks_uri) ----
let currentJwks
const server = http.createServer((req, res) => {
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(currentJwks))
})
await new Promise((r) => server.listen(0, '127.0.0.1', r))
const port = server.address().port
export const close = () => server.close()

const jsonFetch = (jwks) => async () =>
  new Response(JSON.stringify(jwks), { status: 200, headers: { 'content-type': 'application/json' } })

export const adapters = {
  async 'jose@4.15.9 createLocalJWKSet'(token, jwks) {
    const jose = await import('jose4')
    await jose.jwtVerify(token, jose.createLocalJWKSet(jwks), { algorithms: ['RS256'] })
  },
  async 'jose@6.3.1 createLocalJWKSet'(token, jwks) {
    const jose = await import('jose6')
    await jose.jwtVerify(token, jose.createLocalJWKSet(jwks), { algorithms: ['RS256'] })
  },
  async 'jose@6.3.1 createRemoteJWKSet'(token, jwks) {
    const jose = await import('jose6')
    const set = jose.createRemoteJWKSet(new URL('https://op.example/jwks'), { [jose.customFetch]: jsonFetch(jwks) })
    await jose.jwtVerify(token, set, { algorithms: ['RS256'] })
  },
  async 'openid-client@5.7.1 callback(id_token)'(token, jwks) {
    const { Issuer } = require('openid-client5')
    currentJwks = jwks
    const issuer = new Issuer({ issuer: ISS, jwks_uri: `http://127.0.0.1:${port}/jwks`, authorization_endpoint: `${ISS}/auth` })
    const client = new issuer.Client({ client_id: AUD, response_types: ['id_token'], redirect_uris: ['https://rp.example/cb'], token_endpoint_auth_method: 'none' })
    await client.callback('https://rp.example/cb', { id_token: token, state: 's1' }, { response_type: 'id_token', nonce: NONCE, state: 's1' })
  },
  async 'openid-client@6.9.1 implicitAuthentication'(token, jwks) {
    const client = await import('openid-client6')
    const config = new client.Configuration({ issuer: ISS, jwks_uri: `${ISS}/jwks`, authorization_endpoint: `${ISS}/auth` }, AUD)
    client.useIdTokenResponseType(config)
    config[client.customFetch] = jsonFetch(jwks)
    await client.implicitAuthentication(config, new URL(`https://rp.example/cb#id_token=${token}&state=s1`), NONCE, { expectedState: 's1' })
  },
  async 'oauth4webapi@3.8.9 validateApplicationLevelSignature'(token, jwks) {
    const oauth = await import('oauth4webapi')
    const as = { issuer: ISS, jwks_uri: `${ISS}/jwks` }
    const c = { client_id: AUD }
    const resp = new Response(JSON.stringify({ access_token: 'x', token_type: 'bearer', id_token: token }), { headers: { 'content-type': 'application/json' } })
    await oauth.processAuthorizationCodeResponse(as, c, resp, { expectedNonce: NONCE })
    await oauth.validateApplicationLevelSignature(as, resp, { [oauth.customFetch]: jsonFetch(jwks) })
  },
  async 'jwks-rsa@4.1.0 + jsonwebtoken@9.0.3'(token, jwks) {
    const { JwksClient } = require('jwks-rsa')
    const jwt = require('jsonwebtoken')
    const c = new JwksClient({ jwksUri: 'https://op.example/jwks', cache: false, fetcher: async () => jwks })
    const key = await c.getSigningKey(decodeHeader(token).kid)
    jwt.verify(token, key.getPublicKey(), { algorithms: ['RS256'] })
  },

  // ---- replicas (faithful ports of the selection + import code, run on Node WebCrypto / jsrsasign) ----
  async 'REPLICA angular-auth-oidc-client@22.0.3'(token, jwtkeys) {
    // token-validation.service.ts validateSignatureIdToken + jwk.extractor.ts extractJwk
    const extractJwk = (keys, spec, throwOnEmpty = true) => {
      if (keys.length === 0) throw new Error('InvalidArgumentError')
      const found = keys
        .filter((k) => (spec?.kid ? k.kid === spec.kid : true))
        .filter((k) => (spec?.use ? k.use === spec.use : true))
        .filter((k) => (spec?.kty ? k.kty === spec.kty : true))
        .filter((k) => (spec?.crv ? k.crv === spec.crv : true))
      if (found.length === 0 && throwOnEmpty) throw new Error('NoMatchingKeysError')
      return found
    }
    const { kid, alg } = decodeHeader(token)
    if (alg !== 'RS256') throw new Error('harness only RS256')
    const kty = 'RSA', crv = undefined, use = 'sig'
    const keys = jwtkeys.keys
    let found = kid ? extractJwk(keys, { kid, kty, crv, use }, false) : extractJwk(keys, { kty, crv, use }, false)
    if (found.length === 0) found = kid ? extractJwk(keys, { kid, kty, crv }) : extractJwk(keys, { kty, crv })
    const key = found[0]
    const ck = await crypto.subtle.importKey('jwk', key, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify'])
    const [h, p, s] = token.split('.')
    const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', ck, Buffer.from(s, 'base64url'), new TextEncoder().encode(`${h}.${p}`))
    if (!ok) throw new Error('SignatureFailed (validateSignatureIdToken returned false)')
  },
  async 'REPLICA okta-auth-js@8.0.1'(token, jwks) {
    // lib/oidc/endpoints/well-known.ts getKey + lib/util/object.ts find + lib/crypto/verifyToken.ts
    const find = (collection, searchParams) => {
      let c = collection.length
      while (c--) {
        const item = collection[c]
        let found = true
        for (const prop in searchParams) {
          if (!Object.prototype.hasOwnProperty.call(searchParams, prop)) continue
          if (item[prop] !== searchParams[prop]) { found = false; break }
        }
        if (found) return item
      }
    }
    const kid = decodeHeader(token).kid
    const key0 = find(jwks.keys, { kid })
    if (!key0) throw new Error(`The key id, ${kid}, was not found in the server's keys`)
    const key = structuredClone(key0)
    delete key.use
    const algo = { name: 'RSASSA-PKCS1-v1_5', hash: { name: 'SHA-256' } }
    const ck = await crypto.subtle.importKey('jwk', key, algo, true, ['verify'])
    const [h, p, s] = token.split('.')
    const ok = await crypto.subtle.verify(algo, ck, Buffer.from(s, 'base64url'), Buffer.from(`${h}.${p}`))
    if (!ok) throw new Error('The token signature is not valid')
  },
  async 'REPLICA angular-oauth2-oidc-jwks@22.0.2 (jsrsasign@11.1.5)'(token, jwks) {
    // projects/angular-oauth2-oidc-jwks/src/lib/jwks-validation-handler.ts validateSignature (retry path omitted)
    const rs = require('jsrsasign')
    const header = decodeHeader(token)
    const kid = header.kid, alg = header.alg, keys = jwks.keys
    let key
    if (kid) key = keys.find((k) => k.kid === kid)
    else {
      const kty = alg.charAt(0) === 'R' ? 'RSA' : alg.charAt(0) === 'E' ? 'EC' : (() => { throw new Error('Cannot infer kty') })()
      const m = keys.filter((k) => k.kty === kty && k.use === 'sig')
      if (m.length > 1) throw new Error('More than one matching key found')
      else if (m.length === 1) key = m[0]
    }
    if (!key) throw new Error(kid ? 'expected key not found' : 'No matching key found.')
    const keyObj = rs.KEYUTIL.getKey(key)
    const ok = rs.KJUR.jws.JWS.verifyJWT(token, keyObj, {
      alg: ['HS256', 'HS384', 'HS512', 'RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'PS256', 'PS384', 'PS512'],
      gracePeriod: 600,
    })
    if (!ok) throw new Error('Signature not valid')
  },
}
